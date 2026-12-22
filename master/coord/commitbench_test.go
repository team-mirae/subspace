// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"crypto/rand"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// cpuTime is the processor time this process has used: on a machine that
// does other work too it says more than the clock, and it leaves out the
// wait for the disk.
func cpuTime() time.Duration {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// BenchmarkCommit measures what one commit costs the coordinator while
// every node waits for a map: the commit itself (update), and what follows
// it (react): the view of what the store holds now, and every waiting
// sync's wake.
//
//	renew    a node renews its certificate: its row changes, no map does
//	status   a node is quarantined, or active again: its peers' maps change
//	         (all maps do: the list of revoked certificates is another)
//	user     a user is suspended, or active again, likewise
//	scope    a node may use one of its peers only, or all again
//	enroll   a node is enrolled, or taken out again
func BenchmarkCommit(b *testing.B) {
	for _, cfg := range []struct{ n, users int }{{10, 1}, {100, 1}, {100, 10}, {500, 5}, {1000, 10}} {
		b.Run(fmt.Sprintf("n=%d/users=%d", cfg.n, cfg.users), func(b *testing.B) {
			w := newBenchMesh(b, cfg.n, cfg.users)
			c := w.c
			w.wakeAll(b) // every node holds its map, as when all of them wait
			actor := store.Actor{Host: "host:bench"}
			extra := w.nodes[0]
			extra.ID, extra.Name, extra.CertSerial = db.NewID(), "extra", "extra"
			extra.WGPublicKey, extra.MLKEMStatic = make([]byte, 32), make([]byte, model.KEMPublicKeySize)
			rand.Read(extra.WGPublicKey)
			rand.Read(extra.MLKEMStatic)
			for _, what := range []string{"renew", "status", "user", "scope", "enroll"} {
				if what == "enroll" { // room for one more: a user may own 100
					i := len(w.nodes) - cfg.users // of the user of node 0
					if err := c.Store.Update(actor, "bench.room", func(tx *store.Tx) error { return store.Delete(tx, db.Nodes, w.nodes[i].ID) }); err != nil {
						b.Fatal(err)
					}
					w.nodes = slices.Delete(w.nodes, i, i+1)
					w.wakeAll(b)
				}
				commit := func(i int) error {
					return c.Store.Update(actor, "bench."+what, func(tx *store.Tx) error {
						n, _ := store.Get(tx, db.Nodes, w.nodes[i%len(w.nodes)].ID)
						switch what {
						case "renew":
							s := make([]byte, 16)
							rand.Read(s)
							n.PrevCertSerial, n.PrevCertNotAfter, n.PrevCertUntil = n.CertSerial, n.CertNotAfter, n.CertNotAfter
							n.CertSerial, n.CertNotAfter = fmt.Sprintf("%x", s), tx.Now().Add(7*24*time.Hour)
							n.NodeCerts = []model.IssuedCert{{Serial: n.PrevCertSerial, NotAfter: n.PrevCertNotAfter}, {Serial: n.CertSerial, NotAfter: n.CertNotAfter}}
							return store.Put(tx, db.Nodes, n)
						case "status":
							n, _ = store.Get(tx, db.Nodes, w.nodes[0].ID)
							n.Status = [2]string{model.NodeQuarantined, model.NodeActive}[i%2]
							return store.Put(tx, db.Nodes, n)
						case "enroll":
							if i%2 == 1 {
								return store.Delete(tx, db.Nodes, extra.ID)
							}
							t, _ := store.Get(tx, db.Tranches, w.nodes[0].TrancheID)
							ip, err := AllocIP4(tx, t)
							if err != nil {
								return err
							}
							extra.MeshIP4 = ip
							return store.Insert(tx, db.Nodes, extra)
						case "scope":
							n, _ = store.Get(tx, db.Nodes, w.nodes[0].ID)
							n.RestrictScope = [2]string{"node:" + w.nodes[1].ID, ""}[i%2]
							return store.Put(tx, db.Nodes, n)
						}
						u, _ := store.Get(tx, db.Users, w.nodes[0].OwnerUserID)
						u.Status = [2]string{model.UserSuspended, model.UserActive}[i%2]
						return store.Put(tx, db.Users, u)
					})
				}
				n := 0
				b.Run(what+"/update", func(b *testing.B) {
					b.ReportAllocs()
					start := cpuTime()
					for i := 0; i < b.N; i++ {
						if err := commit(n); err != nil {
							b.Fatal(err)
						}
						n++
					}
					b.ReportMetric(float64(cpuTime()-start)/float64(b.N)/1e6, "cpu-ms/op")
				})
				if n%2 == 1 {
					commit(n)
					n++
				}
				b.Run(what+"/react", func(b *testing.B) {
					b.ReportAllocs()
					var cpu time.Duration
					builds := c.mapBuilds.Load()
					for i := 0; i < b.N; i++ {
						b.StopTimer()
						if err := commit(n); err != nil {
							b.Fatal(err)
						}
						n++
						b.StartTimer()
						start := cpuTime()
						w.wakeAll(b)
						cpu += cpuTime() - start
					}
					b.ReportMetric(float64(cpu)/float64(b.N)/1e6, "cpu-ms/op")
					b.ReportMetric(float64(c.mapBuilds.Load()-builds)/float64(b.N), "maps/op")
				})
				if n%2 == 1 {
					commit(n)
					n++
				}
				w.wakeAll(b)
			}
			b.Run("memory", func(b *testing.B) {
				var m runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&m)
				for i := 0; i < b.N; i++ {
				}
				b.ReportMetric(float64(m.HeapAlloc)/1e6, "heap-MB")
			})
		})
	}
}

// observeAll has every node report where it sees its peers, up to the 64
// a report may list.
func (w *benchMesh) observeAll(tb testing.TB) {
	c := w.c
	mv := c.mesh()
	idx := map[string]int{}
	for i, nd := range w.nodes {
		idx[nd.ID] = i
	}
	for i, nd := range w.nodes {
		st := benchState(i)
		n := mv.snap.Nodes[nd.ID]
		for _, e := range mv.visible(&n) {
			if j, ok := idx[e.id]; ok && len(st.Observed) < maxObservedReport {
				st.Observed = append(st.Observed, api.ObservedEndpoint{Peer: e.id, Addr: netip.AddrPortFrom(benchState(j).Public, 41820)})
			}
		}
		c.updateState(nd.ID, nd.OwnerUserID, st, false)
	}
}

// BenchmarkLiveChange measures one change of one node's live state while
// every node waits for a map, in a mesh whose nodes report where they see
// their peers.
func BenchmarkLiveChange(b *testing.B) {
	for _, cfg := range []struct{ n, users int }{{10, 1}, {100, 1}, {100, 10}, {500, 5}, {1000, 10}} {
		b.Run(fmt.Sprintf("n=%d/users=%d", cfg.n, cfg.users), func(b *testing.B) {
			w := newBenchMesh(b, cfg.n, cfg.users)
			c := w.c
			w.observeAll(b)
			w.wakeAll(b)
			id := w.nodes[0].ID
			was, _ := c.state(id)
			b.ReportAllocs()
			b.ResetTimer()
			start, builds := cpuTime(), c.mapBuilds.Load()
			for i := 0; i < b.N; i++ {
				st := was
				st.WGPort = uint16(30000 + i%30000)
				c.dynMu.Lock() // a node's report, past the per-node change limit
				c.dyn[id] = &st
				c.dynGen++
				c.touchLocked(id)
				c.dynMu.Unlock()
				w.wakeAll(b)
			}
			b.ReportMetric(float64(cpuTime()-start)/float64(b.N)/1e6, "cpu-ms/op")
			b.ReportMetric(float64(c.mapBuilds.Load()-builds)/float64(b.N), "maps/op")
		})
	}
}
