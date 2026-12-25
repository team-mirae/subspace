// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/store"
)

type benchMesh struct {
	c     *Coordinator
	nodes []model.Node
}

// newBenchMesh makes a coordinator with n nodes spread over core, cloud
// and edge and owned by `users` users (default policy: every user reaches
// their own nodes, so a node has about n/users peers), two relays, and the
// live state a node typically reports.
func newBenchMesh(tb testing.TB, n, users int) *benchMesh {
	tb.Helper()
	return newBenchMeshAt(tb, n, users, time.Now)
}

// newBenchMeshAt is newBenchMesh with a clock of the test's own.
func newBenchMeshAt(tb testing.TB, n, users int, clock func() time.Time) *benchMesh {
	tb.Helper()
	const rp = "master.example.com"
	actor := store.Actor{Host: "host:bench"}
	s, _, err := store.Open(tb.TempDir(), db.Schema, store.Options{SnapshotEvery: 1 << 30, Now: clock, JournalBudget: db.JournalBudget})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { s.Close() })
	d := validate.Deployment{ControlHost: rp, RPID: rp, MeshDomain: "subspace.example.com", GateDomain: "midway.example.com",
		MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}, RelayDomain: "relay.example.com"}
	if _, err := db.Init(s, actor, d, "admin", db.HardwareKeysWarn); err != nil {
		tb.Fatal(err)
	}
	kek, _ := ca.NewKEK(make([]byte, 32))
	if err := InitPKI(s, actor, kek, d, clock()); err != nil {
		tb.Fatal(err)
	}
	authority, err := LoadAuthority(s, kek)
	if err != nil {
		tb.Fatal(err)
	}
	he, _ := hostenv.FromVars(nil)
	a := auth.New(s, &webauthn.Config{RPID: rp, Origin: "https://" + rp, RequireUV: true}, he, "https://"+rp)
	c := New(s, a, authority, kek, d, "https://"+rp, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.StartHold, c.ResendEvery = 0, 0
	c.Now = clock
	if err := c.EnsureRelay(actor); err != nil {
		tb.Fatal(err)
	}
	var tr []model.Tranche
	for _, spec := range []TrancheSpec{{Name: "core", Level: 0}, {Name: "cloud", Level: 1, Routable: true}, {Name: "edge", Level: 2, Exposed: true, Routable: true}} {
		t, err := c.AddTranche(actor, spec)
		if err != nil {
			tb.Fatal(err)
		}
		tr = append(tr, t)
	}
	w := &benchMesh{c: c}
	key := func(n int) []byte {
		b := make([]byte, n)
		rand.Read(b)
		return b
	}
	err = s.Update(actor, "bench.fill", func(tx *store.Tx) error {
		rt, _ := db.RelayTranche(tx)
		svc, err := ensureRelayServiceUser(tx, rt.ID)
		if err != nil {
			return err
		}
		for i, name := range []string{"aws", "cafe24"} { // two relays, as deployed
			rn := model.Node{ID: db.NewID(), OwnerUserID: svc.ID, TrancheID: rt.ID, Name: name, WGPublicKey: key(32), MLKEMStatic: key(model.KEMPublicKeySize),
				KeyExpiresAt: tx.Now().Add(90 * 24 * time.Hour), Status: model.NodeActive, CreatedAt: tx.Now(), CertSerial: fmt.Sprintf("%032x", i+1)}
			if err := store.Insert(tx, db.Nodes, rn); err != nil {
				return err
			}
			if err := store.Insert(tx, db.Relays, model.Relay{NodeID: rn.ID, Priority: uint32(i * 10), Status: model.RelayActive, CreatedAt: tx.Now(),
				Endpoints: []model.RelayEndpoint{{Transport: "udp", Host: name + ".relay.example.com", Port: 41900}, {Transport: "tls", Host: name + ".relay.example.com", Port: 443}}}); err != nil {
				return err
			}
		}
		var us []model.User
		for u := range users {
			usr := model.User{ID: db.NewID(), Username: fmt.Sprintf("user%03d", u), Status: model.UserActive, Roles: []string{model.RoleUser},
				EnrollTranches: []string{tr[0].ID, tr[1].ID, tr[2].ID}, CreatedAt: tx.Now()}
			if err := store.Insert(tx, db.Users, usr); err != nil {
				return err
			}
			us = append(us, usr)
		}
		for i := range n {
			t := tr[i%3]
			ip, err := AllocIP4(tx, t)
			if err != nil {
				return err
			}
			nd := model.Node{ID: db.NewID(), OwnerUserID: us[i%users].ID, TrancheID: t.ID, Name: fmt.Sprintf("node%04d", i), MeshIP4: ip,
				OS: "linux", Arch: "arm64", Datapath: "kernel", ClientVersion: "v0.5.7", WGPublicKey: key(32), MLKEMStatic: key(model.KEMPublicKeySize),
				CertSerial: fmt.Sprintf("%x", key(16)), CertNotAfter: tx.Now().Add(7 * 24 * time.Hour),
				KeyExpiresAt: tx.Now().Add(180 * 24 * time.Hour), Status: model.NodeActive, CreatedAt: tx.Now()}
			if err := store.Insert(tx, db.Nodes, nd); err != nil {
				return err
			}
			w.nodes = append(w.nodes, nd)
		}
		return nil
	})
	if err != nil {
		tb.Fatal(err)
	}
	for i, nd := range w.nodes {
		c.updateState(nd.ID, nd.OwnerUserID, benchState(i), false)
	}
	return w
}

func benchState(i int) nodeState {
	pub := netip.AddrFrom4([4]byte{203, 0, byte(113 + i/250), byte(1 + i%250)})
	return nodeState{WGPort: 41820, PQPort: 41821, SSHPort: 41822, LastSeen: time.Now(), Version: "v0.5.7", Datapath: "userspace", NAT: "endpoint-independent", Public: pub,
		Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 168, byte(i / 250), byte(2 + i%250)}), 41820),
			netip.AddrPortFrom(netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::%x", i/250, i+1)), 41820)},
		Mapped: []netip.AddrPort{netip.AddrPortFrom(pub, uint16(20000+i))}}
}

// wake does what a waiting sync of the node does when something wakes it
// (the loop of handleSync), but for the pacing and for signing and sending
// the map: it builds the map if it may have changed, and reports whether it
// did. A node that holds no map yet gets its first.
func (c *Coordinator) wake(tb testing.TB, id string) (changed bool) {
	seq, dynv, mark, _, _ := c.versions()
	last, _ := c.sent.get(id)
	if mv := c.storeView(); c.mapStands(id, &last, mv) {
		c.sent.confirm(id, last.version, mv.gen, mark)
		return false
	}
	mv := c.mesh()
	m, plan, err := c.buildNetMap(mv, id, seq+dynv, c.Now().UTC())
	if err != nil {
		tb.Fatal(err)
	}
	digest := mapDigest(m, plan)
	if digest == last.digest {
		c.sent.confirm(id, last.version, mv.gen, mark)
		return false
	}
	peers := make(map[string]struct{}, len(m.Peers))
	for _, p := range m.Peers {
		peers[p.NodeID] = struct{}{}
	}
	c.sent.put(id, sentMap{version: seq + dynv, digest: digest, peers: peers, gen: mv.gen, mark: mark})
	return true
}

// put commits a node's row.
func (w *benchMesh) put(tb testing.TB, n model.Node) {
	tb.Helper()
	if err := w.c.Store.Update(store.Actor{Host: "host:bench"}, "bench", func(tx *store.Tx) error { return store.Put(tx, db.Nodes, n) }); err != nil {
		tb.Fatal(err)
	}
}

func (w *benchMesh) wakeAll(tb testing.TB) {
	for _, nd := range w.nodes {
		w.c.wake(tb, nd.ID)
	}
}

// BenchmarkSync measures what the node API's map building costs (finding
// P7), for meshes of 10, 100 and 500 nodes:
//
//	view    decoding the store and the live state: once per change, shared
//	wake    what a waiting sync does when it is woken and nothing changed
//	        for it: its map from the shared view, and the map's digest
//	send    a wake that ends in a map: plus the relay tickets and the
//	        map's signature
//	change  one change of a node's live state with every node waiting
//
// BenchmarkCommit measures the same for changes of the store, and
// BenchmarkLiveChange for a mesh whose nodes report where they see their
// peers.
func BenchmarkSync(b *testing.B) {
	for _, cfg := range []struct{ n, users int }{{10, 1}, {100, 1}, {100, 10}, {500, 5}, {500, 50}} {
		for _, what := range []string{"view", "wake", "send", "change"} {
			b.Run(fmt.Sprintf("n=%d/users=%d/%s", cfg.n, cfg.users, what), func(b *testing.B) {
				w := newBenchMesh(b, cfg.n, cfg.users)
				c := w.c
				ver, _, _ := c.version()
				id := w.nodes[0].ID
				wake := func(id string, send bool) {
					now := c.Now().UTC()
					m, plan, err := c.buildNetMap(c.mesh(), id, ver, now)
					if err != nil {
						b.Fatal(err)
					}
					_ = mapDigest(m, plan)
					if send {
						fillKEM(m, c.mesh(), nil)
						if err := c.signTickets(m, plan); err != nil {
							b.Fatal(err)
						}
						if _, err := c.CA.SignNetMap(m); err != nil {
							b.Fatal(err)
						}
					}
				}
				c.mesh()
				if what == "change" {
					w.wakeAll(b) // every node holds its map, as when all of them wait
				}
				if what == "send" {
					// What a map costs on the wire: with every ML-KEM key,
					// and as a client that holds them gets it (finding G2).
					size := func(byHash bool) float64 {
						mv := c.mesh()
						m, plan, _ := c.buildNetMap(mv, id, ver, c.Now().UTC())
						fillKEM(m, mv, func(string) bool { return byHash })
						c.signTickets(m, plan)
						sm, _ := c.CA.SignNetMap(m)
						body, _ := json.Marshal(sm)
						return float64(len(body))
					}
					defer func(full, hashed float64) {
						b.ReportMetric(full, "map-bytes")
						b.ReportMetric(hashed, "map-bytes-keys-by-hash")
					}(size(false), size(true))
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					switch what {
					case "view":
						c.Store.View(func(v *store.View) error { c.newMeshView(v, c.Now().UTC()); return nil })
					case "wake":
						wake(id, false)
					case "send":
						wake(id, true)
					case "change":
						st := benchState(0)
						st.WGPort = uint16(30000 + i%30000)
						c.dynMu.Lock() // a node's report, past the per-node change limit
						c.dyn[id] = &st
						c.dynGen++
						c.touchLocked(id)
						c.dynMu.Unlock()
						w.wakeAll(b)
					}
				}
			})
		}
	}
}

// BenchmarkAnswer measures how a map that differs from the one a node holds
// in one peer's address goes out: whole, as to a node that holds none that
// is known here, plain or gzipped (gzip.go), or as what changed
// (mapdelta.go). The size is the answer's body, on average: it is padded.
func BenchmarkAnswer(b *testing.B) {
	for _, n := range []int{12, 100} {
		w := newBenchMesh(b, n, 1)
		c := w.c
		id := w.nodes[0].ID
		sign := func() api.SignedNetMap {
			ver, _, _ := c.version()
			mv := c.mesh()
			m, plan, err := c.buildNetMap(mv, id, ver, c.Now().UTC())
			if err != nil {
				b.Fatal(err)
			}
			fillKEM(m, mv, func(string) bool { return true })
			if err := c.signTickets(m, plan); err != nil {
				b.Fatal(err)
			}
			sm, err := c.CA.SignNetMap(m)
			if err != nil {
				b.Fatal(err)
			}
			return sm
		}
		before := sign()
		moved := benchState(n / 2)
		moved.Endpoints[0] = netip.MustParseAddrPort("10.20.30.40:41820")
		c.updateState(w.nodes[n/2].ID, w.nodes[n/2].OwnerUserID, moved, false)
		after := sign()
		for _, how := range []string{"whole", "gzip", "changes"} {
			var base *heldMap
			req := httptest.NewRequest("POST", api.PathSync, nil)
			switch how {
			case "gzip":
				req.Header.Set("Accept-Encoding", "gzip")
			case "changes":
				base = &heldMap{payload: before.Payload}
			}
			b.Run(fmt.Sprintf("n=%d/%s", n, how), func(b *testing.B) {
				b.ReportAllocs()
				size := 0
				for b.Loop() {
					rec := httptest.NewRecorder()
					writeMap(rec, req, after, changesIn(base, after))
					size += rec.Body.Len()
				}
				b.ReportMetric(float64(size)/float64(b.N), "bytes")
			})
		}
	}
}
