// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// touch makes a commit that changes no map (a user's display name; a key
// rename, a sign-in or a relay's usage report do the same).
func (w *world) touch(i int) {
	w.c.Store.Update(host, "user.edit", func(tx *store.Tx) error {
		u, _ := store.Get(tx, db.Users, w.alice.ID)
		u.DisplayName = fmt.Sprint("alice ", i)
		return store.Put(tx, db.Users, u)
	})
}

// One decoded view of the store and the live state serves every handler
// until either changes, or until time alone changes what it holds (finding
// P7: each sync decoded the whole store twice, and each change made every
// waiting sync do it again).
func TestSharedView(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 20 * time.Millisecond
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	w.sync(mac, 0)
	vm, _ := w.sync(vps, 0)
	v1 := w.c.MeshView()
	views, _ := w.c.Counts()
	// Syncs, a gate poll, an SSH certificate request: all on the view at hand.
	for range 5 {
		w.sync(mac, 0)
		w.sync(vps, vm.Version)
	}
	post(t, mac.client, w.srv.URL+api.PathGateConfig, struct{}{}, nil)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
	post(t, mac.client, w.srv.URL+api.PathSSHCert, api.SSHCertRequest{Target: "vps", Principal: "root", PublicKey: line}, nil)
	if got, _ := w.c.Counts(); got != views || w.c.MeshView() != v1 {
		t.Fatalf("%d more views decoded with nothing changed", got-views)
	}
	// A commit, and a change of live state, each make the next one.
	w.touch(1)
	v2 := w.c.MeshView()
	if v2 == v1 {
		t.Fatal("the view outlived a commit")
	}
	w.syncWith(vps, api.SyncRequest{WGPort: 40000, PQPort: 51821})
	v3 := w.c.MeshView()
	if v3 == v2 {
		t.Fatal("the view outlived a change of a node's live state")
	}
	// However many handlers ask at once after a change: one decode.
	w.touch(2)
	views, _ = w.c.Counts()
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() { defer wg.Done(); w.c.MeshView() }()
	}
	wg.Wait()
	if got, _ := w.c.Counts(); got != views+1 {
		t.Fatalf("64 handlers after one commit decoded %d views, want 1", got-views)
	}
	// So does a quarantined node's own report, which changes no version
	// but shows in its own map.
	w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined)
	q1, _ := w.sync(vps, 0)
	ver := q1.Version
	w.syncWith(vps, api.SyncRequest{WGPort: 40001, PQPort: 51821})
	if q2, code := w.sync(vps, 0); code != 200 || q2.Version != ver || !q2.Quarantined {
		t.Fatalf("quarantined node's sync: %d, version %d (was %d)", code, q2.Version, ver)
	}
	// Time alone: a view isn't used past the next expiry it knows of, nor
	// for a time before it was made.
	now := time.Now()
	if err := w.c.Store.Update(host, "pinhole.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Pinholes, model.Pinhole{ID: db.NewID(), FromNodeID: vps.result.NodeID, ToNodeID: mac.result.NodeID,
			Ports: []model.PortRange{{Proto: "tcp", From: 5000, To: 5000}}, Reason: "test pinhole", CreatedBy: w.alice.ID,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	w.setNow(func() time.Time { return now.Add(30 * time.Minute) })
	a := w.c.MeshView()
	w.setNow(func() time.Time { return now.Add(59 * time.Minute) })
	if w.c.MeshView() != a {
		t.Fatal("a new view although nothing expired")
	}
	w.setNow(func() time.Time { return now.Add(61 * time.Minute) })
	b := w.c.MeshView()
	if b == a {
		t.Fatal("the view outlived the pinhole's expiry")
	}
	w.setNow(func() time.Time { return now.Add(10 * time.Minute) })
	if w.c.MeshView() == b {
		t.Fatal("a view made after the pinhole expired was used for a time before it did")
	}
}

// Builds are paced, not only sends (finding #104). Commits that change no
// map wake every waiting sync; past the node's budget each wake now waits
// for a token before it builds anything. Before, a request waited once and
// then built at every wake.
func TestSyncBuildsArePaced(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	w.enroll("vps", "cloud")
	// The coordinator's clock stands still while the burst is used up, then
	// 2.7 s on: the next token (one per 3 s) is always 300 ms away.
	t0 := time.Now()
	w.setNow(func() time.Time { return t0 })
	var m *api.NetMap
	for i := range 30 { // the burst
		var code int
		if m, code = w.sync(mac, 0); code != http.StatusOK {
			t.Fatalf("sync %d: %d", i, code)
		}
	}
	w.setNow(func() time.Time { return t0.Add(2700 * time.Millisecond) })
	w.c.LongPoll = 1300 * time.Millisecond
	_, before := w.c.Counts()
	done := make(chan int, 1)
	go func() { _, code := w.sync(mac, m.Version); done <- code }()
	time.Sleep(100 * time.Millisecond) // let it start waiting
	commits := 0
	for start := time.Now(); time.Since(start) < time.Second; commits++ {
		w.touch(commits)
		time.Sleep(3 * time.Millisecond)
	}
	if code := <-done; code != http.StatusNoContent {
		t.Fatalf("a sync through commits that change no map: %d, want 204", code)
	}
	_, after := w.c.Counts()
	// One build per 300 ms of waiting, whatever the number of wakes.
	if builds := after - before; builds > 6 || commits < 10 {
		t.Fatalf("%d commits made a waiting node's map be built %d times; want one per pacing interval (about 4)", commits, builds)
	}
}

// A node that says it doesn't hold the map it was last sent gets it again
// once, then at most once every ResendEvery (finding #105: it could have a
// full signed map every 3 seconds for as long as it asked). A map that
// changed goes out at once, as it always did.
func TestSyncResendLimit(t *testing.T) {
	w := setup(t)
	w.c.ResendEvery = time.Minute
	w.c.LongPoll = 300 * time.Millisecond
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	w.sync(vps, 0)
	base := time.Now()
	clock := base
	var mu sync.Mutex
	w.setNow(func() time.Time { mu.Lock(); defer mu.Unlock(); return clock })
	step := func(d time.Duration) { mu.Lock(); clock = clock.Add(d); mu.Unlock() }

	lost := func() (*api.NetMap, int) { return w.sync(mac, 0) } // "I hold no map"
	m1, code := lost()
	if code != http.StatusOK {
		t.Fatalf("first map: %d", code)
	}
	if _, code := lost(); code != http.StatusOK {
		t.Fatalf("one resend: %d, want 200", code)
	}
	start := time.Now()
	if _, code := lost(); code != http.StatusNoContent || time.Since(start) < 250*time.Millisecond {
		t.Fatalf("a second resend within the minute: %d after %v, want 204 at the poll's deadline", code, time.Since(start))
	}
	// A node that does hold it is not concerned.
	if _, code := w.sync(mac, m1.Version); code != http.StatusNoContent {
		t.Fatalf("a node up to date: %d", code)
	}
	// Half a minute on: still held back. A minute after the resend: sent.
	step(30 * time.Second)
	if _, code := lost(); code != http.StatusNoContent {
		t.Fatalf("resend after 30 s: %d, want 204", code)
	}
	step(31 * time.Second)
	if _, code := lost(); code != http.StatusOK {
		t.Fatalf("resend after a minute: %d, want 200", code)
	}
	if _, code := lost(); code != http.StatusNoContent {
		t.Fatalf("the next one right after: %d, want 204", code)
	}
	// A held-back request is answered when the minute is up, without the
	// node asking again.
	w.c.LongPoll = 5 * time.Second
	got := make(chan int, 1)
	go func() { _, code := lost(); got <- code }()
	time.Sleep(200 * time.Millisecond)
	step(60 * time.Second) // the held request's timer runs on real time: 100 ms at least
	w.touch(1)             // any wake makes it look at the clock again
	select {
	case code := <-got:
		if code != http.StatusOK {
			t.Fatalf("held-back request after the minute: %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a held-back resend was never sent")
	}
	// A map that is not the one sent before is never held back.
	w.c.LongPoll = 300 * time.Millisecond
	if _, code := lost(); code != http.StatusNoContent {
		t.Fatalf("limit not in force again: %d", code)
	}
	w.syncWith(vps, api.SyncRequest{WGPort: 40000, PQPort: 51821, Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.168.9.9:40000")}})
	if m, code := lost(); code != http.StatusOK || m.Version == m1.Version {
		t.Fatalf("a changed map for a node that says it holds none: %d", code)
	}
}

// After a start the coordinator holds maps back for a few seconds
// (StartHold): its live state is empty, every node's first sync changes
// the maps of its peers, and answering as they came sent each node about
// half as many maps as it has peers (finding P7).
func TestStartHold(t *testing.T) {
	const n = 6
	run := func(hold time.Duration) (maps [n]int, first time.Duration) {
		w := setup(t)
		w.c.LongPoll = 200 * time.Millisecond
		var nodes []*node
		known := make([]uint64, n)
		for i := range n {
			nodes = append(nodes, w.enroll(fmt.Sprintf("n%d", i), "core"))
		}
		report := func(w *world, i int) (*api.NetMap, int) {
			return w.syncWith(nodes[i], api.SyncRequest{KnownVersion: known[i], WGPort: 51820, PQPort: 51821,
				Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 168, 1, byte(10 + i)}), 51820)}})
		}
		for range 3 { // until every node holds the map with all the others in it
			for i := range n {
				if m, code := report(w, i); code == http.StatusOK {
					known[i] = m.Version
				}
			}
		}
		// The restart. Every node notices within a few hundred milliseconds
		// and syncs again, holding the map it had.
		w2 := w.restart()
		w2.c.StartHold = hold
		start := time.Now()
		var wg sync.WaitGroup
		var mu sync.Mutex
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(time.Duration(i) * 30 * time.Millisecond)
				for time.Since(start) < hold+900*time.Millisecond {
					if m, code := report(w2, i); code == http.StatusOK {
						mu.Lock()
						known[i] = m.Version
						maps[i]++
						if first == 0 {
							first = time.Since(start)
						}
						mu.Unlock()
					}
				}
			}()
		}
		wg.Wait()
		return maps, first
	}
	maps, first := run(1200 * time.Millisecond)
	for i, got := range maps {
		if got != 1 {
			t.Errorf("node %d was sent %d maps after the restart, want 1 (all: %v)", i, got, maps)
		}
	}
	if first < 1100*time.Millisecond {
		t.Errorf("the first map went out %v after the start, inside the hold", first)
	}
	// Without the hold the same restart sends more (what the hold is for).
	total := 0
	maps, _ = run(0)
	for _, got := range maps {
		total += got
	}
	if total <= n {
		t.Fatalf("without a hold the restart sent %d maps to %d nodes: the test doesn't show what the hold saves", total, n)
	}

	// A node without a map isn't kept waiting.
	w := setup(t)
	mac := w.enroll("mac", "core")
	w2 := w.restart()
	w2.c.StartHold = 5 * time.Second
	start := time.Now()
	if _, code := w2.sync(mac, 0); code != http.StatusOK || time.Since(start) > time.Second {
		t.Fatalf("a node holding no map, just after a start: %d after %v", code, time.Since(start))
	}
}
