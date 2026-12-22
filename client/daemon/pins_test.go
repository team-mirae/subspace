// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// Round 11: the coordinator never changes a node's keys, and a node took
// whatever keys a signed map showed for a peer all the same: a coordinator
// that is compromised could swap a peer's keys for its own, also by leaving
// the peer out of one map and bringing it back in the next. A node
// remembers the keys each node id was first seen with, also after the peer
// left the map, and takes a map without the peers whose keys differ.
func TestPinStore(t *testing.T) {
	now := time.Now()
	p := newPinStore(nil)
	db, web := testPeer(t, "db", "10.96.0.9"), testPeer(t, "web", "10.96.0.10")
	m := testMap(1, db, web)
	m.Inbound = []api.InboundRule{
		{Peer: "db", Sources: []netip.Prefix{netip.PrefixFrom(db.MeshIP4, 32)}},
		{Peer: "web", Sources: []netip.Prefix{netip.PrefixFrom(web.MeshIP4, 32)}},
		{Sources: []netip.Prefix{netip.PrefixFrom(db.MeshIP4, 32), netip.MustParsePrefix("10.96.0.0/16")}},
	}
	if got, refused := p.filter(m, now); got != m || len(refused) != 0 {
		t.Fatalf("a first map was not taken as it is: refused %v", refused)
	}
	if pins, dirty := p.snapshot(); len(pins) != 2 || !dirty {
		t.Fatalf("pins after a first map: %d, to be saved %v", len(pins), dirty)
	}
	if got, refused := p.filter(m, now.Add(time.Minute)); got != m || len(refused) != 0 {
		t.Fatalf("the same map again: refused %v", refused)
	}
	if _, dirty := p.snapshot(); dirty {
		t.Fatal("the same map again is something to save")
	}

	// db under the same id with other keys.
	bad := rekeyed(t, "db", "10.96.0.9")
	m2 := testMap(2, bad, web)
	m2.Inbound = m.Inbound
	got, refused := p.filter(m2, now)
	if !slices.Equal(refused, []string{"db"}) || len(got.Peers) != 1 || got.Peers[0].NodeID != "web" {
		t.Fatalf("a peer with other keys: refused %v, peers %d", refused, len(got.Peers))
	}
	if len(m2.Peers) != 2 || len(m2.Inbound) != 3 {
		t.Fatal("the map that was given was changed")
	}
	// Nothing is admitted from it either: its own rule goes, and its
	// address from the rules it shares (a range stays).
	if len(got.Inbound) != 2 || got.Inbound[0].Peer != "web" || len(got.Inbound[1].Sources) != 1 || got.Inbound[1].Sources[0].Bits() != 16 {
		t.Fatalf("inbound rules without the refused peer: %+v", got.Inbound)
	}
	if !slices.Equal(p.changed(), []string{"db"}) || !slices.Equal(p.names(), []string{"db"}) {
		t.Fatalf("what is reported: %v, %v", p.changed(), p.names())
	}
	// Left out of a map and back with other keys: still not taken.
	if _, refused := p.filter(testMap(3, web), now); len(refused) != 0 {
		t.Fatalf("a map without the peer: %v", refused)
	}
	if len(p.changed()) != 0 {
		t.Fatal("a peer that is in no map is still reported")
	}
	if _, refused := p.filter(testMap(4, bad, web), now); !slices.Equal(refused, []string{"db"}) {
		t.Fatalf("back with other keys after a map without it: refused %v", refused)
	}
	// With its own keys it is taken again.
	if got, refused := p.filter(testMap(5, db, web), now); len(refused) != 0 || len(got.Peers) != 2 {
		t.Fatalf("its own keys again: refused %v", refused)
	}
	// Only the ML-KEM key changed.
	kem := db
	kem.MLKEMStatic = bad.MLKEMStatic
	if _, refused := p.filter(testMap(6, kem), now); !slices.Equal(refused, []string{"db"}) {
		t.Fatalf("another ML-KEM key under the same WireGuard key: refused %v", refused)
	}
	// An entry without one (a peer this node may only answer, whose key
	// came by hash) pins the WireGuard key, and the ML-KEM key when it comes.
	bare := testPeer(t, "edge", "10.96.0.11")
	full := bare
	bare.MLKEMStatic = nil
	if _, refused := p.filter(testMap(7, bare), now); len(refused) != 0 {
		t.Fatalf("an entry without an ML-KEM key: %v", refused)
	}
	if _, refused := p.filter(testMap(8, full), now); len(refused) != 0 {
		t.Fatalf("its ML-KEM key, first seen later: %v", refused)
	}
	other := full
	other.MLKEMStatic = bad.MLKEMStatic
	if _, refused := p.filter(testMap(9, other), now); !slices.Equal(refused, []string{"edge"}) {
		t.Fatalf("another ML-KEM key after the first: %v", refused)
	}
	// Kept across a restart, and gone with the enrollment.
	saved, _ := p.snapshot()
	q := newPinStore(saved)
	if _, refused := q.filter(testMap(10, bad), now); !slices.Equal(refused, []string{"db"}) {
		t.Fatalf("pins from the state file: refused %v", refused)
	}
	q.clear()
	if _, refused := q.filter(testMap(11, bad), now); len(refused) != 0 {
		t.Fatalf("after the node left the network: refused %v", refused)
	}
}

// A map with more node ids than the store holds does not make the node
// forget the keys of the peers it has.
func TestPinStoreFullKeepsWhatItHas(t *testing.T) {
	now := time.Now()
	p := newPinStore(nil)
	db := testPeer(t, "db", "10.96.0.9")
	old := testPeer(t, "left-long-ago", "10.96.0.8")
	p.filter(testMap(1, db, old), now.Add(-pinKeep-time.Hour))
	p.filter(testMap(2, db), now)
	flood := []api.Peer{db}
	one := testPeer(t, "flood", "10.96.1.1")
	for i := 0; i < maxPins+50; i++ {
		f := one
		f.NodeID = "flood-" + strconv.Itoa(i)
		flood = append(flood, f)
	}
	if got, refused := p.filter(testMap(3, flood...), now); len(refused) != 0 || len(got.Peers) != len(flood) {
		t.Fatalf("a map with many new peers: refused %d", len(refused))
	}
	pins, _ := p.snapshot()
	if len(pins) != maxPins {
		t.Fatalf("pins held: %d, want %d", len(pins), maxPins)
	}
	if _, ok := pins["left-long-ago"]; ok {
		t.Error("a peer in no map for longer than pinKeep was kept over a new one")
	}
	if _, refused := p.filter(testMap(4, rekeyed(t, "db", "10.96.0.9")), now); !slices.Equal(refused, []string{"db"}) {
		t.Fatalf("after the flood, the peer's keys were forgotten: refused %v", refused)
	}
}

// A peer that comes back after longer than pinKeep, in a map whose new peers
// need room in a full store, is still held to the keys it had, wherever in
// the map it stands.
func TestPinStoreFullKeepsAPeerThatComesBack(t *testing.T) {
	now := time.Now()
	p := newPinStore(nil)
	p.filter(testMap(1, testPeer(t, "back", "10.96.0.9")), now.Add(-pinKeep-2*time.Hour))
	p.filter(testMap(2, testPeer(t, "gone", "10.96.0.8")), now.Add(-pinKeep-time.Hour))
	one := testPeer(t, "fill", "10.96.1.1")
	fill := func(prefix string, n int) (out []api.Peer) {
		for i := range n {
			f := one
			f.NodeID = prefix + strconv.Itoa(i)
			out = append(out, f)
		}
		return out
	}
	p.filter(testMap(3, fill("fill-", maxPins-2)...), now)
	got, refused := p.filter(testMap(4, append(fill("new-", 2), rekeyed(t, "back", "10.96.0.9"))...), now)
	if !slices.Equal(refused, []string{"back"}) || len(got.Peers) != 2 {
		t.Fatalf("a peer back with other keys: refused %v, %d peers taken", refused, len(got.Peers))
	}
	pins, _ := p.snapshot()
	if _, ok := pins["gone"]; ok || len(pins) != maxPins {
		t.Errorf("%d pins held, the peer in no map among them: %v", len(pins), ok)
	}
}

// Through a session: the peer is not configured, status names it, the
// coordinator is told, and the pins are in the state file.
func TestKeyChangeLeavesThePeerOut(t *testing.T) {
	tc := newTestCoord(t)
	d, ts, _ := coordSession(t, tc, time.Now().Add(week))
	db := testPeer(t, "db", "10.96.0.9")
	tc.setMap(testMap(1, db))
	go ts.syncLoop(ts.ctx)
	eventually(t, 5*time.Second, "the map was applied", func() bool { return len(ts.dp.peerKeys()) == 1 })
	if st := d.Status(); len(st.KeyChanges) != 0 {
		t.Fatalf("key changes with none: %v", st.KeyChanges)
	}
	bad, web := rekeyed(t, "db", "10.96.0.9"), testPeer(t, "web", "10.96.0.10")
	tc.setMap(testMap(2, bad, web))
	eventually(t, 5*time.Second, "the peer with other keys is named in status", func() bool {
		return slices.Equal(d.Status().KeyChanges, []string{"db"})
	})
	keys := ts.dp.peerKeys()
	if len(keys) != 1 || keys[0] != wgKey(web) {
		t.Fatalf("configured peers: %d, want web alone (not db under its old or its new keys)", len(keys))
	}
	d.mu.Lock()
	_, pinned := d.st.Pins["db"]
	d.mu.Unlock()
	if !pinned {
		t.Fatal("the pins are not in the state")
	}
	// The next sync tells the coordinator.
	tc.setMap(testMap(3, bad, web))
	eventually(t, 5*time.Second, "the coordinator is told", func() bool {
		syncs, _ := tc.calls()
		return slices.ContainsFunc(syncs, func(c syncCall) bool { return slices.Equal(c.report.KeyChanges, []string{"db"}) })
	})
	// Put right: the peer is back, and nothing is reported.
	tc.setMap(testMap(4, db, web))
	eventually(t, 5*time.Second, "the peer is back with its own keys", func() bool {
		return len(ts.dp.peerKeys()) == 2 && len(d.Status().KeyChanges) == 0
	})
}

// The exit node is chosen by name, and it is a machine that was chosen:
// the same name under another node id (the exit was enrolled again, or
// another exit took the name) carries nothing until it is chosen again.
func TestExitUnderAnotherNodeIDIsHeld(t *testing.T) {
	d, ts := runningSession(t)
	exit := exitNode(t, "exit1", "10.96.0.3")
	ts.apply(testMap(1, exit))
	if st := chooseExit(t, d, "exit1"); !st.ExitActive {
		t.Fatalf("the exit as chosen: %+v", st.ExitError)
	}
	// The same node in a later map: nothing changes.
	ts.apply(testMap(2, exit))
	if st := d.Status(); !st.ExitActive || st.ExitError != "" {
		t.Fatalf("the same exit in a later map: active %v, %q", st.ExitActive, st.ExitError)
	}
	// Another node under the name.
	other := exitNode(t, "exit1", "10.96.0.4")
	other.NodeID = "node-that-took-the-name"
	ts.apply(testMap(3, other))
	st := d.Status()
	if st.ExitActive || !st.ExitBlocked || !strings.Contains(st.ExitError, "is now another node") || !strings.Contains(st.ExitError, "subspace exit exit1") {
		t.Fatalf("another node under the exit's name: active %v, held %v, %q", st.ExitActive, st.ExitBlocked, st.ExitError)
	}
	if got := covering(ts.dp, netip.MustParseAddr("198.51.100.7")); len(got) != 0 {
		t.Fatalf("internet traffic goes to %d peers while the exit is another node", len(got))
	}
	// Chosen again: used.
	if st := chooseExit(t, d, "exit1"); !st.ExitActive || st.ExitError != "" {
		t.Fatalf("chosen again: active %v, %q", st.ExitActive, st.ExitError)
	}
	// A choice made before the name was seen takes the first node that has it.
	d2, ts2 := runningSession(t)
	d2.mu.Lock()
	d2.st.ExitNode, d2.st.ExitHold = "exit1", true
	d2.mu.Unlock()
	d2.exitChoice.Store(&exitPick{name: "exit1", hold: true})
	ts2.apply(testMap(1, exit))
	if st := d2.Status(); !st.ExitActive {
		t.Fatalf("a choice from before the id was known: %q", st.ExitError)
	}
	ts2.apply(testMap(2, other))
	if st := d2.Status(); st.ExitActive {
		t.Fatal("and then another node under the name was used")
	}
}
