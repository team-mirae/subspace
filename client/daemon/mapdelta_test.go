// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/core/api"
)

// The coordinator sends what changed in the map the node names; what the
// node applies and stores is the whole map, with the coordinator's
// signature, checked like one that came whole: a map issued earlier or one
// with another signature is refused and stays no base for the next, and
// changes that don't fit are asked for as a whole map.
func TestSyncMapDeltas(t *testing.T) {
	tc := newTestCoord(t)
	d, ts, _ := coordSession(t, tc, time.Now().Add(week))
	db, web := testPeer(t, "db", "10.96.0.9"), testPeer(t, "web", "10.96.0.10")
	moved := func(port uint16) api.Peer {
		p := web
		p.Endpoints = []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), port)}
		return p
	}
	// lastBase is the version of the map the last sync named.
	lastBase := func() uint64 {
		syncs, _ := tc.calls()
		return syncs[len(syncs)-1].base
	}
	// follows waits until the map of a version is applied, stored as it was
	// signed, and named by the sync that waits for the next.
	follows := func(version uint64, port uint16) {
		t.Helper()
		eventually(t, 5*time.Second, "the map was applied, stored and named", func() bool {
			saved, err := state.Load(d.cfg.StateDir)
			if err != nil || saved.NetMap == nil {
				return false
			}
			m, err := saved.NetMap.Verify(tc.pki.pub)
			return err == nil && m.Version == version && d.Status().MapVersion == version && lastBase() == version
		})
		ts.mu.Lock()
		defer ts.mu.Unlock()
		if ps := ts.netmap.Peers; len(ps) != 2 || !bytes.Equal(ps[0].MLKEMStatic, db.MLKEMStatic) || !bytes.Equal(ps[1].MLKEMStatic, web.MLKEMStatic) || ps[1].Endpoints[0].Port() != port {
			t.Fatalf("map %d as applied: %d peers, or not with their keys and addresses", version, len(ps))
		}
	}
	var deltas int
	var alter func(delta []byte) // under tc.mu
	tc.changes = func(delta []byte) []byte {
		tc.mu.Lock()
		defer tc.mu.Unlock()
		deltas++
		if alter != nil {
			alter(delta)
		}
		return delta
	}
	count := func() int {
		tc.mu.Lock()
		defer tc.mu.Unlock()
		return deltas
	}
	setAlter := func(f func([]byte)) {
		tc.mu.Lock()
		alter = f
		tc.mu.Unlock()
	}

	tc.setMap(testMap(1, db, moved(1001)))
	go ts.syncLoop(ts.ctx)
	follows(1, 1001)
	if n := count(); n != 0 {
		t.Fatalf("%d maps sent as changes to a node that held none", n)
	}
	tc.setMap(testMap(2, db, moved(1002)))
	follows(2, 1002)
	tc.setMap(testMap(3, db, moved(1003)))
	follows(3, 1003)
	if n := count(); n != 2 {
		t.Fatalf("%d of two maps came as changes", n)
	}

	// Rollback: a map issued earlier, as changes in the one held.
	old := testMap(4, db, moved(1004))
	old.Issued = old.Issued.Add(-time.Hour)
	tc.setMap(old)
	eventually(t, 5*time.Second, "the older map is refused", func() bool { return strings.Contains(d.Status().Error, "older than the current one") })
	if v, b := d.Status().MapVersion, lastBase(); v != 3 || b != 3 {
		t.Fatalf("after an older map: version %d applied, %d named; want 3", v, b)
	}
	tc.setMap(testMap(5, db, moved(1005)))
	follows(5, 1005)

	// Another signature: the map is made, and refused by the check every
	// map goes through.
	setAlter(func(delta []byte) { delta[100] ^= 1 })
	tc.setMap(testMap(6, db, moved(1006)))
	eventually(t, 5*time.Second, "the map with another signature is refused", func() bool { return strings.Contains(d.Status().Error, "not signed by the pinned coordinator key") })
	if v, b := d.Status().MapVersion, lastBase(); v != 5 || b != 5 {
		t.Fatalf("after a map with a bad signature: version %d applied, %d named; want 5", v, b)
	}
	setAlter(nil)
	follows(6, 1006)

	// Changes that make another map than the one they are said to make.
	setAlter(func(delta []byte) { delta[40] ^= 1 })
	n, whole := count(), testMap(7, db, moved(1007))
	tc.setMap(whole)
	eventually(t, 5*time.Second, "the map came whole after changes that didn't fit", func() bool { return d.Status().MapVersion == 7 })
	setAlter(nil)
	if got := count(); got != n+1 {
		t.Fatalf("changes that don't fit were sent %d times, want once", got-n)
	}
	if st := d.Status(); st.Error != "" {
		t.Fatalf("status error %q", st.Error)
	}
	tc.setMap(testMap(8, db, moved(1008)))
	eventually(t, 5*time.Second, "the next map came whole", func() bool { return d.Status().MapVersion == 8 })
	if got := count(); got != n+1 {
		t.Fatal("changes were asked for right after some that didn't fit")
	}
}

// The stored map is one to send changes in from the first sync after a
// start on, also when its lease ran out meanwhile and the node goes by none
// of it: known_version 0. Not so when a key it names isn't stored with it.
func TestStoredMapIsNamed(t *testing.T) {
	db := testPeer(t, "db", "10.96.0.9")
	for _, c := range []struct {
		what string
		keys map[string][]byte
		base uint64
	}{
		{"with its keys", map[string][]byte{"db": db.MLKEMStatic}, 4},
		{"without them", nil, 0},
	} {
		t.Run(c.what, func(t *testing.T) {
			tc := newTestCoord(t)
			stored := testMap(4, db)
			stored.Issued, stored.LeaseExpires = stored.Issued.Add(-2*time.Hour), stored.Issued.Add(-time.Hour)
			stored.Peers[0].MLKEMHash, stored.Peers[0].MLKEMStatic = api.KEMHash(db.MLKEMStatic), nil
			sm := tc.pki.sign(stored)
			tc.signed = map[string]*api.SignedNetMap{string(api.MapHash(sm.Payload)): sm}
			tc.setMap(testMap(5, db))

			d := testDaemon(t)
			tc.enroll(d, "laptop", time.Now().Add(week))
			d.st.KEMKeys = c.keys
			ts := newTestSession(t, d)
			if err := ts.newClient(); err != nil {
				t.Fatal(err)
			}
			ts.applyStored(sm)
			if n := len(ts.dp.peerKeys()); n != 0 {
				t.Fatalf("%d peers from a stored map whose lease is over", n)
			}
			go ts.syncLoop(ts.ctx)
			eventually(t, 5*time.Second, "the coordinator's map was applied", func() bool { return len(ts.dp.peerKeys()) == 1 })
			if syncs, _ := tc.calls(); syncs[0].req.KnownVersion != 0 || syncs[0].base != c.base {
				t.Fatalf("the first sync goes by version %d and names map %d; want 0 and %d", syncs[0].req.KnownVersion, syncs[0].base, c.base)
			}
		})
	}
}
