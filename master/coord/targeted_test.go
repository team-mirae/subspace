// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Round 11: every change of any node's live state had every waiting sync
// build its node's whole map, to find it the same. A waiting sync now
// builds for a change that can show in its map (its own state, or a
// peer's), and for everything that is no such change as before: a commit,
// an expiry, a new ticket key.
func TestLiveStateChangeBuildsOnlyTheMapsItShowsIn(t *testing.T) {
	w := setup(t)
	bob := model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser},
		EnrollTranches: []string{w.edge.ID}, CreatedAt: time.Now()}
	w.c.Store.Update(host, "user.add", func(tx *store.Tx) error { return store.Insert(tx, db.Users, bob) })
	bobKey := w.registerKey("bob")
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	box := w.enrollWith("box-1", "edge", func(code string) error {
		sess, u := w.sessionAs("bob", bobKey)
		_, err := w.approve(sess, u, code)
		return err
	})
	w.sync(box, 0)
	w.sync(vps, 0)
	held, _ := w.sync(mac, 0)
	if peerNamed(held, "vps") == nil || peerNamed(held, "box-1") != nil {
		t.Fatalf("mac's peers: want vps and not another user's box: %+v", held.Peers)
	}
	// wait starts mac's sync holding its map and returns what it answers.
	wait := func(poll time.Duration) chan struct {
		m    *api.NetMap
		code int
	} {
		w.c.LongPoll = poll
		done := make(chan struct {
			m    *api.NetMap
			code int
		}, 1)
		go func() {
			m, code := w.sync(mac, held.Version)
			done <- struct {
				m    *api.NetMap
				code int
			}{m, code}
		}()
		time.Sleep(100 * time.Millisecond) // let it start waiting
		return done
	}

	// A node that is in no part of mac's map changes its state: mac's sync
	// is woken, builds nothing, and waits on.
	done := wait(500 * time.Millisecond)
	_, before := w.c.Counts()
	if m, code := w.syncWith(box, api.SyncRequest{WGPort: 40000, PQPort: 40001}); code != http.StatusOK || m == nil {
		t.Fatalf("box's own sync: %d", code)
	}
	if r := <-done; r.code != http.StatusNoContent {
		t.Fatalf("mac's sync through a change of a node it doesn't see: %d, want 204", r.code)
	}
	if _, after := w.c.Counts(); after-before != 1 { // box's own
		t.Errorf("a change of box's state built %d maps, want box's alone", after-before)
	}

	// A peer's state changes: mac has its new map at once.
	done = wait(5 * time.Second)
	start := time.Now()
	w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51999})
	r := <-done
	if r.code != http.StatusOK || peerNamed(r.m, "vps").PQPort != 51999 || time.Since(start) > 2*time.Second {
		t.Fatalf("mac's sync after its peer changed: %d after %v", r.code, time.Since(start))
	}
	held = r.m

	// Its own state, where its own map shows it (the address it is seen
	// at): the sync that reports it brings the map, as before.
	w.from(mac, "203.0.113.9:41000")
	if m, code := w.sync(mac, held.Version); code != http.StatusOK || m.Self.PublicAddr.String() != "203.0.113.9" {
		t.Fatalf("mac's sync from another address: %d", code)
	} else {
		held = m
	}

	// A commit that changes its map reaches it at once, and so does a new
	// ticket key, whatever happened to live state in between.
	done = wait(5 * time.Second)
	w.syncWith(box, api.SyncRequest{WGPort: 40002, PQPort: 40001})
	w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined)
	if r = <-done; r.code != http.StatusOK || peerNamed(r.m, "vps") != nil {
		t.Fatalf("mac's sync after its peer was quarantined: %d", r.code)
	}
	held = r.m
	done = wait(5 * time.Second)
	if err := w.c.RotateTicketKey(host, 0); err != nil {
		t.Fatal(err)
	}
	if r = <-done; r.code != http.StatusOK || r.m.Version == held.Version {
		t.Fatalf("mac's sync after the ticket key was replaced: %d", r.code)
	}
	held = r.m

	// An expiry with nothing committed: a pinhole from vps to mac ends,
	// and mac, waiting, is sent the map without it.
	w.setNodeStatus(vps.result.NodeID, model.NodeActive)
	clock := w.fakeClock()
	if err := w.c.Store.Update(host, "pinhole.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Pinholes, model.Pinhole{ID: db.NewID(), FromNodeID: vps.result.NodeID, ToNodeID: mac.result.NodeID,
			Ports: []model.PortRange{{Proto: "tcp", From: 5000, To: 5000}}, Reason: "test pinhole", CreatedBy: w.alice.ID,
			CreatedAt: clock.Now(), ExpiresAt: clock.Now().Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	if held, _ = w.sync(mac, 0); len(held.Inbound) != 1 {
		t.Fatalf("mac's map with a pinhole from vps: %+v", held.Inbound)
	}
	stop := make(chan struct{})
	defer close(stop)
	go w.c.RunExpiries(stop)
	done = wait(5 * time.Second)
	clock.step(61 * time.Minute)
	w.touch(0) // has RunExpiries look at the clock again
	if r = <-done; r.code != http.StatusOK || len(r.m.Inbound) != 0 {
		t.Fatalf("mac's sync after the pinhole ended: %d, admits %+v", r.code, r.m)
	}
}
