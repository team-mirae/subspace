// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

func peerNamed(m *api.NetMap, name string) *api.Peer {
	for i := range m.Peers {
		if m.Peers[i].Name == name {
			return &m.Peers[i]
		}
	}
	return nil
}

// Round 11: who a node's peers are, and with what grants, is worked out
// once per snapshot of the store and kept while only live state changes.
// What is kept is the answer of the authorization rules, so it must go
// with everything they read: a commit, and the passing of an expiry.
func TestVisibilityFollowsTheStoreAndTheClock(t *testing.T) {
	w := setup(t)
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	m, _ := w.sync(mac, 0)
	if p := peerNamed(m, "vps"); p == nil || !p.MayOpen {
		t.Fatalf("mac's map before anything: %+v", m.Peers)
	}

	// A change of live state alone: the store is not decoded again, and
	// the map has the new state.
	views, _ := w.c.Counts()
	w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51999})
	m, _ = w.sync(mac, 0)
	if got, _ := w.c.Counts(); got != views {
		t.Errorf("a change of a node's live state decoded the store %d more times", got-views)
	}
	if p := peerNamed(m, "vps"); p == nil || p.PQPort != 51999 {
		t.Fatalf("mac's map after vps reported another port: %+v", p)
	}

	// A commit: a quarantined node is in no map from the next one on, and
	// back when it is active again.
	w.setNodeStatus(vps.result.NodeID, model.NodeQuarantined)
	if m, _ = w.sync(mac, 0); peerNamed(m, "vps") != nil {
		t.Fatal("a quarantined node is still a peer: its place in the map outlived the commit")
	}
	w.setNodeStatus(vps.result.NodeID, model.NodeActive)
	if m, _ = w.sync(mac, 0); peerNamed(m, "vps") == nil {
		t.Fatal("a node that is active again is not a peer")
	}

	// Time alone: a pinhole lets vps open a port on mac for an hour. Live
	// state changes while it stands (the same snapshot serves), and nothing
	// is committed when it ends.
	now := time.Now()
	if err := w.c.Store.Update(host, "pinhole.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Pinholes, model.Pinhole{ID: db.NewID(), FromNodeID: vps.result.NodeID, ToNodeID: mac.result.NodeID,
			Ports: []model.PortRange{{Proto: "tcp", From: 5000, To: 5000}}, Reason: "test pinhole", CreatedBy: w.alice.ID,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	w.setNow(func() time.Time { return now.Add(30 * time.Minute) })
	vm, _ := w.sync(vps, 0)
	if p := peerNamed(vm, "mac"); p == nil || !p.MayOpen || len(p.Ports) != 1 || p.Ports[0].From != 5000 {
		t.Fatalf("vps's map with the pinhole: %+v", p)
	}
	mm, _ := w.sync(mac, 0)
	if len(mm.Inbound) != 1 || len(mm.Inbound[0].Ports) != 1 {
		t.Fatalf("mac admits %+v with the pinhole", mm.Inbound)
	}
	w.syncWith(mac, api.SyncRequest{WGPort: 51820, PQPort: 51998})
	w.setNow(func() time.Time { return now.Add(59 * time.Minute) })
	if vm, _ = w.sync(vps, 0); !peerNamed(vm, "mac").MayOpen {
		t.Fatal("the pinhole ended early")
	}
	w.setNow(func() time.Time { return now.Add(61 * time.Minute) })
	vm, _ = w.sync(vps, 0)
	if p := peerNamed(vm, "mac"); p == nil || p.MayOpen || len(p.Ports) != 0 {
		t.Fatalf("vps's map after the pinhole ended: %+v (the grant outlived its expiry)", p)
	}
	if mm, _ = w.sync(mac, 0); len(mm.Inbound) != 0 {
		t.Fatalf("mac still admits %+v after the pinhole ended", mm.Inbound)
	}
}
