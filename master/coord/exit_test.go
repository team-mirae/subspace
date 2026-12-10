// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"slices"
	"testing"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

func exitPeer(m *api.NetMap, name string) *api.Peer {
	for i := range m.Peers {
		if m.Peers[i].Name == name {
			return &m.Peers[i]
		}
	}
	return nil
}

// An exit node (Node.ExitUsers) and the nodes of its users are peers even
// where no rule lets either open connections to the other; the exit learns
// their addresses (ExitClients) and nothing more, and a restricted node
// gets no exit.
func TestExitNode(t *testing.T) {
	w := setup(t)
	gw, gate := w.enrollGate("gw1")
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	svc := model.User{ID: db.NewID(), Username: "svc-gw", Status: model.UserActive, Roles: []string{model.RoleService}, EnrollTranches: []string{gate.ID}}
	edit := func(f func(tx *store.Tx) error) {
		t.Helper()
		if err := w.c.Store.Update(host, "test", f); err != nil {
			t.Fatal(err)
		}
	}
	node := func(tx *store.Tx, n *node) model.Node {
		v, _ := store.Get(tx, db.Nodes, n.result.NodeID)
		return v
	}
	edit(func(tx *store.Tx) error {
		if err := store.Insert(tx, db.Users, svc); err != nil {
			return err
		}
		g := node(tx, gw)
		g.OwnerUserID = svc.ID
		return store.Put(tx, db.Nodes, g)
	})
	cr, code := w.renew(gw)
	if code != 200 {
		t.Fatalf("renew after the transfer: %d", code)
	}
	gw = w.with(gw, cr)
	m, _ := w.sync(mac, 0)
	if exitPeer(m, "gw1") != nil {
		t.Fatal("mac sees the gate node of another owner without an exit")
	}

	edit(func(tx *store.Tx) error {
		g := node(tx, gw)
		g.ExitUsers = []string{w.alice.ID}
		return store.Put(tx, db.Nodes, g)
	})
	m, _ = w.sync(mac, 0)
	p := exitPeer(m, "gw1")
	if p == nil || !p.Exit || p.MayOpen || len(p.WGPublicKey) == 0 {
		t.Fatalf("mac's exit peer: %+v", p)
	}
	var gm *api.NetMap
	gm, code = w.sync(gw, 0)
	if gm == nil {
		t.Fatalf("gate node sync: %d", code)
	}
	if !gm.Self.Exit {
		t.Error("the exit's map doesn't say it is one")
	}
	macIP, vpsIP := m.Self.MeshIP4, func() api.Self { v, _ := w.sync(vps, 0); return v.Self }().MeshIP4
	if !slices.Contains(gm.ExitClients, macIP) || !slices.Contains(gm.ExitClients, vpsIP) {
		t.Errorf("exit clients %v, want %v and %v", gm.ExitClients, macIP, vpsIP)
	}
	for _, r := range gm.Inbound {
		for _, src := range r.Sources {
			if src.Addr() == macIP {
				t.Errorf("being an exit opened the gate node to mac: %+v", r)
			}
		}
	}

	edit(func(tx *store.Tx) error {
		v := node(tx, vps)
		v.RestrictScope = "self"
		return store.Put(tx, db.Nodes, v)
	})
	gm, _ = w.sync(gw, 0)
	if slices.Contains(gm.ExitClients, vpsIP) {
		t.Error("a restricted node may use the exit")
	}
	if v, _ := w.sync(vps, 0); exitPeer(v, "gw1") != nil {
		t.Error("a restricted node got the exit peer")
	}

	edit(func(tx *store.Tx) error {
		g := node(tx, gw)
		g.ExitUsers = nil
		return store.Put(tx, db.Nodes, g)
	})
	if m, _ = w.sync(mac, 0); exitPeer(m, "gw1") != nil {
		t.Error("the exit peer stayed after the exit was turned off")
	}
	if gm, _ = w.sync(gw, 0); gm.Self.Exit || len(gm.ExitClients) != 0 {
		t.Errorf("exit off: self.exit %v, clients %v", gm.Self.Exit, gm.ExitClients)
	}
}
