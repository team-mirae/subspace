// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// holdWorld is a store with one user and tranches made by the test, on a
// clock the test moves.
type holdWorld struct {
	t     *testing.T
	s     *store.Store
	admin model.User
	now   time.Time
	keys  byte
}

func newHoldWorld(t *testing.T) *holdWorld {
	t.Helper()
	w := &holdWorld{t: t, now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
	s, _, err := store.Open(t.TempDir(), db.Schema, store.Options{Now: func() time.Time { return w.now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	w.s = s
	w.admin, err = db.Init(s, host, validate.Deployment{ControlHost: "c.example.com", RPID: "example.com", MeshDomain: "mesh.internal",
		GateDomain: "gate.example.org", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/16")}}, "alice", db.HardwareKeysWarn)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *holdWorld) tranche(name string, level int, subnet string) model.Tranche {
	w.t.Helper()
	tr := model.Tranche{ID: db.NewID(), Name: name, Level: level, Subnet4: netip.MustParsePrefix(subnet), CreatedAt: w.now}
	if err := w.s.Update(host, "tranche.add", func(tx *store.Tx) error {
		if err := store.Insert(tx, db.Tranches, tr); err != nil {
			return err
		}
		w.admin.EnrollTranches = append(w.admin.EnrollTranches, tr.ID)
		return store.Put(tx, db.Users, w.admin)
	}); err != nil {
		w.t.Fatal(err)
	}
	return tr
}

// add enrolls a node into tr as the enrollment does: an address from the
// allocator, then the row.
func (w *holdWorld) add(tr model.Tranche, name string) (model.Node, error) {
	var n model.Node
	err := w.s.Update(host, "node.enroll", func(tx *store.Tx) error {
		ip, err := coord.AllocIP4(tx, tr)
		if err != nil {
			return err
		}
		w.keys++
		n = model.Node{ID: db.NewID(), OwnerUserID: w.admin.ID, TrancheID: tr.ID, Name: name, MeshIP4: ip,
			WGPublicKey: bytes.Repeat([]byte{w.keys}, 32), MLKEMStatic: bytes.Repeat([]byte{w.keys}, model.KEMPublicKeySize),
			KeyExpiresAt: w.now.Add(time.Hour), Status: model.NodeActive, CreatedAt: w.now}
		return store.Insert(tx, db.Nodes, n)
	})
	return n, err
}

func (w *holdWorld) mustAdd(tr model.Tranche, name string) model.Node {
	w.t.Helper()
	n, err := w.add(tr, name)
	if err != nil {
		w.t.Fatal(err)
	}
	return n
}

// del deletes a node as `master node delete` does.
func (w *holdWorld) del(n model.Node) {
	w.t.Helper()
	if err := w.s.Update(host, "node.delete", func(tx *store.Tx) error {
		cur, _ := store.Get(tx, db.Nodes, n.ID)
		if err := coord.RetireNode(tx, cur); err != nil {
			return err
		}
		return store.Delete(tx, db.Nodes, n.ID)
	}); err != nil {
		w.t.Fatal(err)
	}
}

// move moves a node to tr as `master node demote` does.
func (w *holdWorld) move(n model.Node, tr model.Tranche) model.Node {
	w.t.Helper()
	var out model.Node
	if err := w.s.Update(host, "node.demote", func(tx *store.Tx) error {
		cur, _ := store.Get(tx, db.Nodes, n.ID)
		ip, err := coord.AllocIP4(tx, tr)
		if err != nil {
			return err
		}
		coord.HoldIP4(&cur, tx.Now())
		cur.TrancheID, cur.MeshIP4 = tr.ID, ip
		out = cur
		return store.Put(tx, db.Nodes, cur)
	}); err != nil {
		w.t.Fatal(err)
	}
	return out
}

// A deleted node's address is given to no other node for a map lease, also
// when it is the only one left: the enrollment is refused then, and works
// again once the hold is over.
func TestFreedAddressIsHeld(t *testing.T) {
	w := newHoldWorld(t)
	small := w.tranche("small", 5, "10.77.2.0/29") // six hosts
	var ns []model.Node
	for i := range 6 {
		ns = append(ns, w.mustAdd(small, fmt.Sprintf("n%d", i)))
	}
	gone := ns[2]
	w.del(gone)
	if n, err := w.add(small, "fresh"); err == nil {
		t.Fatalf("a full tranche gave %v, just freed by %s, to the next node", n.MeshIP4, gone.Name)
	} else if !strings.Contains(err.Error(), "kept out of use") {
		t.Fatalf("refusal does not say why: %v", err)
	}
	w.now = w.now.Add(coord.AddrHold - time.Minute)
	if n, err := w.add(small, "fresh"); err == nil {
		t.Fatalf("address %v reused before the hold ended", n.MeshIP4)
	}
	w.now = w.now.Add(2 * time.Minute)
	n, err := w.add(small, "fresh")
	if err != nil || n.MeshIP4 != gone.MeshIP4 {
		t.Fatalf("after the hold: %v %v, want %v", n.MeshIP4, err, gone.MeshIP4)
	}
}

// Cycling enrollments through a tranche with room never lands a new node
// on an address freed within the hold: the round robin skips it.
func TestFreedAddressSkippedByRoundRobin(t *testing.T) {
	w := newHoldWorld(t)
	roomy := w.tranche("roomy", 6, "10.77.3.0/28") // fourteen hosts
	server := w.mustAdd(roomy, "server")
	w.mustAdd(roomy, "other")
	w.del(server)
	for i := range 40 {
		n, err := w.add(roomy, "probe")
		if err != nil {
			// Every other address is held by the probes deleted so far.
			if !strings.Contains(err.Error(), "kept out of use") {
				t.Fatal(err)
			}
			return
		}
		if n.MeshIP4 == server.MeshIP4 {
			t.Fatalf("cycle %d: a new node got %v, freed by %s within the hold", i+1, n.MeshIP4, server.Name)
		}
		w.del(n)
	}
	t.Fatal("forty probes in a /28 never ran out of addresses: nothing is held")
}

// A node moved to another tranche leaves its address held too, and a node
// deleted soon after a move leaves both behind.
func TestMovedNodeAddressIsHeld(t *testing.T) {
	w := newHoldWorld(t)
	a := w.tranche("a", 5, "10.77.4.0/30") // two hosts
	b := w.tranche("b", 6, "10.77.5.0/30")
	n1 := w.mustAdd(a, "n1")
	w.mustAdd(a, "n2")
	moved := w.move(n1, b)
	if len(moved.HeldIP4) != 1 || moved.HeldIP4[0].IP != n1.MeshIP4 {
		t.Fatalf("held after the move: %+v", moved.HeldIP4)
	}
	if n, err := w.add(a, "n3"); err == nil {
		t.Fatalf("%v, just left by a moved node, went to the next node", n.MeshIP4)
	}
	// Deleted while the hold runs: the tombstone carries both addresses.
	w.now = w.now.Add(time.Hour)
	w.del(moved)
	w.now = w.now.Add(coord.AddrHold - 2*time.Hour) // the move's own hold is not over yet
	if n, err := w.add(a, "n3"); err == nil {
		t.Fatalf("%v reused after the node was deleted", n.MeshIP4)
	}
	w.mustAdd(b, "n4") // b's other address was free all along
	if n, err := w.add(b, "n5"); err == nil {
		t.Fatalf("%v, the deleted node's last address, reused", n.MeshIP4)
	}
	w.now = w.now.Add(coord.AddrHold)
	w.mustAdd(a, "n3")
	w.mustAdd(b, "n5")
}

// A tombstone written before addresses were recorded holds nothing: the
// store opens and allocates as before.
func TestOldTombstoneHoldsNoAddress(t *testing.T) {
	w := newHoldWorld(t)
	small := w.tranche("small", 5, "10.77.2.0/30")
	n1 := w.mustAdd(small, "n1")
	w.mustAdd(small, "n2")
	if err := w.s.Update(host, "node.delete", func(tx *store.Tx) error {
		if err := store.Put(tx, db.Tombstones, db.TombstoneRow{NodeID: n1.ID, NodeName: n1.Name, WGPublicKey: n1.WGPublicKey,
			TrancheID: n1.TrancheID, DeletedAt: w.now, Until: w.now.Add(coord.AddrHold)}); err != nil {
			return err
		}
		return store.Delete(tx, db.Nodes, n1.ID)
	}); err != nil {
		t.Fatal(err)
	}
	if n := w.mustAdd(small, "n3"); n.MeshIP4 != n1.MeshIP4 {
		t.Fatalf("got %v", n.MeshIP4)
	}
}

// A restored store doesn't know the nodes that were enrolled after its backup.
// Their addresses don't go to the next nodes, whatever the size of the tranche
// and also in one that doesn't say which address it gave out last; and no
// address is lost to the tranche by it.
func TestAddressesAfterRestore(t *testing.T) {
	w := newHoldWorld(t)
	trs := []model.Tranche{w.tranche("core", 1, "10.77.16.0/20"), w.tranche("old", 5, "10.77.3.0/24"), w.tranche("small", 6, "10.77.2.0/28"), w.tranche("empty", 7, "10.77.4.0/24")}
	for i := range 2 {
		for _, tr := range trs[:3] {
			w.mustAdd(tr, fmt.Sprintf("%s-%d", tr.Name, i))
		}
	}
	if err := w.s.Update(host, "old", func(tx *store.Tx) error {
		old, _ := store.Get(tx, db.Tranches, trs[1].ID)
		old.LastIP4 = netip.Addr{}
		return store.Put(tx, db.Tranches, old)
	}); err != nil {
		t.Fatal(err)
	}
	backup, info, err := w.s.Backup()
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(name string) map[netip.Addr]string {
		got := map[netip.Addr]string{}
		for i := range 3 {
			for _, tr := range trs {
				n := w.mustAdd(tr, fmt.Sprintf("%s-%s-%d", name, tr.Name, i))
				got[n.MeshIP4] = n.Name
			}
		}
		return got
	}
	lost := enroll("lost")

	dir := t.TempDir()
	if _, err := store.RestoreSnapshot(dir, db.Schema, backup); err != nil {
		t.Fatal(err)
	}
	s, _, err := store.Open(dir, db.Schema, store.Options{Now: func() time.Time { return w.now }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if asIs, err := db.MarkRestored(s, host, info.Seq); err != nil || len(asIs) > 0 {
		t.Fatal(err, asIs)
	}
	w.s = s
	for ip, name := range enroll("new") {
		if was, ok := lost[ip]; ok {
			t.Errorf("%s got %v, which %s had before the restore", name, ip, was)
		}
	}
	for i := range 14 - 5 {
		w.mustAdd(trs[2], fmt.Sprintf("more-%d", i))
	}
	if n, err := w.add(trs[2], "full"); err == nil {
		t.Errorf("a fifteenth node in a tranche of fourteen addresses: %v", n.MeshIP4)
	}
}

// The same backup restored more than once: what one restored store gave its
// new nodes isn't what the next one starts with.
func TestAddressesAfterRestoringTwice(t *testing.T) {
	w := newHoldWorld(t)
	tr := w.tranche("core", 1, "10.77.128.0/17")
	w.mustAdd(tr, "before")
	backup, info, err := w.s.Backup()
	if err != nil {
		t.Fatal(err)
	}
	first := map[netip.Addr]bool{}
	for range 8 {
		dir := t.TempDir()
		if _, err := store.RestoreSnapshot(dir, db.Schema, backup); err != nil {
			t.Fatal(err)
		}
		s, _, err := store.Open(dir, db.Schema, store.Options{Now: func() time.Time { return w.now }})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if asIs, err := db.MarkRestored(s, host, info.Seq); err != nil || len(asIs) > 0 {
			t.Fatal(err, asIs)
		}
		w.s = s
		first[w.mustAdd(tr, "after").MeshIP4] = true
	}
	if len(first) == 1 {
		t.Errorf("eight restores of one backup, and the first new node gets the same address after each: %v", first)
	}
}
