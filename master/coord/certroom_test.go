// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostctl"
	"github.com/team-mirae/subspace/master/store"
)

// revokedOn returns the revoked certificates that the map of n lists.
func (w *world) revokedOn(n *node) []string {
	w.t.Helper()
	m, code := w.sync(n, 0)
	if code != http.StatusOK {
		w.t.Fatalf("%s: sync: %d", n.name, code)
	}
	return m.RevokedSerials
}

// The bounds on certificates and renames never hold up a revocation: with
// every one of them reached, an admin's rename, a transfer, a suspension and
// a deletion go through, and what they revoke is in the maps, all of it.
func TestRevocationsPassAtEveryBound(t *testing.T) {
	const day = 24 * time.Hour
	// fill gives a node 64 valid service certificates and as many revoked
	// ones as go on record besides, and returns the serials of all.
	fill := func(w *world, id string) (all []string) {
		if err := w.c.Store.Update(host, "test", func(tx *store.Tx) error {
			n, _ := store.Get(tx, db.Nodes, id)
			for i := range coord.MaxCertsPerNode - len(n.NodeCerts) {
				c := model.IssuedCert{Serial: fmt.Sprintf("%s%04x", id[:8], i), NotAfter: tx.Now().Add(5 * day)}
				if i < 64 {
					n.ServiceCerts = append(n.ServiceCerts, c)
				} else {
					n.RevokedCerts = append(n.RevokedCerts, c)
				}
			}
			for _, c := range slices.Concat(n.NodeCerts, n.ServiceCerts, n.RevokedCerts) {
				all = append(all, c.Serial)
			}
			return store.Put(tx, db.Nodes, n)
		}); err != nil {
			t.Fatal(err)
		}
		return all
	}
	for _, c := range []struct{ name, cmd string }{
		{"rename", "node rename"}, {"transfer", "node transfer"}, {"quarantine", "node quarantine"}, {"suspension", "user suspend"}, {"deletion", "node delete"},
	} {
		w := setup(t)
		bob := model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser},
			EnrollTranches: []string{w.core.ID, w.cloud.ID}, CreatedAt: time.Now()}
		w.c.Store.Update(host, "user.add", func(tx *store.Tx) error { return store.Insert(tx, db.Users, bob) })
		bobKey := w.registerKey("bob")
		viewer := w.enrollWith("bobbox", "cloud", func(code string) error {
			sess, u := w.sessionAs("bob", bobKey)
			_, err := w.approve(sess, u, code)
			return err
		})
		mac := w.enroll("mac", "core")
		all := fill(w, mac.result.NodeID)
		if code, _ := w.serviceCert(mac, "web"); code == http.StatusOK {
			t.Fatal("the node is not at its bound")
		}
		if _, code := w.rename(mac, api.RenameRequest{Name: "desk-1"}); code != http.StatusTooManyRequests {
			t.Fatalf("the node's own rename at its bound: %d, want 429", code)
		}
		args := map[string][]string{"rename": {"mac", "desk-1"}, "transfer": {"mac", "bob"}, "suspension": {"alice"}}[c.name]
		if args == nil {
			args = []string{"mac"}
		}
		if out := hostctl.Execute(w.c, hostctl.Request{Cmd: c.cmd, Args: args, Caller: "test"}); out.Error != "" {
			t.Fatalf("%s: %s", c.name, out.Error)
		}
		got := w.revokedOn(viewer)
		for _, s := range all {
			if !slices.Contains(got, s) {
				t.Fatalf("%s: certificate %s of the node is not on the list of revoked ones (%d of %d are)", c.name, s, len(got), len(all))
			}
		}
	}
}

// What an owner's nodes write to the journal for service certificates and
// renames has a budget of its own. With it used up those two wait, and
// nothing else does: not a renewal, a sync, or a rename on the account page.
// (What else is not held up: master/db, TestReorderReplayIsBudgeted.)
func TestNodesBudgetHoldsUpNothingElse(t *testing.T) {
	w := setup(t)
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	busy := store.Actor{UserID: w.alice.ID, Host: "node:" + vps.result.NodeID}
	clean := func() {
		w.c.Store.Update(host, "test", func(tx *store.Tx) error {
			n, _ := store.Get(tx, db.Nodes, vps.result.NodeID)
			n.RevokedCerts = nil
			return store.Put(tx, db.Nodes, n)
		})
	}
	for _, size := range []int{20_000, 2_000, 200, 1} {
		clean()
		for i := 0; ; i++ {
			err := w.c.Store.Update(busy, "node.rename", func(tx *store.Tx) error {
				n, _ := store.Get(tx, db.Nodes, vps.result.NodeID)
				n.RevokedCerts = nil
				for k := range size + i%2 {
					n.RevokedCerts = append(n.RevokedCerts, model.IssuedCert{Serial: fmt.Sprintf("%032x", k), NotAfter: tx.Now().Add(time.Minute)})
				}
				return store.Put(tx, db.Nodes, n)
			})
			if errors.Is(err, store.ErrBudget) {
				break
			}
			if err != nil || i > 100 {
				t.Fatalf("commit %d of size %d: %v", i, size, err)
			}
		}
	}
	clean()

	// The other node of the owner waits too, told so in a way that clients
	// take as "later", and keeps the certificate it has. (What was left may
	// do for one more small commit. The limit on calls is ten.)
	var code int
	for range 3 {
		if code, _ = w.serviceCert(mac, "web"); code != http.StatusOK {
			break
		}
	}
	if code != http.StatusTooManyRequests {
		t.Fatalf("service certificate with the budget used up: %d, want 429", code)
	}
	if _, code := w.rename(mac, api.RenameRequest{Name: "desk-1"}); code != http.StatusTooManyRequests {
		t.Fatalf("rename with the budget used up: %d, want 429", code)
	}
	if _, code := w.sync(mac, 0); code != http.StatusOK {
		t.Fatalf("sync after the refusals: %d", code)
	}
	// The owner renames the node on the account page, and the node renews.
	sess, u := w.session()
	cid, opts, err := w.c.BeginRenameNode(sess, u, mac.result.NodeID, "desk-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.c.RenameOwnNode(sess, u, mac.result.NodeID, "desk-1", w.renameApproval(sess, cid, opts)); err != nil {
		t.Fatalf("rename on the account page: %v", err)
	}
	cr, code := w.renew(mac)
	if code != http.StatusOK {
		t.Fatalf("renewal with the budget used up: %d", code)
	}
	mac = w.with(mac, cr)
	if _, code := w.sync(mac, 0); code != http.StatusOK { // records the first use of the new certificate
		t.Fatalf("sync with the renewed certificate: %d", code)
	}
	if n := w.nodeRow(mac.result.NodeID); time.Until(n.PrevCertUntil) > 2*time.Minute {
		t.Fatal("the first use of the renewed certificate was not recorded")
	}
}
