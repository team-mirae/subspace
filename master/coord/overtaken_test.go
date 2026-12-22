// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"errors"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostctl"
	"github.com/team-mirae/subspace/master/store"
)

// The approval of an enrollment or a rename is checked before the commit it
// is for. "user reset-keys" (the keys are not the user's any more) or a
// suspension that commits in between is what counts: no node is enrolled on
// a key that was just taken away, to be there afterwards.
func TestApprovalOvertakenByACutOffChangesNoNode(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	overtake := func(cmd string) {
		coord.SetHookApproved(func() {
			coord.SetHookApproved(nil)
			if out := hostctl.Execute(w.c, hostctl.Request{Cmd: cmd, Args: []string{"alice"}, Caller: "test"}); out.Error != "" {
				t.Error(out.Error)
			}
		})
	}
	defer coord.SetHookApproved(nil)
	sess, u := w.session()

	overtake("user suspend")
	cid, opts, err := w.c.BeginRenameNode(sess, u, mac.result.NodeID, "desk-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.c.RenameOwnNode(sess, u, mac.result.NodeID, "desk-1", w.renameApproval(sess, cid, opts)); !errors.Is(err, auth.ErrSignInFailed) &&
		!errors.Is(err, coord.ErrRenameRefused) {
		t.Errorf("a rename the suspension overtook: %v", err)
	}
	if got := w.nodeRow(mac.result.NodeID).Name; got != "mac" {
		t.Errorf("the node was renamed to %s", got)
	}
	if out := hostctl.Execute(w.c, hostctl.Request{Cmd: "user resume", Args: []string{"alice"}, Caller: "test"}); out.Error != "" {
		t.Fatal(out.Error)
	}

	sess, u = w.session()
	overtake("user reset-keys")
	if err := w.approveNew("theirs", "core", func(code string) error {
		_, err := w.approve(sess, u, code)
		return err
	}); !errors.Is(err, auth.ErrSignInFailed) {
		t.Errorf("an enrollment the reset overtook: %v, want ErrSignInFailed", err)
	}
	w.c.Store.View(func(v *store.View) error {
		if n := store.Filter(v, db.Nodes, func(n *model.Node) bool { return n.Name == "theirs" }); len(n) > 0 {
			t.Error("a node was enrolled on a key that had been taken away")
		}
		return nil
	})
}
