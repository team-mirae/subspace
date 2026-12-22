// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// The account page says whether a rename would be refused before any touch,
// and a refusal says that the name exists. A user asks for a few names at a
// time, whatever the answers: a word list gets nowhere, with most of its
// names free or with none.
func TestNamesAskedForAreLimited(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	w.enroll("hsm-signer", "core")
	bob := model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser},
		EnrollTranches: []string{w.edge.ID}, CreatedAt: time.Now()}
	w.c.Store.Update(host, "user.add", func(tx *store.Tx) error { return store.Insert(tx, db.Users, bob) })
	bobKey := w.registerKey("bob")
	bobbox := w.enrollWith("bobbox", "edge", func(code string) error {
		sess, u := w.sessionAs("bob", bobKey)
		_, err := w.approve(sess, u, code)
		return err
	})
	clk := w.fakeClock()
	sess, u := w.sessionAs("bob", bobKey)
	ask := func(name string) error {
		_, _, err := w.c.BeginRenameNode(sess, u, bobbox.result.NodeID, name)
		return err
	}
	// The name bob is not shown is the 21st of the list.
	for i := range 20 {
		if err := ask(fmt.Sprintf("guess-%d", i)); errors.Is(err, coord.ErrNameTries) || errors.Is(err, coord.ErrNameTaken) {
			t.Fatalf("name %d: %v", i+1, err)
		}
	}
	for _, name := range []string{"hsm-signer", "core", "free-1", "bobbox", "localhost"} {
		if err := ask(name); !errors.Is(err, coord.ErrNameTries) {
			t.Fatalf("%q after 20 names: %v, want the same answer for every name", name, err)
		}
	}
	// Others are not affected.
	asess, au := w.session()
	if _, _, err := w.c.BeginRenameNode(asess, au, mac.result.NodeID, "desk-1"); err != nil {
		t.Fatalf("alice: %v", err)
	}
	// One more every five minutes.
	clk.step(5*time.Minute + time.Second)
	sess, u = w.sessionAs("bob", bobKey)
	if err := ask("hsm-signer"); !errors.Is(err, coord.ErrNameTaken) {
		t.Fatalf("a taken name five minutes later: %v", err)
	}
	if err := ask("free-1"); !errors.Is(err, coord.ErrNameTries) {
		t.Fatalf("and the next: %v", err)
	}
}
