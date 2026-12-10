// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// A node's record names the key that approved its enrollment. That is the
// key whose assertion was made for the request, not the key the approving
// session happened to sign in with.
func TestEnrollRecordsApprovingKey(t *testing.T) {
	w := setup(t)
	second := w.registerKey("alice")
	n := w.enrollWith("laptop", "core", func(code string) error {
		sess, u := w.session()         // signed in with the first key
		w.keyOf.Store(sess.ID, second) // the request is approved with the second
		_, err := w.approve(sess, u, code)
		return err
	})
	var signedIn, approved model.Credential
	var got model.Node
	w.c.Store.View(func(v *store.View) error {
		for _, c := range store.List(v, db.Credentials) {
			switch {
			case bytes.Equal(c.CredentialID, w.key.CredentialID):
				signedIn = c
			case bytes.Equal(c.CredentialID, second.CredentialID):
				approved = c
			}
		}
		got, _ = store.Get(v, db.Nodes, n.result.NodeID)
		return nil
	})
	if signedIn.ID == "" || approved.ID == "" || signedIn.ID == approved.ID {
		t.Fatalf("keys not found: %q %q", signedIn.ID, approved.ID)
	}
	if got.EnrollCredentialID != approved.ID || got.LastCredentialID != approved.ID {
		t.Fatalf("node records enroll key %q and last key %q; the approving key is %q (the session's is %q)",
			got.EnrollCredentialID, got.LastCredentialID, approved.ID, signedIn.ID)
	}
	// The audit row names the same key.
	var actor store.Actor
	store.ReadJournal(w.c.Store, store.Audit, 0, func(a store.AuditEntry) bool {
		if a.Action == "node.enroll" {
			actor = a.Actor
			return false
		}
		return true
	})
	if actor.CredentialID != got.EnrollCredentialID {
		t.Fatalf("audit names key %q, the node row %q", actor.CredentialID, got.EnrollCredentialID)
	}
}
