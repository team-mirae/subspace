// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// `user reset-keys` removes every key of that user (and only theirs), ends
// their sessions and old links, and leaves one fresh registration link.
func TestUserResetKeys(t *testing.T) {
	c, _ := relayWorld(t)
	var admin, bob model.User
	now := time.Now().UTC()
	if err := c.Store.Update(hostActor, "test", func(tx *store.Tx) error {
		admin, _ = userByName(tx, "admin")
		bob = model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser}, CreatedAt: now}
		if err := store.Insert(tx, db.Users, bob); err != nil {
			return err
		}
		for i, u := range []model.User{admin, admin, bob} {
			id := "cred-" + u.Username + string(rune('0'+i))
			cred := model.Credential{ID: id, UserID: u.ID, RPID: "hyperspace.teammirae.dev", CredentialID: []byte(id),
				COSEAlg: model.COSEAlgES256, PublicKey: []byte{1}, Status: model.CredentialActive, CreatedAt: now}
			if err := store.Insert(tx, db.Credentials, cred); err != nil {
				return err
			}
			if err := store.Insert(tx, db.Sessions, model.Session{ID: "s-" + id, UserID: u.ID, CredentialID: cred.ID,
				AuthClass: model.AuthClassical, IssuedAt: now, ExpiresAt: now.Add(12 * time.Hour)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	mustRun(t, c, "user reset-keys", "admin")

	c.Store.View(func(v *store.View) error {
		for _, cr := range store.List(v, db.Credentials) {
			if removed := cr.Status == model.CredentialRemoved; removed != (cr.UserID == admin.ID) {
				t.Errorf("key %s of %s: removed %v", cr.ID, cr.UserID, removed)
			}
		}
		for _, s := range store.List(v, db.Sessions) {
			if s.UserID == admin.ID {
				t.Errorf("session %s survived the reset", s.ID)
			}
		}
		if n := len(store.List(v, db.Sessions)); n != 1 {
			t.Errorf("%d sessions left, want bob's 1", n)
		}
		open := 0
		for _, l := range store.List(v, db.RegLinks) {
			if l.UserID == admin.ID && l.UsedAt.IsZero() {
				open++
			}
		}
		if open != 1 {
			t.Errorf("%d open links for admin, want the new one", open)
		}
		return nil
	})
}
