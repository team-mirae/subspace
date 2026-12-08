// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Finding #67: `user suspend` flipped a flag that each use checked, so
// `user resume` brought back every session cookie (12 hours) and
// registration link (up to 7 days) from before. Suspending now deletes the
// sessions and voids the links.
func TestUserSuspendEndsSessionsAndLinks(t *testing.T) {
	c, _ := relayWorld(t)
	var admin model.User
	now := time.Now().UTC()
	link := func(id byte, user string) db.RegistrationLink {
		return db.RegistrationLink{ID: strings.Repeat(string(rune(id)), 64), UserID: user, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	}
	if err := c.Store.Update(hostActor, "test", func(tx *store.Tx) error {
		admin, _ = userByName(tx, "admin")
		bob := model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleMember}, CreatedAt: now}
		if err := store.Insert(tx, db.Users, bob); err != nil {
			return err
		}
		for _, u := range []model.User{admin, bob} {
			cred := model.Credential{ID: "cred-" + u.Username, UserID: u.ID, RPID: "hyperspace.teammirae.dev", CredentialID: []byte(u.Username),
				COSEAlg: model.COSEAlgES256, PublicKey: []byte{1}, Status: model.CredentialActive, CreatedAt: now}
			if err := store.Insert(tx, db.Credentials, cred); err != nil {
				return err
			}
			for _, sid := range []string{"s1-", "s2-"} {
				if err := store.Insert(tx, db.Sessions, model.Session{ID: sid + u.Username, UserID: u.ID, CredentialID: cred.ID,
					AuthClass: model.AuthClassical, IssuedAt: now, ExpiresAt: now.Add(12 * time.Hour)}); err != nil {
					return err
				}
			}
		}
		if err := store.Insert(tx, db.RegLinks, link('a', admin.ID)); err != nil {
			return err
		}
		return store.Insert(tx, db.RegLinks, link('b', bob.ID))
	}); err != nil {
		t.Fatal(err)
	}

	mustRun(t, c, "user suspend", "admin")
	mustRun(t, c, "user resume", "admin")

	c.Store.View(func(v *store.View) error {
		if u, _ := userByName(v, "admin"); u.Status != model.UserActive {
			t.Errorf("admin after resume: %s", u.Status)
		}
		for _, s := range store.List(v, db.Sessions) {
			if s.UserID == admin.ID {
				t.Errorf("session %s of the suspended user is back after resume", s.ID)
			}
		}
		if n := len(store.List(v, db.Sessions)); n != 2 {
			t.Errorf("%d sessions left, want the other user's 2", n)
		}
		for _, l := range store.List(v, db.RegLinks) {
			if used := !l.UsedAt.IsZero(); used != (l.UserID == admin.ID) {
				t.Errorf("link of user %s: voided %v", l.UserID, used)
			}
		}
		return nil
	})
}
