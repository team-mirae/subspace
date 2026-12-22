// SPDX-License-Identifier: BSD-2-Clause

package auth_test

import (
	"errors"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// An approval is checked before the transaction that makes the change it is
// for, and a commit that comes in between can take away what it rests on:
// the user is suspended, or the key that was touched is removed. A key
// added after that would outlast both. The change asks again when it
// commits.
func TestApprovalOvertakenByACutOffChangesNoKeys(t *testing.T) {
	for what, cutOff := range map[string]func(tx *store.Tx, u model.User, touched string) error{
		"the user suspended": func(tx *store.Tx, u model.User, _ string) error {
			u.Status = model.UserSuspended
			if err := auth.EndUserAccess(tx, u.ID); err != nil {
				return err
			}
			return store.Put(tx, db.Users, u)
		},
		"the key removed": func(tx *store.Tx, _ model.User, touched string) error {
			c, _ := store.Get(tx, db.Credentials, touched)
			c.Status = model.CredentialRemoved
			return store.Put(tx, db.Credentials, c)
		},
	} {
		t.Run(what, func(t *testing.T) {
			e := setup(t)
			k, spare := webauthntest.New(rpID, origin, false), webauthntest.New(rpID, origin, false)
			if _, err := e.register("admin", k); err != nil {
				t.Fatal(err)
			}
			if _, err := e.register("admin", spare); err != nil {
				t.Fatal(err)
			}
			_, sess, err := e.login("admin", k)
			if err != nil {
				t.Fatal(err)
			}
			u := e.user(sess)
			var spareID string
			for _, c := range e.keys(u.ID) {
				if c.ID != sess.CredentialID {
					spareID = c.ID
				}
			}
			overtake := func() {
				auth.SetHookApproved(func() {
					auth.SetHookApproved(nil)
					if err := e.a.Store.Update(host, "test", func(tx *store.Tx) error { return cutOff(tx, u, sess.CredentialID) }); err != nil {
						t.Error(err)
					}
				})
			}
			defer auth.SetHookApproved(nil)

			// Everything is begun before, as whoever is cut off would.
			rid, ropts, err := e.a.BeginRemoveKey(sess, u, spareID)
			if err != nil {
				t.Fatal(err)
			}
			id, opts, ap, apOpts, err := e.a.BeginAddKey(sess, u)
			if err != nil {
				t.Fatal(err)
			}
			mine := webauthntest.New(rpID, origin, false)
			cd, ao := mine.Create(unb64(opts.Challenge), unb64(opts.User.ID))
			var r auth.RegistrationResponse
			r.RawID, r.Type = b64(mine.CredentialID), "public-key"
			r.Response.ClientDataJSON, r.Response.AttestationObject = b64(cd), b64(ao)
			overtake()
			if _, err := e.a.FinishAddKey(sess, id, r, "mine", e.approval(sess, ap, apOpts)); !errors.Is(err, auth.ErrSignInFailed) {
				t.Errorf("adding a key on an approval that was overtaken: %v, want ErrSignInFailed", err)
			}

			// Undone, so the next approval verifies, and overtaken again.
			if what == "the user suspended" {
				if err := e.a.Store.Update(host, "test", func(tx *store.Tx) error { return store.Put(tx, db.Users, u) }); err != nil {
					t.Fatal(err)
				}
				overtake()
				if _, err := e.a.RemoveKey(sess, spareID, e.approval(sess, rid, ropts)); !errors.Is(err, auth.ErrSignInFailed) {
					t.Errorf("removing a key on an approval that was overtaken: %v, want ErrSignInFailed", err)
				}
			}
			for _, c := range e.keys(u.ID) {
				if c.ID != sess.CredentialID && c.ID != spareID {
					t.Errorf("a key was added after %s: %+v", what, c)
				}
				if c.ID == spareID && c.Status != model.CredentialActive {
					t.Errorf("the spare key is %s after %s", c.Status, what)
				}
			}
		})
	}
}
