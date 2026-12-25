// SPDX-License-Identifier: BSD-2-Clause

package auth_test

import (
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// A backup holds the sessions and the registration links of its moment.
// Which of them were ended or used since, the restored store can't know: it
// takes none of them. The users and their keys are as they were.
func TestRestoreEndsSessionsAndLinks(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	if _, err := e.register("admin", k); err != nil {
		t.Fatal(err)
	}
	session, _, err := e.login("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	link, _, err := e.a.NewRegistrationLink(host, "admin", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	backup, info, err := e.a.Store.Backup()
	if err != nil {
		t.Fatal(err)
	}
	// After the backup the link is used, and the user's access ended.
	e.now = e.now.Add(time.Minute)
	if _, err := e.registerWith(tokenOf(link), webauthntest.New(rpID, origin, true)); err != nil {
		t.Fatal(err)
	}
	if err := e.a.Store.Update(host, "end", func(tx *store.Tx) error {
		u := store.Filter(tx, db.Users, func(u *model.User) bool { return u.Username == "admin" })[0]
		return auth.EndUserAccess(tx, u.ID)
	}); err != nil {
		t.Fatal(err)
	}

	// The restore, as the command does it.
	e.now = e.now.Add(time.Hour)
	dir := t.TempDir()
	if _, err := store.RestoreSnapshot(dir, db.Schema, backup); err != nil {
		t.Fatal(err)
	}
	s, _, err := store.Open(dir, db.Schema, store.Options{Now: func() time.Time { return e.now }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := db.MarkRestored(s, host, info.Seq); err != nil {
		t.Fatal(err)
	}
	a := auth.New(s, &webauthn.Config{RPID: rpID, Origin: origin, RequireUV: true}, e.a.Env, origin)
	a.Now = func() time.Time { return e.now }
	if _, u, err := a.Session(session); err == nil {
		t.Errorf("a session of the backup is good after the restore, for %s", u.Username)
	}
	e.a = a
	if _, err := e.registerWith(tokenOf(link), webauthntest.New(rpID, origin, false)); err == nil {
		t.Error("a registration link of the backup registers a key after the restore")
	}
	if _, _, err := e.login("admin", k); err != nil {
		t.Errorf("the user's key after the restore: %v", err)
	}
}
