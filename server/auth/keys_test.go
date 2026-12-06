// SPDX-License-Identifier: BSD-2-Clause

package auth_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/auth"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
	"github.com/team-mirae/subspace/server/webauthn/webauthntest"
)

// addKey registers another key for the session's user.
func (e *env) addKey(sess model.Session, k *webauthntest.Key, nickname string) (model.Credential, error) {
	e.t.Helper()
	id, opts, ap, apOpts, err := e.a.BeginAddKey(sess, e.user(sess))
	if err != nil {
		return model.Credential{}, err
	}
	cd, ao := k.Create(unb64(opts.Challenge), unb64(opts.User.ID))
	var r auth.RegistrationResponse
	r.RawID, r.Type = b64(k.CredentialID), "public-key"
	r.Response.ClientDataJSON, r.Response.AttestationObject = b64(cd), b64(ao)
	return e.a.FinishAddKey(sess, id, r, nickname, e.approval(sess, ap, apOpts))
}

func (e *env) keys(userID string) []model.Credential {
	var ks []model.Credential
	e.a.Store.View(func(v *store.View) error { ks = e.a.Keys(v, userID); return nil })
	return ks
}

func (e *env) cred(id string) model.Credential {
	var c model.Credential
	e.a.Store.View(func(v *store.View) error { c, _ = store.Get(v, db.Credentials, id); return nil })
	return c
}

func (e *env) lastAudit() store.AuditEntry {
	var a store.AuditEntry
	e.a.Store.View(func(v *store.View) error {
		all := func() []store.AuditEntry { a, _ := store.ListJournal(e.a.Store, store.Audit); return a }()
		a = all[len(all)-1]
		return nil
	})
	return a
}

// twoKeys registers admin with k1, signs in, adds k2, and returns both.
func (e *env) twoKeys() (k1, k2 *webauthntest.Key, c1, c2 model.Credential, tok string, sess model.Session) {
	e.t.Helper()
	k1, k2 = webauthntest.New(rpID, origin, false), webauthntest.New(rpID, origin, true)
	c1, err := e.register("admin", k1)
	if err != nil {
		e.t.Fatal(err)
	}
	if tok, sess, err = e.login("admin", k1); err != nil {
		e.t.Fatal(err)
	}
	if c2, err = e.addKey(sess, k2, "backup"); err != nil {
		e.t.Fatal(err)
	}
	return
}

func TestRenameKey(t *testing.T) {
	e := setup(t)
	_, _, c1, _, _, sess := e.twoKeys()

	c, err := e.a.RenameKey(sess, c1.ID, "  yubikey blue \t")
	if err != nil || c.Nickname != "yubikey blue" || e.cred(c1.ID).Nickname != "yubikey blue" {
		t.Fatalf("rename: %v %q", err, c.Nickname)
	}
	if a := e.lastAudit(); a.Action != "credential.rename" || a.Actor.UserID != sess.UserID || a.Actor.CredentialID != sess.CredentialID {
		t.Fatalf("audit: %+v", a)
	}
	// 64 characters (not bytes) is the limit.
	if _, err := e.a.RenameKey(sess, c1.ID, strings.Repeat("키", 64)); err != nil {
		t.Fatalf("64 characters: %v", err)
	}
	// Empty clears the nickname; the label falls back to key-xxxxxx.
	if c, err := e.a.RenameKey(sess, c1.ID, "   "); err != nil || c.Nickname != "" || c.Label() != model.CredentialLabel(c1.ID, "") {
		t.Fatalf("clear: %v %+v", err, c)
	}
	// No step-up needed.
	e.now = e.now.Add(auth.StepUpWindow + time.Minute)
	if _, err := e.a.RenameKey(sess, c1.ID, "later"); err != nil {
		t.Fatalf("rename on a stale session: %v", err)
	}
	for _, bad := range []string{strings.Repeat("x", 65), "tab\tinside", "new\nline", "nul\x00", "bell\a", "line\u2028sep", "bad utf8 \xff"} {
		if _, err := e.a.RenameKey(sess, c1.ID, bad); !errors.Is(err, auth.ErrBadNickname) {
			t.Errorf("nickname %q: %v", bad, err)
		}
	}
	if e.cred(c1.ID).Nickname != "later" {
		t.Fatal("refused rename changed the key")
	}
}

func TestKeyActionsOnlyForOwner(t *testing.T) {
	e := setup(t)
	_, _, c1, _, _, _ := e.twoKeys()

	// A second user with their own key.
	if err := e.a.Store.Update(host, "user.create", func(tx *store.Tx) error {
		return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: "bob", Roles: []string{model.RoleMember}, Status: model.UserActive, CreatedAt: tx.Now()})
	}); err != nil {
		t.Fatal(err)
	}
	kb := webauthntest.New(rpID, origin, false)
	if _, err := e.register("bob", kb); err != nil {
		t.Fatal(err)
	}
	_, bob, err := e.login("bob", kb)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.RenameKey(bob, c1.ID, "mine now"); !errors.Is(err, auth.ErrNoKey) {
		t.Fatalf("rename someone else's key: %v", err)
	}
	if _, err := e.removeKey(bob, c1.ID); !errors.Is(err, auth.ErrNoKey) {
		t.Fatalf("remove someone else's key: %v", err)
	}
	if err := e.a.ReorderKeys(bob, []string{c1.ID}); !errors.Is(err, auth.ErrKeysChanged) {
		t.Fatalf("reorder with someone else's key: %v", err)
	}
	if _, err := e.a.RenameKey(bob, "no-such-id", "x"); !errors.Is(err, auth.ErrNoKey) {
		t.Fatalf("rename unknown key: %v", err)
	}
	if c := e.cred(c1.ID); c.Nickname != "test key" || c.Status != model.CredentialActive {
		t.Fatalf("other user's key changed: %+v", c)
	}
}

func TestReorderKeys(t *testing.T) {
	e := setup(t)
	k1, _, c1, c2, _, sess := e.twoKeys()
	ids := func() []string {
		var out []string
		for _, c := range e.keys(sess.UserID) {
			out = append(out, c.ID)
		}
		return out
	}
	if got := ids(); len(got) != 2 || got[0] != c1.ID || got[1] != c2.ID {
		t.Fatalf("initial order: %v", got)
	}
	if err := e.a.ReorderKeys(sess, []string{c2.ID, c1.ID}); err != nil {
		t.Fatal(err)
	}
	if got := ids(); got[0] != c2.ID || got[1] != c1.ID {
		t.Fatalf("after reorder: %v", got)
	}
	if a := e.lastAudit(); a.Action != "credential.reorder" {
		t.Fatalf("audit: %+v", a)
	}
	// A new key goes last.
	_, fresh, _ := e.login("admin", k1)
	c3, err := e.addKey(fresh, webauthntest.New(rpID, origin, false), "third")
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(); len(got) != 3 || got[2] != c3.ID {
		t.Fatalf("new key not last: %v", got)
	}
	// The list must be exactly the user's keys.
	for name, bad := range map[string][]string{
		"missing":  {c1.ID, c2.ID},
		"repeated": {c1.ID, c1.ID, c2.ID},
		"unknown":  {c1.ID, c2.ID, "nope"},
		"empty":    nil,
	} {
		if err := e.a.ReorderKeys(sess, bad); !errors.Is(err, auth.ErrKeysChanged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Removed keys aren't part of the order.
	if _, err := e.removeKey(fresh, c3.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.a.ReorderKeys(sess, []string{c1.ID, c2.ID}); err != nil {
		t.Fatalf("reorder after removal: %v", err)
	}
	// Ties (keys from before ordering) fall back to CreatedAt.
	cs := []model.Credential{{ID: "b", CreatedAt: e.now}, {ID: "a", CreatedAt: e.now.Add(time.Second)}, {ID: "c", Position: 1}}
	model.SortCredentials(cs)
	if cs[0].ID != "b" || cs[1].ID != "a" || cs[2].ID != "c" {
		t.Fatalf("tie order: %v %v %v", cs[0].ID, cs[1].ID, cs[2].ID)
	}
}

func TestRemoveKey(t *testing.T) {
	e := setup(t)
	k1, k2, c1, c2, tok1, sess := e.twoKeys()

	// Needs an assertion made for removing this key: a fresh session alone
	// let anyone holding its cookie remove the user's other keys (round-8
	// #210), and one made for another key doesn't do.
	if _, err := e.a.RemoveKey(sess, c2.ID, auth.Approval{}); !errors.Is(err, auth.ErrApprovalNeeded) {
		t.Fatalf("removed without an approval: %v", err)
	}
	ap, opts, _ := e.a.BeginRemoveKey(sess, e.user(sess), c1.ID)
	if _, err := e.a.RemoveKey(sess, c2.ID, e.approval(sess, ap, opts)); !errors.Is(err, auth.ErrBoundMismatch) {
		t.Fatalf("an approval to remove one key removed another: %v", err)
	}
	if e.cred(c2.ID).Status != model.CredentialActive {
		t.Fatal("key removed")
	}
	e.now = e.now.Add(auth.StepUpWindow + time.Second) // freshness is not needed
	tok2, sess2, err := e.login("admin", k2)
	if err != nil {
		t.Fatal(err)
	}

	// Remove k1, which signed in the first session: that session ends, the
	// requesting one (signed in with k2) doesn't.
	signedOut, err := e.removeKey(sess2, c1.ID)
	if err != nil || signedOut {
		t.Fatalf("remove: %v signedOut=%v", err, signedOut)
	}
	if a := e.lastAudit(); a.Action != "credential.remove" || a.Actor.CredentialID != c2.ID {
		t.Fatalf("audit: %+v", a)
	}
	if _, _, err := e.a.Session(tok1); !errors.Is(err, auth.ErrNoSession) {
		t.Fatal("session signed in with the removed key survives")
	}
	if _, _, err := e.a.Session(tok2); err != nil {
		t.Fatalf("requesting session ended: %v", err)
	}
	// The row is kept, marked removed, and drops out of the key list, the
	// sign-in allow list and further management.
	if c := e.cred(c1.ID); c.Status != model.CredentialRemoved || c.Label() != "test key" {
		t.Fatalf("removed row: %+v", c)
	}
	if ks := e.keys(sess.UserID); len(ks) != 1 || ks[0].ID != c2.ID {
		t.Fatalf("keys after removal: %v", ks)
	}
	if _, opts, _ := e.a.BeginLogin("admin"); len(opts.AllowCredentials) != 1 || opts.AllowCredentials[0].ID != b64(k2.CredentialID) {
		t.Fatalf("allow list: %+v", opts.AllowCredentials)
	}
	if _, err := e.a.RenameKey(sess2, c1.ID, "x"); !errors.Is(err, auth.ErrNoKey) {
		t.Fatalf("rename removed key: %v", err)
	}
	if _, err := e.removeKey(sess2, c1.ID); !errors.Is(err, auth.ErrNoKey) {
		t.Fatalf("remove twice: %v", err)
	}

	// A removed key can't sign in, by username or discoverably.
	for _, name := range []string{"admin", ""} {
		if _, _, err := e.login(name, k1); !errors.Is(err, auth.ErrSignInFailed) {
			t.Fatalf("removed key signed in (%q): %v", name, err)
		}
	}
	// ...and can't be registered again (it's excluded and the store
	// refuses it).
	_, u, _ := e.a.Session(tok2)
	if _, opts, _, _, err := e.a.BeginAddKey(sess2, u); err != nil || len(opts.ExcludeCredentials) != 2 {
		t.Fatalf("exclude list: %v %d", err, len(opts.ExcludeCredentials))
	}
	if _, err := e.addKey(sess2, k1, "again"); err == nil {
		t.Fatal("removed key registered again")
	}
	// Nor can the status be changed back.
	if err := e.a.Store.Update(host, "restore", func(tx *store.Tx) error {
		c, _ := store.Get(tx, db.Credentials, c1.ID)
		c.Status = model.CredentialActive
		return store.Put(tx, db.Credentials, c)
	}); err == nil {
		t.Fatal("removed credential restored")
	}

	// The last usable key can't be removed (lockout).
	if _, err := e.removeKey(sess2, c2.ID); !errors.Is(err, auth.ErrLastKey) {
		t.Fatalf("remove last key: %v", err)
	}
	if e.cred(c2.ID).Status != model.CredentialActive {
		t.Fatal("last key removed")
	}
}

func TestRemoveOwnSessionKey(t *testing.T) {
	e := setup(t)
	_, k2, _, c2, _, _ := e.twoKeys()
	tok, sess, err := e.login("admin", k2)
	if err != nil {
		t.Fatal(err)
	}
	signedOut, err := e.removeKey(sess, c2.ID)
	if err != nil || !signedOut {
		t.Fatalf("remove own key: %v signedOut=%v", err, signedOut)
	}
	if _, _, err := e.a.Session(tok); !errors.Is(err, auth.ErrNoSession) {
		t.Fatal("session survives removal of its key")
	}
}

// A flagged key doesn't count as the backup that makes removal safe, but
// it can itself be removed.
func TestRemoveWithFlaggedBackup(t *testing.T) {
	e := setup(t)
	_, _, c1, c2, _, sess := e.twoKeys()
	if err := e.a.Store.Update(host, "credential.flag", func(tx *store.Tx) error {
		c, _ := store.Get(tx, db.Credentials, c2.ID)
		c.Flagged = "test"
		return store.Put(tx, db.Credentials, c)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.removeKey(sess, c1.ID); !errors.Is(err, auth.ErrLastKey) {
		t.Fatalf("remove with only a flagged backup: %v", err)
	}
	if _, err := e.removeKey(sess, c2.ID); err != nil {
		t.Fatalf("remove the flagged key: %v", err)
	}
}

func TestRegistrationNickname(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	c, err := e.register("admin", k)
	if err != nil || c.Nickname != "test key" || c.Position != 1 {
		t.Fatalf("registered: %v %+v", err, c)
	}
	_, sess, _ := e.login("admin", k)
	if _, err := e.addKey(sess, webauthntest.New(rpID, origin, false), "bad\nname"); !errors.Is(err, auth.ErrBadNickname) {
		t.Fatalf("add key with a bad nickname: %v", err)
	}
}
