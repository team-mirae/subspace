// SPDX-License-Identifier: BSD-2-Clause

package auth_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/auth"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
	"github.com/team-mirae/subspace/server/webauthn/webauthntest"
)

// Finding #51: an approval was "the session is at most five minutes old".
// That proves a touch, not what the touch was for. A bound ceremony's
// assertion approves the one act it was started for.
func TestBoundCeremonyApprovesOnlyWhatItWasStartedFor(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	cred, err := e.register("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	tok, sess, err := e.login("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	_, u, _ := e.a.Session(tok)
	loginA := []byte("ssh login 1: mac -> web as root")
	loginB := []byte("ssh login 2: mac -> db as root")

	begin := func(binding []byte) (string, auth.RequestOptions) {
		t.Helper()
		id, opts, err := e.a.BeginBound(sess, u, "ssh-approve", binding)
		if err != nil {
			t.Fatal(err)
		}
		return id, opts
	}

	// The ordinary case, and what it leaves behind.
	id, opts := begin(loginA)
	if len(opts.AllowCredentials) != 1 || opts.AllowCredentials[0].ID != b64(k.CredentialID) || opts.UserVerification != "required" {
		t.Fatalf("options: %+v", opts)
	}
	sessions := len(e.sessions())
	actor, err := e.a.FinishBound(sess, id, assertion(k, opts.Challenge, false), "ssh-approve", loginA)
	if err != nil {
		t.Fatal(err)
	}
	if actor.UserID != u.ID || actor.CredentialID != cred.ID || actor.AuthClass != model.AuthClassical {
		t.Fatalf("approver: %+v", actor)
	}
	if len(e.sessions()) != sessions {
		t.Fatal("an approval made a session")
	}
	if a := e.lastAudit(); a.Action != "auth.ssh-approve" || a.Actor.CredentialID != cred.ID {
		t.Fatalf("audit: %+v", a)
	}
	if got := e.a.RecentSignIns(u.ID); len(got) != 1 {
		t.Fatalf("%d sign-ins listed: an approval is not a sign-in", len(got))
	}
	// Spent: the same assertion again approves nothing.
	if _, err := e.a.FinishBound(sess, id, assertion(k, opts.Challenge, false), "ssh-approve", loginA); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("a ceremony used twice: %v", err)
	}

	// A ceremony started for one login doesn't approve another.
	id, opts = begin(loginA)
	if _, err := e.a.FinishBound(sess, id, assertion(k, opts.Challenge, false), "ssh-approve", loginB); !errors.Is(err, auth.ErrBoundMismatch) {
		t.Fatalf("an assertion for login A offered for login B: %v", err)
	}
	// Nor another kind of act.
	id, opts = begin(loginA)
	if _, err := e.a.FinishBound(sess, id, assertion(k, opts.Challenge, false), "device-approve", loginA); err == nil {
		t.Fatal("an assertion for one purpose approved another")
	}
	// A sign-in's touch is not an approval: its ceremony can't be finished
	// as one, and its signature doesn't fit an approval's challenge.
	lid, lopts, _ := e.a.BeginLogin("admin")
	signIn := assertion(k, lopts.Challenge, false)
	if _, err := e.a.FinishBound(sess, lid, signIn, "ssh-approve", loginA); err == nil {
		t.Fatal("a sign-in ceremony was accepted as an approval")
	}
	id, _ = begin(loginA)
	_, lopts, _ = e.a.BeginLogin("admin")
	if _, err := e.a.FinishBound(sess, id, assertion(k, lopts.Challenge, false), "ssh-approve", loginA); !errors.Is(err, auth.ErrSignInFailed) {
		t.Fatalf("a signature over a sign-in challenge offered as an approval: %v", err)
	}
	// And an approval's touch is not a sign-in.
	id, opts = begin(loginA)
	if _, _, _, err := e.a.FinishLogin(id, assertion(k, opts.Challenge, false)); err == nil {
		t.Fatal("an approval ceremony signed someone in")
	}
	// The challenge depends on what is approved, and is new each time.
	_, o1 := begin(loginA)
	_, o2 := begin(loginA)
	if o1.Challenge == o2.Challenge || len(unb64(o1.Challenge)) != 32 {
		t.Fatal("two approvals of the same act share a challenge")
	}

	// Someone else's key, or someone else's session, approves nothing.
	e.a.Store.Update(host, "user.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleMember}, CreatedAt: tx.Now()})
	})
	kb := webauthntest.New(rpID, origin, false)
	if _, err := e.register("bob", kb); err != nil {
		t.Fatal(err)
	}
	bobTok, bobSess, err := e.login("bob", kb)
	if err != nil {
		t.Fatal(err)
	}
	_, bob, _ := e.a.Session(bobTok)
	id, opts = begin(loginA)
	if _, err := e.a.FinishBound(sess, id, assertion(kb, opts.Challenge, false), "ssh-approve", loginA); !errors.Is(err, auth.ErrSignInFailed) {
		t.Fatalf("another user's key on this user's approval: %v", err)
	}
	id, opts = begin(loginA)
	if _, err := e.a.FinishBound(bobSess, id, assertion(k, opts.Challenge, false), "ssh-approve", loginA); !errors.Is(err, auth.ErrBoundMismatch) {
		t.Fatalf("this user's ceremony finished from another user's session: %v", err)
	}
	if _, _, err := e.a.BeginBound(sess, bob, "ssh-approve", loginA); err == nil {
		t.Fatal("a ceremony started for a user other than the session's")
	}
}
