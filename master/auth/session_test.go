// SPDX-License-Identifier: BSD-2-Clause

package auth_test

import (
	"errors"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

func (e *env) sessions() []model.Session {
	var out []model.Session
	e.a.Store.View(func(v *store.View) error { out = store.List(v, db.Sessions); return nil })
	return out
}

func (e *env) links() []db.RegistrationLink {
	var out []db.RegistrationLink
	e.a.Store.View(func(v *store.View) error { out = store.List(v, db.RegLinks); return nil })
	return out
}

// stepUp signs in again as a browser holding old's cookie does.
func (e *env) stepUp(username string, k *webauthntest.Key, old string) (string, model.Session, error) {
	e.t.Helper()
	id, opts, err := e.a.BeginLogin(username)
	if err != nil {
		e.t.Fatal(err)
	}
	tok, sess, _, err := e.a.FinishLoginReplacing(id, assertion(k, opts.Challenge, false), old)
	return tok, sess, err
}

// Finding #67: every step-up minted a new 12-hour session and left the
// old one alive. The new session now takes the old one's place.
func TestStepUpReplacesTheSession(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	if _, err := e.register("admin", k); err != nil {
		t.Fatal(err)
	}
	tok1, _, err := e.login("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(auth.StepUpWindow + time.Minute)
	tok, last := tok1, model.Session{}
	for range 5 {
		if tok, last, err = e.stepUp("admin", k, tok); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.sessions(); len(got) != 1 || got[0].ID != last.ID {
		t.Fatalf("%d sessions after five step-ups, want the newest alone", len(got))
	}
	if !e.a.Fresh(last) {
		t.Fatal("the session a step-up made is not fresh")
	}
	// The old token is dead, not refreshed: a copy of it gains nothing
	// from the user's touch.
	if _, _, err := e.a.Session(tok1); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("the replaced session: %v", err)
	}
	if _, _, err := e.a.Session(tok); err != nil {
		t.Fatalf("the new session: %v", err)
	}

	// Another user's session ends too when someone else signs in over its
	// cookie (a shared browser): the cookie is overwritten, and the row
	// would live on only for a copy of it. A cookie that names nothing is
	// ignored.
	e.a.Store.Update(host, "user.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser}, CreatedAt: tx.Now()})
	})
	kb := webauthntest.New(rpID, origin, false)
	if _, err := e.register("bob", kb); err != nil {
		t.Fatal(err)
	}
	bobTok, _, err := e.stepUp("bob", kb, tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.a.Session(tok); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("admin's session after bob signed in over its cookie: %v", err)
	}
	if _, _, err := e.stepUp("bob", kb, "no-such-token"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.a.Session(bobTok); err != nil {
		t.Fatalf("bob's earlier session after a sign-in with a stale cookie: %v", err)
	}
}

// Finding #67: a link that went to the wrong place stayed valid (for up to
// seven days) after a new one was issued.
func TestNewLinkVoidsEarlierOnes(t *testing.T) {
	e := setup(t)
	first, _, err := e.a.NewRegistrationLink(host, "admin", 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := e.a.NewRegistrationLink(host, "admin", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.registerWith(tokenOf(first), webauthntest.New(rpID, origin, false)); !errors.Is(err, auth.ErrLinkInvalid) {
		t.Fatalf("the earlier link after a new one was issued: %v", err)
	}
	if _, err := e.registerWith(tokenOf(second), webauthntest.New(rpID, origin, false)); err != nil {
		t.Fatalf("the new link: %v", err)
	}
	// Another user's link is not touched.
	e.a.Store.Update(host, "user.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser}, CreatedAt: tx.Now()})
	})
	bob, _, _ := e.a.NewRegistrationLink(host, "bob", time.Hour)
	if _, _, err := e.a.NewRegistrationLink(host, "admin", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := e.registerWith(tokenOf(bob), webauthntest.New(rpID, origin, false)); err != nil {
		t.Fatalf("bob's link after admin got a new one: %v", err)
	}
}

// Finding #67: suspension only made each use fail while it lasted, so
// resuming the user revived every session cookie and registration link
// that the suspension was meant to kill.
func TestSuspendingEndsSessionsAndLinks(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	if _, err := e.register("admin", k); err != nil {
		t.Fatal(err)
	}
	tok, _, err := e.login("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	e.login("admin", k) // a second browser
	link, _, _ := e.a.NewRegistrationLink(host, "admin", 7*24*time.Hour)
	e.a.Store.Update(host, "user.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser}, CreatedAt: tx.Now()})
	})
	kb := webauthntest.New(rpID, origin, false)
	e.register("bob", kb)
	bobTok, _, _ := e.login("bob", kb)
	bobLink, _, _ := e.a.NewRegistrationLink(host, "bob", time.Hour)

	set := func(status string) {
		t.Helper()
		if err := e.a.Store.Update(host, "user."+status, func(tx *store.Tx) error {
			u, _ := userNamed(tx, "admin")
			u.Status = status
			if status == model.UserSuspended {
				if err := auth.EndUserAccess(tx, u.ID); err != nil {
					return err
				}
			}
			return store.Put(tx, db.Users, u)
		}); err != nil {
			t.Fatal(err)
		}
	}
	set(model.UserSuspended)
	set(model.UserActive)

	if _, _, err := e.a.Session(tok); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("a session from before the suspension works again after resume: %v", err)
	}
	if _, err := e.registerWith(tokenOf(link), webauthntest.New(rpID, origin, false)); !errors.Is(err, auth.ErrLinkInvalid) {
		t.Fatalf("a link from before the suspension works again after resume: %v", err)
	}
	// Signing in afresh works, and nobody else was touched.
	if _, _, err := e.login("admin", k); err != nil {
		t.Fatalf("sign-in after resume: %v", err)
	}
	if _, _, err := e.a.Session(bobTok); err != nil {
		t.Fatalf("another user's session: %v", err)
	}
	if _, err := e.registerWith(tokenOf(bobLink), webauthntest.New(rpID, origin, false)); err != nil {
		t.Fatalf("another user's link: %v", err)
	}
}

func userNamed(r store.Reader, name string) (model.User, bool) {
	for _, u := range store.List(r, db.Users) {
		if u.Username == name {
			return u, true
		}
	}
	return model.User{}, false
}

// A suspension that commits while a sign-in is between the check of its
// assertion and the commit of its session ends the user's sessions before
// that one exists. The sign-in must not leave it behind: it would be
// refused while the user is suspended, and live again on resume.
func TestSuspensionDuringSignInLeavesNoSession(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	if _, err := e.register("admin", k); err != nil {
		t.Fatal(err)
	}
	set := func(status string) {
		t.Helper()
		if err := e.a.Store.Update(host, "user."+status, func(tx *store.Tx) error {
			u, _ := userNamed(tx, "admin")
			u.Status = status
			if status == model.UserSuspended {
				if err := auth.EndUserAccess(tx, u.ID); err != nil {
					return err
				}
			}
			return store.Put(tx, db.Users, u)
		}); err != nil {
			t.Fatal(err)
		}
	}
	auth.SetHookBeforeUse(func() {
		auth.SetHookBeforeUse(nil)
		set(model.UserSuspended)
	})
	defer auth.SetHookBeforeUse(nil)
	if _, _, err := e.login("admin", k); !errors.Is(err, auth.ErrSignInFailed) {
		t.Fatalf("a sign-in the suspension overtook: %v, want ErrSignInFailed", err)
	}
	if n := len(e.sessions()); n != 0 {
		t.Fatalf("%d sessions after the suspension, want none", n)
	}
	set(model.UserActive)
	if n := len(e.sessions()); n != 0 {
		t.Fatalf("%d sessions after resume, want none", n)
	}
	if _, _, err := e.login("admin", k); err != nil {
		t.Fatalf("sign-in after resume: %v", err)
	}
}

// Signing out ended only a session that was live at that moment. One
// refused for a reason that can be undone (here its key flagged, then
// cleared) stayed on file, and came back for any copy of its cookie.
func TestLogoutEndsASessionRefusedForNow(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	cred, err := e.register("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := e.login("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	flag := func(reason string) {
		t.Helper()
		if err := e.a.Store.Update(host, "credential.flag", func(tx *store.Tx) error {
			c, _ := store.Get(tx, db.Credentials, cred.ID)
			c.Flagged = reason
			return store.Put(tx, db.Credentials, c)
		}); err != nil {
			t.Fatal(err)
		}
	}
	flag("test")
	if _, _, err := e.a.Session(tok); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("a session of a flagged key: %v", err)
	}
	if err := e.a.Logout(tok); err != nil {
		t.Fatal(err)
	}
	if n := len(e.sessions()); n != 0 {
		t.Fatalf("%d sessions after signing out, want none", n)
	}
	flag("")
	if _, _, err := e.a.Session(tok); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("the signed-out session after the flag was cleared: %v", err)
	}
	// A token that names nothing is no error.
	if err := e.a.Logout("no-such-token"); err != nil {
		t.Fatal(err)
	}
}

// Finding #44: expired sessions and spent links were never removed.
func TestPruneRemovesWhatCanNoLongerBeUsed(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	if _, err := e.register("admin", k); err != nil { // one used link
		t.Fatal(err)
	}
	e.a.NewRegistrationLink(host, "admin", time.Hour) // voided by the next
	e.a.NewRegistrationLink(host, "admin", time.Hour) // will expire
	old, _, _ := e.login("admin", k)                  // will expire
	e.now = e.now.Add(auth.SessionTTL - time.Minute)
	live, _, _ := e.login("admin", k)
	valid, _, _ := e.a.NewRegistrationLink(host, "admin", time.Hour) // voids the one before; itself valid
	e.now = e.now.Add(2 * time.Minute)

	if len(e.sessions()) != 2 || len(e.links()) != 4 {
		t.Fatalf("before: %d sessions, %d links", len(e.sessions()), len(e.links()))
	}
	watch, _ := e.a.Store.Watch()
	ns, nl, err := e.a.Prune(host)
	if err != nil || ns != 1 || nl != 3 {
		t.Fatalf("pruned %d sessions and %d links (%v), want 1 and 3", ns, nl, err)
	}
	if _, _, err := e.a.Session(old); !errors.Is(err, auth.ErrNoSession) {
		t.Fatal("the expired session is still there")
	}
	if _, _, err := e.a.Session(live); err != nil {
		t.Fatalf("a live session was pruned: %v", err)
	}
	if len(e.sessions()) != 1 || len(e.links()) != 1 {
		t.Fatalf("after: %d sessions, %d links", len(e.sessions()), len(e.links()))
	}
	if _, err := e.registerWith(tokenOf(valid), webauthntest.New(rpID, origin, false)); err != nil {
		t.Fatalf("a valid link was pruned: %v", err)
	}
	// Nothing left to do: no commit. And none of it concerns the maps.
	seq := e.a.Store.Seq()
	if ns, nl, err := e.a.Prune(host); err != nil || ns != 0 || nl != 1 { // the link just used
		t.Fatalf("second prune: %d %d %v", ns, nl, err)
	}
	if _, _, err := e.a.Prune(host); err != nil || e.a.Store.Seq() != seq+1 {
		t.Fatalf("a prune with nothing to do committed (seq %d -> %d)", seq+1, e.a.Store.Seq())
	}
	if w, _ := e.a.Store.Watch(); w != watch {
		t.Fatal("pruning woke the map long-polls")
	}

	// After the sunset every classical session goes, expired or not.
	e.now = time.Date(2027, 6, 30, 23, 0, 0, 0, time.UTC)
	if _, _, err := e.login("admin", k); err != nil {
		t.Fatal(err)
	}
	e.now = time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)
	if _, _, err := e.a.Prune(host); err != nil || len(e.sessions()) != 0 {
		t.Fatalf("classical sessions after the sunset: %d left (%v)", len(e.sessions()), err)
	}
}

// Finding #86: the use of a key was recorded with whatever counter its
// assertion carried, without looking at the row again. Two assertions of
// one key arriving together could therefore move the stored counter
// backwards, and the clone check with it.
func TestSignCounterNeverGoesBackwards(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	cred, err := e.register("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.login("admin", k); err != nil { // counter 1
		t.Fatal(err)
	}
	// While this sign-in (counter 2) sits between its verification and its
	// commit, a later sign-in of the same key (counter 7) is recorded.
	auth.SetHookBeforeUse(func() {
		auth.SetHookBeforeUse(nil)
		k.Count = 6
		if _, _, err := e.login("admin", k); err != nil {
			t.Error(err)
		}
	})
	defer auth.SetHookBeforeUse(nil)
	if _, _, err := e.login("admin", k); !errors.Is(err, auth.ErrSignInFailed) {
		t.Fatalf("an assertion older than one already recorded: %v, want ErrSignInFailed", err)
	}
	c := e.cred(cred.ID)
	if c.SignCount != 7 {
		t.Fatalf("the stored counter went from 7 to %d", c.SignCount)
	}
	if c.Flagged != "" {
		t.Fatalf("two assertions arriving out of order flagged the key as cloned: %s", c.Flagged)
	}
	if len(e.sessions()) != 2 {
		t.Fatalf("%d sessions: want the first and the later sign-in's, not the refused one's", len(e.sessions()))
	}
	// The key goes on working once its counter is past the recorded one,
	// and a real regression is still caught.
	k.Count = 7
	if _, _, err := e.login("admin", k); err != nil {
		t.Fatalf("counter 8 after 7: %v", err)
	}
	k.Count = 3
	if _, _, err := e.login("admin", k); !errors.Is(err, auth.ErrFlagged) {
		t.Fatalf("counter 4 after 8: %v, want ErrFlagged", err)
	}
	// A key removed between verification and commit doesn't sign in.
	k2 := webauthntest.New(rpID, origin, false)
	c2, err := e.register("admin", k2)
	if err != nil {
		t.Fatal(err)
	}
	auth.SetHookBeforeUse(func() {
		auth.SetHookBeforeUse(nil)
		e.a.Store.Update(host, "credential.remove", func(tx *store.Tx) error {
			c, _ := store.Get(tx, db.Credentials, c2.ID)
			c.Status = model.CredentialRemoved
			return store.Put(tx, db.Credentials, c)
		})
	})
	if _, _, err := e.login("admin", k2); !errors.Is(err, auth.ErrSignInFailed) {
		t.Fatalf("a key removed while its sign-in was in flight: %v", err)
	}
}

// P7: the account page found a user's sign-ins by decoding up to 2,000
// audit entries per load. They are kept in memory, and read from the
// journal once per start.
func TestRecentSignIns(t *testing.T) {
	e := setup(t)
	k1, k2 := webauthntest.New(rpID, origin, false), webauthntest.New(rpID, origin, true)
	c1, _ := e.register("admin", k1)
	if got := e.a.RecentSignIns(c1.UserID); len(got) != 0 {
		t.Fatalf("sign-ins before any: %v", got)
	}
	_, sess, err := e.login("admin", k1)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := e.addKey(sess, k2, "second")
	if err != nil {
		t.Fatal(err)
	}
	var want []auth.SignIn // newest first
	for i := range 14 {
		e.now = e.now.Add(time.Minute)
		k, c := k1, c1
		if i%3 == 0 {
			k, c = k2, c2
		}
		if _, _, err := e.login("admin", k); err != nil {
			t.Fatal(err)
		}
		want = append([]auth.SignIn{{Time: e.now, CredentialID: c.ID}}, want...)
	}
	want = want[:auth.MaxRecentSignIns]
	check := func(a *auth.Service, what string) {
		t.Helper()
		got := a.RecentSignIns(c1.UserID)
		if len(got) != len(want) {
			t.Fatalf("%s: %d sign-ins, want %d", what, len(got), len(want))
		}
		for i := range got {
			if !got[i].Time.Equal(want[i].Time) || got[i].CredentialID != want[i].CredentialID {
				t.Fatalf("%s: sign-in %d is %+v, want %+v", what, i, got[i], want[i])
			}
		}
	}
	check(e.a, "as they happened")
	if got := e.a.RecentSignIns("someone-else"); len(got) != 0 {
		t.Fatalf("another user's sign-ins: %v", got)
	}
	// A restart: a new service over the same store finds them in the
	// journal, and adds to them without counting anything twice.
	restarted := auth.New(e.a.Store, &webauthn.Config{RPID: rpID, Origin: origin, RequireUV: true}, e.a.Env, origin)
	restarted.Now = e.a.Now
	check(restarted, "after a restart")
	e.a = restarted
	e.now = e.now.Add(time.Minute)
	if _, _, err := e.login("admin", k1); err != nil {
		t.Fatal(err)
	}
	want = append([]auth.SignIn{{Time: e.now, CredentialID: c1.ID}}, want...)[:auth.MaxRecentSignIns]
	check(e.a, "a sign-in after the restart")
	// A service whose first act is a sign-in (the journal read and the new
	// entry meet): still once each.
	again := auth.New(e.a.Store, &webauthn.Config{RPID: rpID, Origin: origin, RequireUV: true}, e.a.Env, origin)
	again.Now = e.a.Now
	e.a = again
	e.now = e.now.Add(time.Minute)
	if _, _, err := e.login("admin", k1); err != nil {
		t.Fatal(err)
	}
	want = append([]auth.SignIn{{Time: e.now, CredentialID: c1.ID}}, want...)[:auth.MaxRecentSignIns]
	check(e.a, "a sign-in as the first act after a restart")
}

// Two sign-ins with one key whose assertions finish in the opposite order
// from the one the key signed them in: the older one is refused, and the
// key is not flagged as cloned (the stored counter had moved on after its
// challenge was issued). A sign-in begun after that, with a counter that
// isn't past it, is still a clone.
func TestOutOfOrderAssertionsDontFlagKey(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	cred, err := e.register("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	idA, optsA, _ := e.a.BeginLogin("admin")
	idB, optsB, _ := e.a.BeginLogin("admin")
	a := assertion(k, optsA.Challenge, false) // counter 1 (tab A)
	b := assertion(k, optsB.Challenge, false) // counter 2 (tab B)
	if _, _, _, err := e.a.FinishLogin(idB, b); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := e.a.FinishLogin(idA, a); !errors.Is(err, auth.ErrSignInFailed) {
		t.Fatalf("older assertion finished second: %v, want ErrSignInFailed", err)
	}
	if c := e.cred(cred.ID); c.Flagged != "" || c.SignCount != 2 {
		t.Fatalf("after two sign-ins out of order: counter %d, flagged %q", c.SignCount, c.Flagged)
	}
	if _, _, err := e.login("admin", k); err != nil { // counter 3
		t.Fatalf("the key's next sign-in: %v", err)
	}

	// A clone begins its sign-in after the counter reached 3, and signs 2.
	id, opts, _ := e.a.BeginLogin("admin")
	k.Count = 1
	if _, _, _, err := e.a.FinishLogin(id, assertion(k, opts.Challenge, false)); !errors.Is(err, auth.ErrFlagged) {
		t.Fatalf("counter 2 on a challenge issued after 3: %v, want ErrFlagged", err)
	}
	if c := e.cred(cred.ID); c.Flagged == "" {
		t.Fatal("not flagged")
	}
}
