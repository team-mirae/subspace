// SPDX-License-Identifier: BSD-2-Clause

package auth_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// expired reports whether a pending sign-in ceremony is gone.
func (e *env) expired(id string) bool {
	_, _, _, err := e.a.FinishLogin(id, auth.AssertionResponse{})
	return err != nil && strings.Contains(err.Error(), "expired")
}

// flood starts one sign-in from each of as many allocations (an IPv6 /32
// each) as it takes to fill the table. One each, because that is what
// leaves a newcomer nothing to push out: nobody holds more than it would.
func (e *env) flood(t *testing.T) {
	t.Helper()
	for i := 0; e.a.PendingCeremonies() < auth.MaxPendingAnon; i++ {
		if i > 0xffff {
			t.Fatalf("%d ceremonies pending after a begin from each of 65,536 allocations", e.a.PendingCeremonies())
		}
		if _, _, err := e.a.BeginLoginFrom(auth.ClientAt(fmt.Sprintf("[fd00:%x::1]:1", i)), ""); err != nil {
			t.Fatal(err)
		}
	}
}

// Finding #42: pending ceremonies were one table of 10,000 that dropped its
// oldest entry when full. A person needs seconds to touch their key, so a
// flood of begins (from rotating addresses, past any per-address limit)
// dropped every real ceremony before it could finish: nobody could sign
// in, step up or approve anything.
func TestBeginFloodDoesNotDropYoungCeremonies(t *testing.T) {
	e := setup(t)
	victim, _, err := e.a.BeginLoginFrom(auth.ClientAt("198.51.100.7:1"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	// One address: its own cap, and nothing of anyone else's.
	var mine []string
	for range auth.MaxPendingPerHost + 5 {
		id, _, err := e.a.BeginLoginFrom(auth.ClientAt("192.0.2.1:1"), "")
		if err == nil {
			mine = append(mine, id)
		} else if !errors.Is(err, auth.ErrBusy) {
			t.Fatal(err)
		}
	}
	if len(mine) != auth.MaxPendingPerHost {
		t.Fatalf("one address holds %d pending ceremonies, want %d", len(mine), auth.MaxPendingPerHost)
	}
	// The whole /24 walks its addresses: bounded as one network.
	for i := range 1000 {
		e.a.BeginLoginFrom(auth.ClientAt(fmt.Sprintf("192.0.2.%d:1", i%256)), "")
	}
	if got := e.a.PendingCeremonies(); got != auth.MaxPendingPerNet+1 {
		t.Fatalf("%d ceremonies pending after one /24 flooded, want its cap %d and the victim's", got, auth.MaxPendingPerNet)
	}
	// One allocation walks its networks (the /48s of a routed /32): bounded
	// as one allocation, however many networks it has, and it pushes out
	// nothing of its own that is young.
	for i := range 2000 {
		e.a.BeginLoginFrom(auth.ClientAt(fmt.Sprintf("[2001:db8:%x::1]:1", i)), "")
	}
	if got, want := e.a.PendingCeremonies(), auth.MaxPendingPerWide+auth.MaxPendingPerNet+1; got != want {
		t.Fatalf("%d ceremonies pending after one /32 flooded, want %d: its cap, the /24's and the victim's", got, want)
	}
	// Many allocations (a botnet), one ceremony each, fill the table.
	e.flood(t)
	if e.a.PendingCeremonies() != auth.MaxPendingAnon {
		t.Fatalf("the flood left %d ceremonies pending, want the table full", e.a.PendingCeremonies())
	}
	// Full, but two allocations hold more than one: a newcomer from
	// anywhere else gets in at their cost, whatever their ceremonies' age,
	// until they hold no more than it would.
	e.now = e.now.Add(10 * time.Second)
	admitted := 0
	for ; admitted <= auth.MaxPendingAnon; admitted++ {
		_, _, err := e.a.BeginLoginFrom(auth.ClientAt(fmt.Sprintf("[fd01:%x::1]:1", admitted)), "")
		if errors.Is(err, auth.ErrBusy) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if got := e.a.PendingCeremonies(); got != auth.MaxPendingAnon {
			t.Fatalf("%d ceremonies pending after a newcomer was let into a full table, want %d", got, auth.MaxPendingAnon)
		}
	}
	if want := auth.MaxPendingPerWide - 1 + auth.MaxPendingPerNet - 1; admitted != want {
		t.Fatalf("%d newcomers got into the full table, want %d: all that the /32 and the /24 held but one each", admitted, want)
	}
	// Now every allocation holds one, seconds old: a new one is refused,
	// a second one from an allocation that has one as well, and none is
	// dropped for either.
	for _, from := range []string{"203.0.113.50:1", "[fd00:0:1::1]:1"} {
		if _, _, err := e.a.BeginLoginFrom(auth.ClientAt(from), ""); !errors.Is(err, auth.ErrBusy) {
			t.Fatalf("begin from %s into a table full of young ceremonies, one per allocation: %v, want ErrBusy", from, err)
		}
	}
	if e.a.PendingCeremonies() != auth.MaxPendingAnon || e.expired(victim) {
		t.Fatal("a ceremony that was seconds old was dropped for a new one from an allocation holding as many")
	}
	// Past the grace time the old ones give way to a newcomer.
	e.now = e.now.Add(auth.CeremonyGrace)
	if _, _, err := e.a.BeginLoginFrom(auth.ClientAt("203.0.113.50:1"), ""); err != nil {
		t.Fatalf("begin into a table full of ceremonies past the grace time: %v", err)
	}
}

// The networks of one allocation (the /48s of a routed /32), each begun
// from until it is at its cap and again as its ceremonies turn
// CeremonyGrace old, hold the allocation's share of the table and no more,
// and nobody else's sign-in is refused or dropped for them.
func TestBeginFloodFromOneAllocation(t *testing.T) {
	e := setup(t)
	const nets = 400 // times MaxPendingPerNet: more than the table holds
	round := func() {
		for i := range nets * auth.MaxPendingPerNet {
			e.a.BeginLoginFrom(auth.ClientAt(fmt.Sprintf("[2001:db8:%x:%x::1]:1", i%nets, i/nets%4)), "")
		}
	}
	for minute := range 4 {
		round()
		if got := e.a.PendingCeremonies(); got > auth.MaxPendingPerWide+minute {
			t.Fatalf("minute %d: %d ceremonies pending, want the allocation's %d and the sign-ins from elsewhere", minute, got, auth.MaxPendingPerWide)
		}
		// Someone else signs in meanwhile, and their ceremony stays.
		id, _, err := e.a.BeginLoginFrom(auth.ClientAt(fmt.Sprintf("198.51.100.%d:1", minute)), "")
		if err != nil {
			t.Fatalf("minute %d: sign-in from elsewhere during the flood: %v", minute, err)
		}
		e.now = e.now.Add(auth.CeremonyGrace / 2)
		round()
		if e.expired(id) {
			t.Fatalf("minute %d: a sign-in from elsewhere was dropped for the flood", minute)
		}
		e.now = e.now.Add(auth.CeremonyGrace / 2)
	}
}

func TestOldCeremoniesMakeRoom(t *testing.T) {
	e := setup(t)
	at := auth.ClientAt("192.0.2.1:1")
	var ids []string
	for range auth.MaxPendingPerHost {
		id, _, err := e.a.BeginLoginFrom(at, "")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		e.now = e.now.Add(time.Second)
	}
	// Past the grace time the client's own oldest goes, oldest first.
	e.now = e.now.Add(auth.CeremonyGrace)
	for range 3 {
		if _, _, err := e.a.BeginLoginFrom(at, ""); err != nil {
			t.Fatalf("begin after the grace time: %v", err)
		}
	}
	if e.a.PendingCeremonies() != auth.MaxPendingPerHost {
		t.Fatalf("%d pending, want %d", e.a.PendingCeremonies(), auth.MaxPendingPerHost)
	}
	// Checking one spends it, so look at the survivors last.
	for i, id := range ids {
		if gone := e.expired(id); gone != (i < 3) {
			t.Fatalf("ceremony %d of %d: dropped %v, want the three oldest dropped", i, len(ids), gone)
		}
	}
	// Expired ceremonies free their place without being pushed.
	e.now = e.now.Add(auth.ChallengeTTL + time.Second)
	if _, _, err := e.a.BeginLoginFrom(at, ""); err != nil || e.a.PendingCeremonies() != 1 {
		t.Fatalf("after everything expired: %v, %d pending", err, e.a.PendingCeremonies())
	}
}

// A signed-in user's ceremonies (step-ups, added keys, approvals) are
// capped per user and are neither refused nor dropped because of a flood
// of begins from outside.
func TestSignedInCeremoniesHaveTheirOwnRoom(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	if _, err := e.register("admin", k); err != nil {
		t.Fatal(err)
	}
	tok, sess, err := e.login("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	_, u, _ := e.a.Session(tok)
	e.flood(t)
	if _, _, err := e.a.BeginLoginFrom(auth.ClientAt("203.0.113.50:1"), ""); !errors.Is(err, auth.ErrBusy) {
		t.Fatalf("the table isn't full: %v", err)
	}
	// The step-up of the signed-in user still starts, and finishes.
	id, opts, err := e.a.BeginLoginFrom(auth.Client{UserID: u.ID}, "admin")
	if err != nil {
		t.Fatalf("step-up during a flood: %v", err)
	}
	if _, _, _, err := e.a.FinishLoginReplacing(id, assertion(k, opts.Challenge, false), tok); err != nil {
		t.Fatalf("finishing the step-up: %v", err)
	}
	if _, _, _, _, err := e.a.BeginAddKey(sess, u); err != nil {
		t.Fatalf("adding a key during a flood: %v", err)
	}
	// Per user: bounded as well.
	started := 0
	for range 3 * auth.MaxPendingPerUser {
		if _, _, err := e.a.BeginLoginFrom(auth.Client{UserID: u.ID}, ""); err == nil {
			started++
		}
	}
	if started != auth.MaxPendingPerUser-2 { // two are the pending added key and its approval
		t.Fatalf("one user started %d more ceremonies, want %d", started, auth.MaxPendingPerUser-2)
	}
}

// Finding #43: every verified key use is a commit and an audit row, and
// nothing bounded how many one user makes. A script with a software key
// could flush the audit journal in minutes.
func TestKeyUsesPerUserAreLimited(t *testing.T) {
	e := setup(t)
	e.a.SetUseLimit(time.Minute, 3)
	k := webauthntest.New(rpID, origin, false)
	if _, err := e.register("admin", k); err != nil {
		t.Fatal(err)
	}
	// Someone who knows the key's id but doesn't hold it can't use up its
	// owner's allowance.
	stranger := webauthntest.New(rpID, origin, false)
	stranger.CredentialID = k.CredentialID
	for range 10 {
		if _, _, err := e.login("admin", stranger); !errors.Is(err, auth.ErrSignInFailed) {
			t.Fatal(err)
		}
	}
	seq := e.a.Store.Seq()
	for i := range 3 {
		if _, _, err := e.login("admin", k); err != nil {
			t.Fatalf("sign-in %d: %v", i, err)
		}
	}
	committed := e.a.Store.Seq() - seq
	for range 5 {
		if _, _, err := e.login("admin", k); !errors.Is(err, auth.ErrTooMany) {
			t.Fatalf("sign-in past the limit: %v, want ErrTooMany", err)
		}
	}
	if got := e.a.Store.Seq() - seq; got != committed {
		t.Fatalf("refused sign-ins committed %d times", got-committed)
	}
	e.now = e.now.Add(time.Minute)
	if _, _, err := e.login("admin", k); err != nil {
		t.Fatalf("after a minute: %v", err)
	}
}

// Finding #44: nothing capped a user's keys. Any software authenticator
// registers, so a member could script additions until every sign-in begin
// decoded tens of thousands of rows and snapshots stopped fitting.
func TestKeyCaps(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	if _, err := e.register("admin", k); err != nil {
		t.Fatal(err)
	}
	fresh := func() (model.Session, model.User) {
		t.Helper()
		tok, sess, err := e.login("admin", k)
		if err != nil {
			t.Fatal(err)
		}
		_, u, _ := e.a.Session(tok)
		return sess, u
	}
	add := func() (model.Credential, error) {
		sess, _ := fresh()
		return e.addKey(sess, webauthntest.New(rpID, origin, false), "")
	}
	// Per day: the registered key counts.
	for i := 1; i < auth.MaxKeysPerDay; i++ {
		if _, err := add(); err != nil {
			t.Fatalf("key %d of the day: %v", i+1, err)
		}
	}
	if _, err := add(); !errors.Is(err, auth.ErrKeysToday) {
		t.Fatalf("key %d of the day: %v, want ErrKeysToday", auth.MaxKeysPerDay+1, err)
	}
	sess, u := fresh()
	if _, _, _, _, err := e.a.BeginAddKey(sess, u); !errors.Is(err, auth.ErrKeysToday) {
		t.Fatalf("begin past the daily cap: %v (it should say so before the user touches a key)", err)
	}
	// In all.
	var last model.Credential
	for len(e.keys(u.ID)) < auth.MaxKeys {
		e.now = e.now.Add(25 * time.Hour)
		for range auth.MaxKeysPerDay {
			if len(e.keys(u.ID)) == auth.MaxKeys {
				break
			}
			c, err := add()
			if err != nil {
				t.Fatalf("with %d keys: %v", len(e.keys(u.ID)), err)
			}
			last = c
		}
	}
	e.now = e.now.Add(25 * time.Hour)
	if _, err := add(); !errors.Is(err, auth.ErrTooManyKeys) {
		t.Fatalf("key %d: %v, want ErrTooManyKeys", auth.MaxKeys+1, err)
	}
	// Removing one makes room; removed keys keep their rows and still
	// count toward the day they were added.
	sess, _ = fresh()
	if _, err := e.removeKey(sess, last.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := add(); err != nil {
		t.Fatalf("after removing one: %v", err)
	}
	// A registration link is an admin's decision and the way back in after
	// losing every key: it is not capped.
	if _, err := e.register("admin", webauthntest.New(rpID, origin, false)); err != nil {
		t.Fatalf("registration through a link with %d keys: %v", auth.MaxKeys, err)
	}
	if got := len(e.keys(u.ID)); got != auth.MaxKeys+1 {
		t.Fatalf("%d keys", got)
	}
}

// The indexes follow every change to their tables, whoever makes it, and
// are built again only when their own table changed.
func TestIndexesFollowTheTables(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	cred, err := e.register("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	builds := func() (c, u any) {
		e.a.Store.View(func(v *store.View) error { c, u = e.a.IndexBuilds(v); return nil })
		return
	}
	c1, u1 := builds()
	// Reads, and commits to other tables (a sign-in's session), build
	// nothing.
	for range 3 {
		e.a.BeginLogin("admin")
		e.keys(cred.UserID)
		e.a.SunsetStatus()
	}
	if err := e.a.Store.Update(host, "test", func(tx *store.Tx) error {
		return store.Insert(tx, db.Sessions, model.Session{ID: "s1", UserID: cred.UserID, CredentialID: cred.ID, AuthClass: model.AuthClassical,
			IssuedAt: e.now, ExpiresAt: e.now.Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	if c2, u2 := builds(); c2 != c1 || u2 != u1 {
		t.Fatal("an index was built again although its table didn't change")
	}
	// A credential changed behind the service's back.
	if err := e.a.Store.Update(host, "test", func(tx *store.Tx) error {
		c, _ := store.Get(tx, db.Credentials, cred.ID)
		c.Nickname = "renamed elsewhere"
		return store.Put(tx, db.Credentials, c)
	}); err != nil {
		t.Fatal(err)
	}
	c3, u3 := builds()
	if c3 == c1 || u3 != u1 {
		t.Fatalf("after a credential changed: credential index rebuilt %v, user index rebuilt %v", c3 != c1, u3 != u1)
	}
	if ks := e.keys(cred.UserID); len(ks) != 1 || ks[0].Nickname != "renamed elsewhere" {
		t.Fatalf("keys after the change: %+v", ks)
	}
	// A new user is found at once, and has no keys yet.
	if err := e.a.Store.Update(host, "user.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser}, CreatedAt: tx.Now()})
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.a.NewRegistrationLink(host, "bob", 0); err != nil {
		t.Fatalf("a user added a moment ago: %v", err)
	}
	if st := e.a.SunsetStatus(); len(st.UsersWithoutPQ) != 2 || st.UsersWithoutPQ[1] != "bob" || len(st.AdminsWithoutPQ) != 1 {
		t.Fatalf("readiness after adding a user: %+v", st)
	}
	// What a lookup returns is the caller's own: changing it changes
	// nothing for the next caller.
	ks := e.keys(cred.UserID)
	ks[0].CredentialID[0] ^= 0xff
	ks[0].Nickname = "scribbled"
	if again := e.keys(cred.UserID); again[0].CredentialID[0] != k.CredentialID[0] || again[0].Nickname != "renamed elsewhere" {
		t.Fatal("a caller's copy of a key is shared with the index")
	}
	if _, _, err := e.login("admin", k); err != nil {
		t.Fatalf("sign-in after all that: %v", err)
	}
}

// Finding #106: the sign-in page worked out every user's readiness on each
// load. The countdown alone needs no store at all.
func TestCountdownReadsNoStore(t *testing.T) {
	e := setup(t)
	full := e.a.SunsetStatus()
	e.a.Store.Close()
	c := e.a.Countdown()
	if c.Sunset != "2027-06-30" || c.DaysLeft != full.DaysLeft || c.DaysLeft == 0 || c.Passed || len(c.UsersWithoutPQ) != 0 {
		t.Fatalf("countdown: %+v (full status: %+v)", c, full)
	}
	e.now = time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)
	if c := e.a.Countdown(); !c.Passed || c.DaysLeft != 0 {
		t.Fatalf("countdown at the cutoff: %+v", c)
	}
}
