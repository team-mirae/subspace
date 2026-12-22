// SPDX-License-Identifier: BSD-2-Clause

package auth_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/store"
)

const (
	rpID   = "master.example.com"
	origin = "https://master.example.com"
)

var host = store.Actor{Host: "host:test"}

type env struct {
	t   *testing.T
	a   *auth.Service
	now time.Time
	// keyOf is the key each session (by id) signed in with: the one the
	// tests approve that session's acts with.
	keyOf map[string]*webauthntest.Key
}

func setup(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, now: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC), keyOf: map[string]*webauthntest.Key{}}
	clock := func() time.Time { return e.now }
	s, _, err := store.Open(t.TempDir(), db.Schema, store.Options{Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d := validate.Deployment{ControlHost: rpID, RPID: rpID, MeshDomain: "subspace.example.com",
		GateDomain: "midway.example.com", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	if _, err := db.Init(s, host, d, "admin", db.HardwareKeysWarn); err != nil {
		t.Fatal(err)
	}
	he, _ := hostenv.FromVars(nil) // default sunset 2027-06-30
	e.a = auth.New(s, &webauthn.Config{RPID: rpID, Origin: origin, RequireUV: true}, he, origin)
	e.a.Now = clock
	return e
}

func tokenOf(link string) string { return link[strings.LastIndex(link, "/")+1:] }

func unb64(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(s); return b }

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// register runs the registration ceremony for username with key k.
func (e *env) register(username string, k *webauthntest.Key) (model.Credential, error) {
	e.t.Helper()
	link, _, err := e.a.NewRegistrationLink(host, username, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.registerWith(tokenOf(link), k)
}

func (e *env) registerWith(tok string, k *webauthntest.Key) (model.Credential, error) {
	id, opts, err := e.a.BeginRegistration(tok)
	if err != nil {
		return model.Credential{}, err
	}
	cd, ao := k.Create(unb64(opts.Challenge), unb64(opts.User.ID))
	var r auth.RegistrationResponse
	r.ID, r.RawID, r.Type = b64(k.CredentialID), b64(k.CredentialID), "public-key"
	r.Response.ClientDataJSON, r.Response.AttestationObject = b64(cd), b64(ao)
	return e.a.FinishRegistration(tok, id, r, "test key")
}

func assertion(k *webauthntest.Key, challenge string, withHandle bool) auth.AssertionResponse {
	cd, ad, sig := k.Get(unb64(challenge))
	var r auth.AssertionResponse
	r.ID, r.RawID, r.Type = b64(k.CredentialID), b64(k.CredentialID), "public-key"
	r.Response.ClientDataJSON, r.Response.AuthenticatorData, r.Response.Signature = b64(cd), b64(ad), b64(sig)
	if withHandle {
		r.Response.UserHandle = b64(k.UserHandle)
	}
	return r
}

func (e *env) login(username string, k *webauthntest.Key) (string, model.Session, error) {
	e.t.Helper()
	id, opts, err := e.a.BeginLogin(username)
	if err != nil {
		e.t.Fatal(err)
	}
	tok, sess, _, err := e.a.FinishLogin(id, assertion(k, opts.Challenge, username == ""))
	if err == nil {
		e.keyOf[sess.ID] = k
	}
	return tok, sess, err
}

// approval is the assertion that approves an act started with BeginBound
// (id, opts), by the key sess signed in with.
func (e *env) approval(sess model.Session, id string, opts auth.RequestOptions) auth.Approval {
	e.t.Helper()
	k := e.keyOf[sess.ID]
	if k == nil {
		e.t.Fatal("no key known for the session")
	}
	return auth.Approval{Ceremony: id, Assertion: assertion(k, opts.Challenge, false)}
}

// user is the session's user.
func (e *env) user(sess model.Session) model.User {
	var u model.User
	e.a.Store.View(func(v *store.View) error { u, _ = store.Get(v, db.Users, sess.UserID); return nil })
	return u
}

// removeKey removes key id with an approval made for it by the session's
// key.
func (e *env) removeKey(sess model.Session, id string) (bool, error) {
	e.t.Helper()
	ap, opts, err := e.a.BeginRemoveKey(sess, e.user(sess), id)
	if err != nil {
		return false, err
	}
	return e.a.RemoveKey(sess, id, e.approval(sess, ap, opts))
}

func TestRegisterAndSignIn(t *testing.T) {
	for _, eddsa := range []bool{false, true} {
		e := setup(t)
		k := webauthntest.New(rpID, origin, eddsa)
		cred, err := e.register("admin", k)
		if err != nil {
			t.Fatal(err)
		}
		if cred.COSEAlg != map[bool]int{false: -7, true: -8}[eddsa] || cred.PQ() {
			t.Fatalf("credential: %+v", cred)
		}
		// By username, and discoverable (no username, userHandle checked).
		for _, name := range []string{"admin", ""} {
			tok, sess, err := e.login(name, k)
			if err != nil {
				t.Fatalf("login %q: %v", name, err)
			}
			if sess.AuthClass != model.AuthClassical || !sess.ExpiresAt.Equal(e.now.Add(auth.SessionTTL)) {
				t.Fatalf("session: %+v", sess)
			}
			if _, u, err := e.a.Session(tok); err != nil || u.Username != "admin" {
				t.Fatalf("session lookup: %v", err)
			}
		}
	}
}

func TestLinkIsSingleUseAndExpires(t *testing.T) {
	e := setup(t)
	link, _, _ := e.a.NewRegistrationLink(host, "admin", time.Hour)
	if _, err := e.registerWith(tokenOf(link), webauthntest.New(rpID, origin, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.registerWith(tokenOf(link), webauthntest.New(rpID, origin, false)); !errors.Is(err, auth.ErrLinkInvalid) {
		t.Fatalf("reused link: %v", err)
	}
	link2, _, _ := e.a.NewRegistrationLink(host, "admin", time.Hour)
	e.now = e.now.Add(time.Hour + time.Second)
	if _, err := e.registerWith(tokenOf(link2), webauthntest.New(rpID, origin, false)); !errors.Is(err, auth.ErrLinkInvalid) {
		t.Fatalf("expired link: %v", err)
	}
	if _, err := e.registerWith("not-a-token", webauthntest.New(rpID, origin, false)); !errors.Is(err, auth.ErrLinkInvalid) {
		t.Fatalf("bogus link: %v", err)
	}
	if _, _, err := e.a.NewRegistrationLink(host, "nobody", 0); err == nil {
		t.Fatal("link for unknown user")
	}
}

func TestRejections(t *testing.T) {
	e := setup(t)
	noUV := webauthntest.New(rpID, origin, false)
	noUV.UV = false
	if _, err := e.register("admin", noUV); err == nil || !strings.Contains(err.Error(), "user verification") {
		t.Fatalf("registration without UV: %v", err)
	}
	phish := webauthntest.New(rpID, "https://master.example.com.evil.example", false)
	if _, err := e.register("admin", phish); err == nil || !strings.Contains(err.Error(), "origin") {
		t.Fatalf("wrong origin: %v", err)
	}
	k := webauthntest.New(rpID, origin, false)
	if _, err := e.register("admin", k); err != nil {
		t.Fatal(err)
	}
	// Same key twice is refused by the unique constraint.
	if _, err := e.register("admin", k); err == nil {
		t.Fatal("duplicate credential accepted")
	}
	// Sign-in without UV.
	k.UV = false
	if _, _, err := e.login("admin", k); !errors.Is(err, auth.ErrSignInFailed) {
		t.Fatalf("login without UV: %v", err)
	}
	k.UV = true
	// A key not registered here.
	if _, _, err := e.login("admin", webauthntest.New(rpID, origin, false)); !errors.Is(err, auth.ErrSignInFailed) {
		t.Fatalf("unknown key: %v", err)
	}
	// Each challenge is single use.
	id, opts, _ := e.a.BeginLogin("admin")
	r := assertion(k, opts.Challenge, false)
	if _, _, _, err := e.a.FinishLogin(id, r); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := e.a.FinishLogin(id, r); err == nil {
		t.Fatal("replayed ceremony accepted")
	}
	// Challenges expire.
	id, opts, _ = e.a.BeginLogin("admin")
	e.now = e.now.Add(auth.ChallengeTTL + time.Second)
	if _, _, _, err := e.a.FinishLogin(id, assertion(k, opts.Challenge, false)); err == nil {
		t.Fatal("expired challenge accepted")
	}
}

func TestUserEnumerationDecoys(t *testing.T) {
	e := setup(t)
	_, o1, _ := e.a.BeginLogin("ghost")
	_, o2, _ := e.a.BeginLogin("ghost")
	_, o3, _ := e.a.BeginLogin("phantom")
	if len(o1.AllowCredentials) < 1 || !slices.Equal(o1.AllowCredentials, o2.AllowCredentials) || o1.AllowCredentials[0].ID == o3.AllowCredentials[0].ID {
		t.Fatal("unknown usernames should get stable, per-name decoy credentials")
	}
	// Like real users (finding #66: decoys always numbered two or three, so
	// a user with one key or with four was known to be real): from one key
	// up to the cap, mostly few, with ids of varying common lengths.
	counts, lengths := map[int]int{}, map[int]bool{}
	const names = 2000
	for i := range names {
		o := e.a.Decoys(fmt.Sprint("nobody", i))
		counts[len(o)]++
		for _, c := range o {
			raw, _ := base64.RawURLEncoding.DecodeString(c.ID)
			lengths[len(raw)] = true
		}
	}
	for n := range counts {
		if n < 1 || n > auth.MaxKeys {
			t.Fatalf("a decoy user with %d keys: real users have 1 to %d", n, auth.MaxKeys)
		}
	}
	if counts[1] < names/10 || counts[2] < names/5 || counts[3] < names/10 || counts[4]+counts[5]+counts[6] < names/20 || len(lengths) < 4 {
		t.Fatalf("decoy shapes: counts %v, lengths %v", counts, lengths)
	}
}

// An account that has no key to sign in with (new, or its keys were removed)
// is answered like a name that nobody has, not with an empty list.
func TestAccountsWithoutKeysGetDecoys(t *testing.T) {
	e := setup(t)
	want := e.a.Decoys("admin")
	check := func(when string) {
		t.Helper()
		if _, o, err := e.a.BeginLogin("admin"); err != nil || len(want) == 0 || !slices.Equal(o.AllowCredentials, want) {
			t.Fatalf("%s: %+v, %v; want the decoys for the name, %+v", when, o.AllowCredentials, err, want)
		}
	}
	check("before the first key")
	k := webauthntest.New(rpID, origin, false)
	cred, err := e.register("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	if _, o, _ := e.a.BeginLogin("admin"); len(o.AllowCredentials) != 1 || o.AllowCredentials[0].ID != b64(k.CredentialID) {
		t.Fatalf("with a key: %+v", o.AllowCredentials)
	}
	if err := e.a.Store.Update(host, "test", func(tx *store.Tx) error {
		c, _ := store.Get(tx, db.Credentials, cred.ID)
		c.Status = model.CredentialRemoved
		return store.Put(tx, db.Credentials, c)
	}); err != nil {
		t.Fatal(err)
	}
	check("after its keys were removed")
}

// A key signs in the user it was registered for. A user handle that names
// someone else, or nobody, is refused, whoever the sign-in was started as.
func TestUserHandleMustNameTheKeysOwner(t *testing.T) {
	e := setup(t)
	e.a.Store.Update(host, "user.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser}, CreatedAt: tx.Now()})
	})
	ka, kb := webauthntest.New(rpID, origin, false), webauthntest.New(rpID, origin, false)
	if _, err := e.register("admin", ka); err != nil {
		t.Fatal(err)
	}
	if _, err := e.register("bob", kb); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"", "admin", "bob"} {
		for name, handle := range map[string][]byte{"the admin's": ka.UserHandle, "nobody's": []byte("nobody"), "the username, not the id": []byte("bob")} {
			id, opts, err := e.a.BeginLogin(username)
			if err != nil {
				t.Fatal(err)
			}
			r := assertion(kb, opts.Challenge, false)
			r.Response.UserHandle = b64(handle)
			if _, _, _, err := e.a.FinishLogin(id, r); !errors.Is(err, auth.ErrSignInFailed) {
				t.Errorf("bob's key with a user handle that is %s, sign-in started as %q: %v", name, username, err)
			}
		}
		id, opts, err := e.a.BeginLogin("")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, u, err := e.a.FinishLogin(id, assertion(kb, opts.Challenge, true)); err != nil || u.Username != "bob" {
			t.Fatalf("bob's key with bob's handle signed in %q: %v", u.Username, err)
		}
	}
}

// Finding #66: the decoy key was random at every start, while real
// credential ids never change, so asking for a name before and after a
// restart told a real user from a made-up one. With the key set (master
// derives it from the KEK) the decoys are the same at every start.
func TestDecoysSurviveARestart(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	before, after := setup(t), setup(t) // two starts: two services, each with its own random default
	_, random1, _ := before.a.BeginLogin("ghost")
	_, random2, _ := after.a.BeginLogin("ghost")
	if slices.Equal(random1.AllowCredentials, random2.AllowCredentials) {
		t.Fatal("test bug: two services share a default decoy key")
	}
	before.a.SetDecoyKey(key)
	after.a.SetDecoyKey(key)
	_, o1, _ := before.a.BeginLogin("ghost")
	_, o2, _ := after.a.BeginLogin("ghost")
	if !slices.Equal(o1.AllowCredentials, o2.AllowCredentials) {
		t.Fatal("the decoys for a name changed across a restart with the same decoy key")
	}
	after.a.SetDecoyKey([]byte("another key, as after a KEK change"))
	if _, o3, _ := after.a.BeginLogin("ghost"); slices.Equal(o1.AllowCredentials, o3.AllowCredentials) {
		t.Fatal("decoys don't depend on the decoy key")
	}
}

// An assertion naming a made-up credential was checked against a P-256
// key alone, which turns a raw 64-byte signature down at parsing, while a
// real Ed25519 key runs the whole verification: a failing sign-in took
// measurably longer for a username whose key is Ed25519. Every assertion
// is now checked once per algorithm, against the stored key for its own,
// whatever key it names.
func TestEveryAssertionIsCheckedOncePerAlgorithm(t *testing.T) {
	e := setup(t)
	kec, ked := webauthntest.New(rpID, origin, false), webauthntest.New(rpID, origin, true)
	ec, err := e.register("admin", kec)
	if err != nil {
		t.Fatal(err)
	}
	e.a.Store.Update(host, "user.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser}, CreatedAt: tx.Now()})
	})
	ed, err := e.register("bob", ked)
	if err != nil {
		t.Fatal(err)
	}
	if ec.COSEAlg != webauthn.AlgES256 || ed.COSEAlg != webauthn.AlgEdDSA {
		t.Fatalf("test bug: keys of algorithms %d and %d", ec.COSEAlg, ed.COSEAlg)
	}
	want := []int{webauthn.AlgEdDSA, webauthn.AlgES256}
	for _, tc := range []struct {
		name string
		cred *model.Credential
	}{{"no such credential", nil}, {"an ES256 key", &ec}, {"an Ed25519 key", &ed}} {
		keys, err := e.a.KeysToCheck(tc.cred)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var algs []int
		stored := 0
		for _, k := range keys {
			algs = append(algs, k.Alg)
			if k.Stored {
				stored++
				if tc.cred == nil || k.Alg != tc.cred.COSEAlg || !slices.Equal(k.Key, tc.cred.PublicKey) {
					t.Errorf("%s: the stored key is %+v", tc.name, k)
				}
			} else if tc.cred != nil && slices.Equal(k.Key, tc.cred.PublicKey) {
				t.Errorf("%s: the stored key is checked as a decoy", tc.name)
			}
		}
		slices.Sort(algs)
		if !slices.Equal(algs, want) {
			t.Errorf("%s: checked against algorithms %v, want %v", tc.name, algs, want)
		}
		if want := map[bool]int{true: 1, false: 0}[tc.cred != nil]; stored != want {
			t.Errorf("%s: %d stored keys checked, want %d", tc.name, stored, want)
		}
	}
	// Both kinds still sign in, and a made-up credential id still doesn't.
	if _, _, err := e.login("admin", kec); err != nil {
		t.Fatalf("ES256 sign-in: %v", err)
	}
	if _, _, err := e.login("bob", ked); err != nil {
		t.Fatalf("Ed25519 sign-in: %v", err)
	}
	id, opts, err := e.a.BeginLogin("ghost")
	if err != nil {
		t.Fatal(err)
	}
	ghost := webauthntest.New(rpID, origin, true)
	ghost.CredentialID = unb64(opts.AllowCredentials[0].ID)
	if _, _, _, err := e.a.FinishLogin(id, assertion(ghost, opts.Challenge, false)); !errors.Is(err, auth.ErrSignInFailed) {
		t.Fatalf("an assertion naming a decoy credential: %v", err)
	}
}

// Finding #66: sign-in finish answered "flagged" or "sunset passed" for a
// real credential id before any signature was checked, which told anyone
// which ids (and so which usernames) exist and in what state. Until the
// signature verifies there is one answer.
func TestOneAnswerUntilTheSignatureVerifies(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	cred, err := e.register("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	stranger := webauthntest.New(rpID, origin, false)
	stranger.CredentialID = k.CredentialID // knows the id (sign-in begin lists it), not the key
	try := func(key *webauthntest.Key) error {
		_, _, err := e.login("admin", key)
		return err
	}
	set := func(fn func(c *model.Credential)) {
		t.Helper()
		if err := e.a.Store.Update(host, "test", func(tx *store.Tx) error {
			c, _ := store.Get(tx, db.Credentials, cred.ID)
			fn(&c)
			return store.Put(tx, db.Credentials, c)
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Flagged: the key's holder is told, a stranger is not.
	set(func(c *model.Credential) { c.Flagged = "test" })
	if err := try(stranger); !errors.Is(err, auth.ErrSignInFailed) {
		t.Fatalf("flagged key, wrong signature: %v, want only ErrSignInFailed", err)
	}
	if err := try(k); !errors.Is(err, auth.ErrFlagged) {
		t.Fatalf("flagged key, its own signature: %v", err)
	}
	set(func(c *model.Credential) { c.Flagged = "" })

	// Past the sunset.
	saved := e.now
	e.now = time.Date(2027, 7, 1, 0, 0, 1, 0, time.UTC)
	if err := try(stranger); !errors.Is(err, auth.ErrSignInFailed) {
		t.Fatalf("after the sunset, wrong signature: %v, want only ErrSignInFailed", err)
	}
	if err := try(k); !errors.Is(err, auth.ErrClassicalSunset) {
		t.Fatalf("after the sunset, the key's own signature: %v", err)
	}
	e.now = saved

	// A credential id nobody registered, a removed key and a suspended
	// user all look the same too.
	if err := try(webauthntest.New(rpID, origin, false)); !errors.Is(err, auth.ErrSignInFailed) {
		t.Fatalf("unknown credential: %v", err)
	}
	e.a.Store.Update(host, "user.suspend", func(tx *store.Tx) error {
		u := store.List(tx, db.Users)[0]
		u.Status = model.UserSuspended
		return store.Put(tx, db.Users, u)
	})
	for name, key := range map[string]*webauthntest.Key{"stranger": stranger, "holder": k} {
		if err := try(key); !errors.Is(err, auth.ErrSignInFailed) {
			t.Fatalf("suspended user, %s: %v", name, err)
		}
	}
	// None of the refused attempts was recorded as a use of the key.
	var c model.Credential
	e.a.Store.View(func(v *store.View) error { c, _ = store.Get(v, db.Credentials, cred.ID); return nil })
	if !c.LastUsedAt.IsZero() || c.SignCount != cred.SignCount {
		t.Fatalf("a refused sign-in was recorded: %+v", c)
	}
}

// spec §3a: a counter that doesn't increase flags the key and refuses it.
func TestCloneDetection(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	if _, err := e.register("admin", k); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.login("admin", k); err != nil {
		t.Fatal(err)
	}
	k.Count -= 2 // the clone is behind the original
	if _, _, err := e.login("admin", k); !errors.Is(err, auth.ErrFlagged) {
		t.Fatalf("rewound counter: %v", err)
	}
	k.Count += 10 // even a later, valid counter is refused once flagged
	if _, _, err := e.login("admin", k); !errors.Is(err, auth.ErrFlagged) {
		t.Fatalf("flagged key signed in: %v", err)
	}
	var flagged bool
	e.a.Store.View(func(v *store.View) error {
		for _, a := range func() []store.AuditEntry { a, _ := store.ListJournal(e.a.Store, store.Audit); return a }() {
			flagged = flagged || a.Action == "credential.flag"
		}
		return nil
	})
	if !flagged {
		t.Fatal("no audit record for the flag")
	}
}

// Adding a key needs an assertion by one of the user's keys made for that
// registration: a fresh session alone let anyone holding its cookie add a
// key of their own (round-8 #210). A session past the step-up window adds
// one with it.
func TestAddKeyNeedsApproval(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	e.register("admin", k)
	tok, sess, err := e.login("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	_, u, _ := e.a.Session(tok)
	k2 := webauthntest.New(rpID, origin, true)
	register := func(id string, opts auth.CreationOptions) auth.RegistrationResponse {
		cd, ao := k2.Create(unb64(opts.Challenge), unb64(opts.User.ID))
		var r auth.RegistrationResponse
		r.RawID, r.Type = b64(k2.CredentialID), "public-key"
		r.Response.ClientDataJSON, r.Response.AttestationObject = b64(cd), b64(ao)
		return r
	}
	// No approval: refused, and the registration is spent.
	id, opts, _, _, err := e.a.BeginAddKey(sess, u)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.ExcludeCredentials) != 1 {
		t.Fatal("existing key not excluded")
	}
	if _, err := e.a.FinishAddKey(sess, id, register(id, opts), "backup", auth.Approval{}); !errors.Is(err, auth.ErrApprovalNeeded) {
		t.Fatalf("added without an approval: %v", err)
	}
	if len(e.keys(u.ID)) != 1 {
		t.Fatal("a key was added without an approval")
	}
	// An approval made for another registration: refused.
	id1, _, ap1, apOpts1, _ := e.a.BeginAddKey(sess, u)
	id2, opts2, _, _, _ := e.a.BeginAddKey(sess, u)
	if _, err := e.a.FinishAddKey(sess, id2, register(id2, opts2), "backup", e.approval(sess, ap1, apOpts1)); !errors.Is(err, auth.ErrBoundMismatch) {
		t.Fatalf("an approval for registration %s added a key in %s: %v", id1, id2, err)
	}
	// Its own approval, with the session past the step-up window.
	e.now = e.now.Add(auth.StepUpWindow + time.Second)
	id, opts, ap, apOpts, err := e.a.BeginAddKey(sess, u)
	if err != nil {
		t.Fatal(err)
	}
	if apOpts.UserVerification != "required" || len(apOpts.AllowCredentials) != 1 {
		t.Fatalf("approval options %+v", apOpts)
	}
	c, err := e.a.FinishAddKey(sess, id, register(id, opts), "backup", e.approval(sess, ap, apOpts))
	if err != nil {
		t.Fatal(err)
	}
	if a := e.lastAudit(); a.Action != "credential.add" || a.Actor.CredentialID == "" || a.Actor.CredentialID == c.ID {
		t.Fatalf("audit %+v: the approving key should be the actor", a)
	}
	if err := e.a.Logout(tok); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.a.Session(tok); !errors.Is(err, auth.ErrNoSession) {
		t.Fatal("session survives logout")
	}
}

// spec §3b, from day one.
func TestClassicalSunset(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	if _, err := e.register("admin", k); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)

	// A session started 2 hours before the cutoff ends exactly at it.
	e.now = cutoff.Add(-2 * time.Hour)
	tok, sess, err := e.login("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	if !sess.ExpiresAt.Equal(cutoff) {
		t.Fatalf("classical session expires %v, want the cutoff %v", sess.ExpiresAt, cutoff)
	}
	st := e.a.SunsetStatus()
	if st.DaysLeft != 1 || !st.LockoutRisk || len(st.AdminsWithoutPQ) != 1 {
		t.Fatalf("status before cutoff: %+v", st)
	}

	// Last second: still accepted.
	e.now = cutoff.Add(-time.Second)
	if _, _, err := e.login("admin", k); err != nil {
		t.Fatalf("at 23:59:59: %v", err)
	}
	// Cutoff: refused everywhere.
	e.now = cutoff
	if _, _, err := e.a.Session(tok); !errors.Is(err, auth.ErrNoSession) {
		t.Fatal("classical session alive after the cutoff")
	}
	if _, _, err := e.login("admin", k); !errors.Is(err, auth.ErrClassicalSunset) {
		t.Fatalf("sign-in after cutoff: %v", err)
	}
	link, _, _ := e.a.NewRegistrationLink(host, "admin", time.Hour)
	if _, _, err := e.a.BeginRegistration(tokenOf(link)); !errors.Is(err, auth.ErrClassicalSunset) {
		t.Fatalf("registration after cutoff: %v", err)
	}
	if st := e.a.SunsetStatus(); !st.Passed || st.DaysLeft != 0 {
		t.Fatalf("status after cutoff: %+v", st)
	}
}

func TestWarnLevels(t *testing.T) {
	for days, want := range map[int]int{365: 0, 91: 0, 90: 90, 31: 90, 30: 30, 8: 30, 7: 7, 2: 7, 1: 1, 0: 1} {
		if got := auth.WarnLevel(days); got != want {
			t.Errorf("WarnLevel(%d) = %d, want %d", days, got, want)
		}
	}
	cut := time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)
	if auth.DaysLeft(cut.Add(-time.Minute), cut) != 1 || auth.DaysLeft(cut.Add(-24*time.Hour-time.Minute), cut) != 2 || auth.DaysLeft(cut, cut) != 0 {
		t.Fatal("DaysLeft rounding")
	}
}

func TestSuspendedUser(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	e.register("admin", k)
	tok, _, _ := e.login("admin", k)
	e.a.Store.Update(host, "user.suspend", func(tx *store.Tx) error {
		u := store.List(tx, db.Users)[0]
		u.Status = model.UserSuspended
		return store.Put(tx, db.Users, u)
	})
	if _, _, err := e.a.Session(tok); err == nil {
		t.Fatal("suspended user's session still valid")
	}
	if _, _, err := e.login("admin", k); err == nil {
		t.Fatal("suspended user signed in")
	}
}
