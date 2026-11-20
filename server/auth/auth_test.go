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
	"github.com/team-mirae/subspace/server/auth"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/hostenv"
	"github.com/team-mirae/subspace/server/store"
	"github.com/team-mirae/subspace/server/webauthn"
	"github.com/team-mirae/subspace/server/webauthn/webauthntest"
)

const (
	rpID   = "hyperspace.teammirae.dev"
	origin = "https://hyperspace.teammirae.dev"
)

var host = store.Actor{Host: "host:test"}

type env struct {
	t   *testing.T
	a   *auth.Service
	now time.Time
}

func setup(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, now: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)}
	clock := func() time.Time { return e.now }
	s, _, err := store.Open(t.TempDir(), db.Schema, store.Options{Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d := validate.Deployment{ControlHost: rpID, RPID: rpID, MeshDomain: "subspace.teammirae.dev",
		GateDomain: "zeropoint.teammirae.dev", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	if _, err := db.Init(s, host, d, "admin"); err != nil {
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
	return tok, sess, err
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
	phish := webauthntest.New(rpID, "https://hyperspace.teammirae.dev.evil.example", false)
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
	if len(o1.AllowCredentials) < 2 || !slices.Equal(o1.AllowCredentials, o2.AllowCredentials) || o1.AllowCredentials[0].ID == o3.AllowCredentials[0].ID {
		t.Fatal("unknown usernames should get stable, per-name decoy credentials")
	}
	// Like real users: two or three keys, ids of varying common lengths
	// (not always one 32-byte id).
	counts, lengths := map[int]bool{}, map[int]bool{}
	for i := range 200 {
		_, o, _ := e.a.BeginLogin(fmt.Sprint("nobody", i))
		counts[len(o.AllowCredentials)] = true
		for _, c := range o.AllowCredentials {
			raw, _ := base64.RawURLEncoding.DecodeString(c.ID)
			lengths[len(raw)] = true
		}
	}
	if !counts[2] || !counts[3] || len(counts) != 2 || len(lengths) < 4 {
		t.Fatalf("decoy shapes: counts %v, lengths %v", counts, lengths)
	}
}

// A flood of begin calls evicts the oldest pending ceremonies, never a
// random one (finding #21).
func TestCeremonyEvictionOldestFirst(t *testing.T) {
	e := setup(t)
	first, _, _ := e.a.BeginLogin("")
	var ids []string
	for range 10000 {
		id, _, _ := e.a.BeginLogin("")
		ids = append(ids, id)
	}
	expired := func(id string) bool {
		_, _, _, err := e.a.FinishLogin(id, auth.AssertionResponse{})
		return err != nil && strings.Contains(err.Error(), "expired")
	}
	if !expired(first) {
		t.Fatal("oldest ceremony survived a full table")
	}
	for _, id := range ids[len(ids)-100:] {
		if expired(id) {
			t.Fatal("a recent ceremony was evicted")
		}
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

func TestAddKeyNeedsFreshSession(t *testing.T) {
	e := setup(t)
	k := webauthntest.New(rpID, origin, false)
	e.register("admin", k)
	tok, sess, err := e.login("admin", k)
	if err != nil {
		t.Fatal(err)
	}
	_, u, _ := e.a.Session(tok)
	k2 := webauthntest.New(rpID, origin, true)
	id, opts, err := e.a.BeginAddKey(sess, u)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.ExcludeCredentials) != 1 {
		t.Fatal("existing key not excluded")
	}
	cd, ao := k2.Create(unb64(opts.Challenge), unb64(opts.User.ID))
	var r auth.RegistrationResponse
	r.RawID, r.Type = b64(k2.CredentialID), "public-key"
	r.Response.ClientDataJSON, r.Response.AttestationObject = b64(cd), b64(ao)
	if _, err := e.a.FinishAddKey(sess, id, r, "backup"); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(auth.StepUpWindow + time.Second)
	if _, _, err := e.a.BeginAddKey(sess, u); !errors.Is(err, auth.ErrNotFresh) {
		t.Fatalf("stale session: %v", err)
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
