// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/store"
)

// These tests start the server's key policy on a store that the version
// before the hardware_keys setting wrote (testdata/README.md), with the
// keys its accounts registered then.

const fixtureRP, fixtureOrigin = "control.example.test", "https://control.example.test"

// The accounts of the fixture and the keys each registered.
var fixtureKeys = []struct{ user, role, key string }{
	{"admin", model.RoleSuperadmin, "admin-1"},
	{"admin", model.RoleSuperadmin, "admin-2"},
	{"ops", model.RoleAdmin, "ops-1"},
	{"bob", model.RoleUser, "bob-1"},
}

// fixtureKey is the key of that name, as testdata/storegen made it and
// left it: it has signed once, so its signature counter stands at 1 (a
// key that started again from 0 would rightly be flagged as a clone).
func fixtureKey(name string) *webauthntest.Key {
	seed := sha256.Sum256([]byte("subspace test fixture key: " + name))
	id := sha256.Sum256([]byte("subspace test fixture credential: " + name))
	k := webauthntest.FromSeed(fixtureRP, fixtureOrigin, seed[:], id[:])
	k.Count = 1
	return k
}

// holders are the fixture's keys, held for the length of a test.
type holders map[string]*webauthntest.Key

func fixtureHolders() holders {
	h := holders{}
	for _, f := range fixtureKeys {
		h[f.key] = fixtureKey(f.key)
	}
	return h
}

// olderStore opens a copy of the fixture with the current code.
func olderStore(t *testing.T) *auth.Service {
	t.Helper()
	src, dir := filepath.Join("testdata", "store-before-hardware-keys"), t.TempDir()
	files, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(src, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f.Name()), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, _, err := store.Open(dir, db.Schema, store.Options{})
	if err != nil {
		t.Fatalf("the current version can't open a store of the version before: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	he, _ := hostenv.FromVars(nil)
	return auth.New(s, &webauthn.Config{RPID: fixtureRP, Origin: fixtureOrigin, RequireUV: true}, he, fixtureOrigin)
}

var fixtureClients int

// fixtureClient is a browser at an address of its own, so that the
// per-address limits of the sign-in service stay out of the way.
func fixtureClient() auth.Client {
	fixtureClients++
	return auth.Client{Host: fmt.Sprintf("192.0.2.%d", fixtureClients), Net: fmt.Sprintf("198.51.%d.0/24", fixtureClients)}
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64u(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signIn signs username in with k through the sign-in service.
func signIn(t *testing.T, a *auth.Service, username string, k *webauthntest.Key) (model.User, error) {
	t.Helper()
	cer, opts, err := a.BeginLoginFrom(fixtureClient(), username)
	if err != nil {
		t.Fatal(err)
	}
	cd, ad, sig := k.Get(unb64u(t, opts.Challenge))
	var r auth.AssertionResponse
	r.ID, r.RawID, r.Type = b64u(k.CredentialID), b64u(k.CredentialID), "public-key"
	r.Response.ClientDataJSON, r.Response.AuthenticatorData, r.Response.Signature = b64u(cd), b64u(ad), b64u(sig)
	_, _, u, err := a.FinishLogin(cer, r)
	return u, err
}

// register registers k for username through a registration link.
func register(t *testing.T, a *auth.Service, username string, k *webauthntest.Key) (model.Credential, error) {
	t.Helper()
	link, _, err := a.NewRegistrationLink(testHost, username, 0)
	if err != nil {
		t.Fatal(err)
	}
	tok := link[strings.LastIndex(link, "/")+1:]
	cer, opts, err := a.BeginRegistrationFrom(fixtureClient(), tok)
	if err != nil {
		return model.Credential{}, err
	}
	cd, ao := k.Create(unb64u(t, opts.Challenge), unb64u(t, opts.User.ID))
	var r auth.RegistrationResponse
	r.ID, r.RawID, r.Type = b64u(k.CredentialID), b64u(k.CredentialID), "public-key"
	r.Response.ClientDataJSON, r.Response.AttestationObject = b64u(cd), b64u(ao)
	return a.FinishRegistration(tok, cer, r, "new")
}

// everyoneSignsIn fails the test unless every key of the fixture still
// signs its owner in, with the role they had.
func (h holders) everyoneSignsIn(t *testing.T, a *auth.Service) {
	t.Helper()
	for _, f := range fixtureKeys {
		u, err := signIn(t, a, f.user, h[f.key])
		if err != nil {
			t.Errorf("%s (%s) can no longer sign in with %s: %v", f.user, f.role, f.key, err)
		} else if u.Username != f.user || u.Role() != f.role {
			t.Errorf("%s signed in as %s (%s), want %s (%s)", f.key, u.Username, u.Role(), f.user, f.role)
		}
	}
}

// vendorFiles writes an attestation roots file and a models file as an
// operator fills them in.
func vendorFiles(t *testing.T, v *webauthntest.Vendor, models ...[16]byte) (roots, modelsFile string) {
	t.Helper()
	dir := t.TempDir()
	roots, modelsFile = filepath.Join(dir, "roots.pem"), filepath.Join(dir, "models")
	if err := os.WriteFile(roots, v.RootPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, m := range models {
		fmt.Fprintf(&b, "%x\n", m)
	}
	if err := os.WriteFile(modelsFile, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return roots, modelsFile
}

// The upgrade as deploy-next.sh install-master and master install do it:
// the unit names the two files, which hold comments only. Nobody's
// sign-in changes, the store records "warn", and the server says who the
// rule would refuse.
func TestUpgradeOfAStoreFromBeforeTheSetting(t *testing.T) {
	a, keys := olderStore(t), fixtureHolders()
	if got := hardwareKeysOf(a); got != "" {
		t.Fatalf("the fixture has hardware_keys %q; it should predate the setting", got)
	}
	dir := t.TempDir()
	roots, models := filepath.Join(dir, "attestation-roots.pem"), filepath.Join(dir, "allowed-aaguids")
	if err := os.WriteFile(roots, []byte(attestationRootsPlaceholder), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(models, []byte(allowedAAGUIDsPlaceholder), 0o600); err != nil {
		t.Fatal(err)
	}
	log := start(t, a, roots, models)
	if got := hardwareKeysOf(a); got != db.HardwareKeysWarn {
		t.Fatalf("the upgrade recorded hardware_keys %q, want warn", got)
	}
	if !strings.Contains(log, "NOT ENFORCED") || !strings.Contains(log, "level=ERROR") {
		t.Errorf("the first start does not say loudly that the rule is off:\n%s", log)
	}
	for _, name := range []string{"admin", "ops"} {
		if !strings.Contains(log, name) {
			t.Errorf("the first start does not name %s among those the rule would refuse:\n%s", name, log)
		}
	}
	keys.everyoneSignsIn(t, a)
	// And nothing about registration changed for anyone either.
	for _, user := range []string{"admin", "ops", "bob"} {
		if _, err := register(t, a, user, webauthntest.New(fixtureRP, fixtureOrigin, true)); err != nil {
			t.Errorf("%s can no longer register a key after the upgrade: %v", user, err)
		}
	}
	// A second start changes nothing.
	start(t, a, roots, models)
	if got := hardwareKeysOf(a); got != db.HardwareKeysWarn {
		t.Fatalf("the second start changed hardware_keys to %q", got)
	}
	keys.everyoneSignsIn(t, a)
}

// The same upgrade where the operator filled the two files in before the
// first start of the new version: the keys on file were never attested,
// so enforcing would lock every superadmin out, and the store records
// "warn" all the same.
func TestUpgradeWithRootsConfiguredLocksNobodyOut(t *testing.T) {
	a, keys := olderStore(t), fixtureHolders()
	v := webauthntest.NewVendor("Example Keys")
	model1 := [16]byte{0x7e, 0x57, 0xc0, 0xde, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0xa0, 0x01}
	roots, models := vendorFiles(t, v, model1)
	log := start(t, a, roots, models)
	if got := hardwareKeysOf(a); got != db.HardwareKeysWarn {
		t.Fatalf("the upgrade recorded hardware_keys %q with every superadmin on unattested keys, want warn", got)
	}
	if !strings.Contains(log, "NOT ENFORCED") {
		t.Errorf("the first start does not say that the rule is off:\n%s", log)
	}
	keys.everyoneSignsIn(t, a)

	// The way out the documents describe: each superadmin and admin adds
	// a hardware key, then the operator turns the rule on.
	for _, user := range []string{"admin", "ops"} {
		k := webauthntest.New(fixtureRP, fixtureOrigin, true)
		k.Vendor, k.AAGUID = v, model1
		c, err := register(t, a, user, k)
		if err != nil {
			t.Fatalf("%s can't add a hardware key under warn: %v", user, err)
		}
		if c.Kind != "hardware" {
			t.Fatalf("%s's attested key of an approved model was recorded as %q", user, c.Kind)
		}
		defer func(user string, k *webauthntest.Key) {
			if _, err := signIn(t, a, user, k); err != nil {
				t.Errorf("enforced, %s can't sign in with the hardware key: %v", user, err)
			}
		}(user, k)
	}
	if err := a.Store.Update(testHost, "config.set", func(tx *store.Tx) error {
		c, _ := store.Get(tx, db.Config, db.ConfigID)
		c.HardwareKeys = db.HardwareKeysEnforce
		return store.Put(tx, db.Config, c)
	}); err != nil {
		t.Fatal(err)
	}
	if log := start(t, a, roots, models); strings.Contains(log, "NOT ENFORCED") || strings.Contains(log, "level=ERROR") {
		t.Errorf("enforced with roots, models and a hardware key each, the start still complains:\n%s", log)
	}
	// Now the keys from before sign in the user only.
	for _, f := range fixtureKeys {
		_, err := signIn(t, a, f.user, keys[f.key])
		switch {
		case f.role == model.RoleUser && err != nil:
			t.Errorf("enforced, the user %s can't sign in with a passkey: %v", f.user, err)
		case f.role != model.RoleUser && !errors.Is(err, auth.ErrHardwareKeyNeeded):
			t.Errorf("enforced, %s (%s) signing in with the unattested %s: %v, want ErrHardwareKeyNeeded", f.user, f.role, f.key, err)
		}
	}
}
