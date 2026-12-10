// SPDX-License-Identifier: BSD-2-Clause

package auth_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/identity"
	"github.com/team-mirae/subspace/master/store"
)

// The hardware-key rule: superadmins and admins register
// and sign in with attested hardware keys only, users with any key.

// Models of the made-up vendor: one the network approves, one it doesn't,
// and what a passkey provider calls itself.
var (
	approvedModel   = [16]byte{0x7e, 0x57, 0xc0, 0xde, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0xa0, 0x01}
	unapprovedModel = [16]byte{0x7e, 0x57, 0xc0, 0xde, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0xa0, 0x02}
	passkeyProvider = [16]byte{0xfb, 0xfc, 0x30, 0x07}
)

// attest gives the service v's attestation root and the approved model, as
// master serve does from -attestation-roots and -allowed-aaguids-file.
func (e *env) attest(v *webauthntest.Vendor) {
	e.a.WA.AttestationRoots = v.Pool()
	e.a.HardwareAAGUIDs = [][16]byte{approvedModel}
}

// hardwareKeys sets the network's hardware_keys setting.
func (e *env) hardwareKeys(mode string) {
	e.t.Helper()
	if err := e.a.Store.Update(host, "config.set", func(tx *store.Tx) error {
		c, _ := store.Get(tx, db.Config, db.ConfigID)
		c.HardwareKeys = mode
		return store.Put(tx, db.Config, c)
	}); err != nil {
		e.t.Fatal(err)
	}
}

// addUser adds an account with a role.
func (e *env) addUser(name, role string) model.User {
	e.t.Helper()
	u := model.User{ID: db.NewID(), Username: name, Status: model.UserActive, Roles: []string{role}}
	if err := e.a.Store.Update(host, "user.add", func(tx *store.Tx) error {
		u.CreatedAt = tx.Now()
		return store.Insert(tx, db.Users, u)
	}); err != nil {
		e.t.Fatal(err)
	}
	return u
}

// setRole changes an account's role (no command does yet; a role change
// by any path is a write to the user's row).
func (e *env) setRole(name, role string) {
	e.t.Helper()
	if err := e.a.Store.Update(host, "user.role", func(tx *store.Tx) error {
		for _, u := range store.List(tx, db.Users) {
			if u.Username == name {
				u.Roles = []string{role}
				return store.Put(tx, db.Users, u)
			}
		}
		return errors.New("no such user")
	}); err != nil {
		e.t.Fatal(err)
	}
}

// hardwareKey is a key the vendor attests, of the approved model, that
// can't be backed up.
func hardwareKey(v *webauthntest.Vendor) *webauthntest.Key {
	k := webauthntest.New(rpID, origin, false)
	k.Vendor, k.AAGUID = v, approvedModel
	return k
}

// syncedPasskey is what a passkey provider makes: no attestation,
// backup-eligible and backed up.
func syncedPasskey() *webauthntest.Key {
	k := webauthntest.New(rpID, origin, false)
	k.AAGUID, k.BackupEligible, k.BackedUp = passkeyProvider, true, true
	return k
}

// The kinds of key that are not hardware keys, each for its own reason.
func notHardware(v *webauthntest.Vendor) map[string]*webauthntest.Key {
	backedUp := hardwareKey(v)
	backedUp.BackupEligible, backedUp.BackedUp = true, true
	eligible := hardwareKey(v)
	eligible.BackupEligible = true
	otherModel := hardwareKey(v)
	otherModel.AAGUID = unapprovedModel
	otherVendor := hardwareKey(webauthntest.NewVendor("Another Vendor"))
	claimed := webauthntest.New(rpID, origin, false) // says it is the approved model; nothing vouches for it
	claimed.AAGUID = approvedModel
	return map[string]*webauthntest.Key{
		"a synced passkey":                        syncedPasskey(),
		"a software key without attestation":      webauthntest.New(rpID, origin, false),
		"an unattested key claiming the model":    claimed,
		"an attested key that is backed up":       backedUp,
		"an attested key that is backup-eligible": eligible,
		"an attested key of another model":        otherModel,
		"a key attested by another vendor":        otherVendor,
	}
}

func TestHardwareKeyRuleAtRegistration(t *testing.T) {
	e := setup(t)
	v := webauthntest.NewVendor("Example Keys")
	e.attest(v)
	e.hardwareKeys(db.HardwareKeysEnforce)
	e.addUser("amy", model.RoleAdmin)
	e.addUser("bob", model.RoleUser)

	for _, name := range []string{"admin", "amy"} { // the superadmin and an admin
		for what, k := range notHardware(v) {
			if _, err := e.register(name, k); !errors.Is(err, auth.ErrHardwareKeyNeeded) {
				t.Errorf("%s registered %s: %v", name, what, err)
			}
		}
		c, err := e.register(name, hardwareKey(v))
		if err != nil || c.Kind != string(identity.HardwareKey) {
			t.Fatalf("%s registers a hardware key: kind %q, %v", name, c.Kind, err)
		}
	}
	// A refused registration stored nothing and left the link usable.
	if n := len(e.keys(e.userNamed("admin").ID)); n != 1 {
		t.Fatalf("the superadmin holds %d keys, want the hardware key only", n)
	}
	// An ordinary user registers any of them (attestation roots once
	// refused every key without trusted attestation, for everyone), and
	// each is recorded as what it is.
	for what, k := range notHardware(v) {
		c, err := e.register("bob", k)
		if err != nil || c.Kind != string(identity.Passkey) {
			t.Errorf("a user registers %s: kind %q, %v", what, c.Kind, err)
		}
	}
	if c, err := e.register("bob", hardwareKey(v)); err != nil || c.Kind != string(identity.HardwareKey) {
		t.Fatalf("a user registers a hardware key: kind %q, %v", c.Kind, err)
	}
}

func (e *env) userNamed(name string) model.User {
	e.t.Helper()
	var out model.User
	e.a.Store.View(func(v *store.View) error {
		for _, u := range store.List(v, db.Users) {
			if u.Username == name {
				out = u
			}
		}
		return nil
	})
	if out.ID == "" {
		e.t.Fatalf("no user %s", name)
	}
	return out
}

// What the browser is told: with attestation roots every new key is asked
// for attestation; an account that must register a hardware key is offered
// security keys only.
func TestRegistrationOptionsUnderHardwareKeyRule(t *testing.T) {
	e := setup(t)
	e.addUser("bob", model.RoleUser)
	begin := func(name string) auth.CreationOptions {
		t.Helper()
		link, _, err := e.a.NewRegistrationLink(host, name, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, opts, err := e.a.BeginRegistration(tokenOf(link))
		if err != nil {
			t.Fatal(err)
		}
		return opts
	}
	// Not enforced, no roots: as it always was.
	for _, name := range []string{"admin", "bob"} {
		if o := begin(name); o.Attestation != "none" || o.AuthenticatorSelection.AuthenticatorAttachment != "" {
			t.Fatalf("%s, nothing configured: %+v", name, o)
		}
	}
	e.attest(webauthntest.NewVendor("Example Keys"))
	if o := begin("admin"); o.Attestation != "direct" || o.AuthenticatorSelection.AuthenticatorAttachment != "" {
		t.Fatalf("superadmin, roots, not enforced: %+v", o)
	}
	e.hardwareKeys(db.HardwareKeysEnforce)
	if o := begin("admin"); o.Attestation != "direct" || o.AuthenticatorSelection.AuthenticatorAttachment != "cross-platform" ||
		o.AuthenticatorSelection.UserVerification != "required" {
		t.Fatalf("superadmin, enforced: %+v", o)
	}
	if o := begin("bob"); o.Attestation != "direct" || o.AuthenticatorSelection.AuthenticatorAttachment != "" {
		t.Fatalf("user, enforced: %+v", o)
	}
}

// Turning the rule on refuses, from that commit, every key of a superadmin
// or admin that is not a hardware key: at sign-in, in a session made with
// one, and as the approval of an act. Users are not touched.
func TestHardwareKeyRuleAtSignIn(t *testing.T) {
	e := setup(t)
	v := webauthntest.NewVendor("Example Keys")
	e.addUser("amy", model.RoleAdmin)
	e.addUser("bob", model.RoleUser)

	// Before: no roots, the rule not enforced (a network from before the
	// rule could be enforced). Everyone registers what they have.
	legacy := map[string]*webauthntest.Key{"admin": syncedPasskey(), "amy": syncedPasskey(), "bob": syncedPasskey()}
	toks := map[string]string{}
	sessions := map[string]model.Session{}
	for name, k := range legacy {
		if c, err := e.register(name, k); err != nil || c.Kind != "" {
			t.Fatalf("%s registers before the rule: kind %q, %v", name, c.Kind, err)
		}
		tok, sess, err := e.login(name, k)
		if err != nil {
			t.Fatalf("%s signs in before the rule: %v", name, err)
		}
		toks[name], sessions[name] = tok, sess
	}
	// The operator gives the roots and models; the superadmin adds a
	// hardware key next to the passkey. Still nothing is refused.
	e.attest(v)
	hw := hardwareKey(v)
	if c, err := e.addKey(sessions["admin"], hw, "hardware"); err != nil || c.Kind != string(identity.HardwareKey) {
		t.Fatalf("superadmin adds a hardware key: kind %q, %v", c.Kind, err)
	}
	if _, _, err := e.login("admin", legacy["admin"]); err != nil {
		t.Fatalf("not enforced, a superadmin's passkey: %v", err)
	}
	hwTok, hwSess, err := e.login("admin", hw)
	if err != nil {
		t.Fatal(err)
	}

	e.hardwareKeys(db.HardwareKeysEnforce)

	for _, name := range []string{"admin", "amy"} {
		if _, _, err := e.login(name, legacy[name]); !errors.Is(err, auth.ErrHardwareKeyNeeded) {
			t.Errorf("enforced, %s signs in with a passkey: %v", name, err)
		}
		if _, _, err := e.a.Session(toks[name]); !errors.Is(err, auth.ErrNoSession) {
			t.Errorf("enforced, %s's session made with a passkey: %v", name, err)
		}
	}
	if _, _, err := e.login("bob", legacy["bob"]); err != nil {
		t.Errorf("enforced, a user's passkey: %v", err)
	}
	if _, _, err := e.a.Session(toks["bob"]); err != nil {
		t.Errorf("enforced, a user's session: %v", err)
	}
	if _, _, err := e.a.Session(hwTok); err != nil {
		t.Fatalf("enforced, the superadmin's session made with the hardware key: %v", err)
	}
	if _, _, err := e.login("admin", hw); err != nil {
		t.Fatalf("enforced, the superadmin's hardware key: %v", err)
	}
	// The passkey approves nothing either, even from a hardware-key
	// session (an enrollment approval is such an act).
	admin := e.user(hwSess)
	id, opts, err := e.a.BeginBound(hwSess, admin, auth.PurposeEnroll, []byte("request"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.FinishBound(hwSess, id, assertion(legacy["admin"], opts.Challenge, false), auth.PurposeEnroll, []byte("request")); !errors.Is(err, auth.ErrHardwareKeyNeeded) {
		t.Fatalf("enforced, a superadmin's passkey approves an enrollment: %v", err)
	}
	id, opts, err = e.a.BeginBound(hwSess, admin, auth.PurposeEnroll, []byte("request"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.FinishBound(hwSess, id, assertion(hw, opts.Challenge, false), auth.PurposeEnroll, []byte("request")); err != nil {
		t.Fatalf("enforced, the hardware key approves: %v", err)
	}
	// And no further passkey can be added to the account.
	if _, err := e.addKey(hwSess, syncedPasskey(), "passkey"); !errors.Is(err, auth.ErrHardwareKeyNeeded) {
		t.Fatalf("enforced, a superadmin adds a passkey: %v", err)
	}
	// Back to warn: the passkey works again (the operator's way out).
	e.hardwareKeys(db.HardwareKeysWarn)
	if _, _, err := e.login("amy", legacy["amy"]); err != nil {
		t.Fatalf("warn again, an admin's passkey: %v", err)
	}
}

// A user who becomes an admin is held to the rule from then on: a passkey
// that signed them in as a user no longer does, the session made with it
// ends, and a hardware key they registered as a user still counts.
func TestPromotedUserNeedsHardwareKey(t *testing.T) {
	e := setup(t)
	v := webauthntest.NewVendor("Example Keys")
	e.attest(v)
	e.hardwareKeys(db.HardwareKeysEnforce)
	e.addUser("bob", model.RoleUser)
	e.addUser("carol", model.RoleUser)

	pk, hw := syncedPasskey(), hardwareKey(v)
	if _, err := e.register("bob", pk); err != nil {
		t.Fatal(err)
	}
	if _, err := e.register("carol", hw); err != nil {
		t.Fatal(err)
	}
	bobTok, _, err := e.login("bob", pk)
	if err != nil {
		t.Fatal(err)
	}
	carolTok, _, err := e.login("carol", hw)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{model.RoleAdmin, model.RoleSuperadmin} {
		e.setRole("bob", role)
		e.setRole("carol", role)
		if _, _, err := e.a.Session(bobTok); !errors.Is(err, auth.ErrNoSession) {
			t.Fatalf("promoted to %s, the session made with a passkey: %v", role, err)
		}
		if _, _, err := e.login("bob", pk); !errors.Is(err, auth.ErrHardwareKeyNeeded) {
			t.Fatalf("promoted to %s, signs in with a passkey: %v", role, err)
		}
		if _, _, err := e.a.Session(carolTok); err != nil {
			t.Fatalf("promoted to %s, the session made with a hardware key: %v", role, err)
		}
		if _, _, err := e.login("carol", hw); err != nil {
			t.Fatalf("promoted to %s, signs in with a hardware key: %v", role, err)
		}
	}
	st := e.a.KeyRuleStatus()
	if !slices.Equal(st.WithoutHardware, []string{"admin", "bob"}) {
		t.Fatalf("without a hardware key: %v", st.WithoutHardware)
	}
	// Demoted again, the passkey is a user's key again.
	e.setRole("bob", model.RoleUser)
	if _, _, err := e.login("bob", pk); err != nil {
		t.Fatalf("a user again: %v", err)
	}
}

// Enforced on a server that can't tell a hardware key (no roots, or no
// approved models): a superadmin or admin is told before touching a key,
// and nothing they hold registers. Users are not affected.
func TestHardwareKeyRuleWithoutRootsOrModels(t *testing.T) {
	e := setup(t)
	v := webauthntest.NewVendor("Example Keys")
	e.hardwareKeys(db.HardwareKeysEnforce)
	e.addUser("bob", model.RoleUser)

	check := func(when string) {
		t.Helper()
		link, _, err := e.a.NewRegistrationLink(host, "admin", 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := e.a.BeginRegistration(tokenOf(link)); !errors.Is(err, auth.ErrNoHardwareModels) {
			t.Fatalf("%s: a superadmin begins registering: %v", when, err)
		}
		if _, err := e.register("bob", syncedPasskey()); err != nil {
			t.Fatalf("%s: a user registers a passkey: %v", when, err)
		}
	}
	check("no roots")
	e.a.WA.AttestationRoots = v.Pool()
	check("roots, no models")
	if c, err := e.register("bob", hardwareKey(v)); err != nil || c.Kind != string(identity.Passkey) {
		t.Fatalf("roots, no models: an attested key is %q, %v (no model is approved: none is a hardware key)", c.Kind, err)
	}
	e.a.HardwareAAGUIDs = [][16]byte{approvedModel}
	if _, err := e.register("admin", hardwareKey(v)); err != nil {
		t.Fatalf("roots and models: %v", err)
	}
}

// While the rule is not enforced nothing is refused, whatever the server
// was given, and the status names who it would refuse.
func TestHardwareKeyRuleNotEnforced(t *testing.T) {
	e := setup(t) // hardware_keys = warn
	v := webauthntest.NewVendor("Example Keys")
	e.attest(v)
	e.addUser("amy", model.RoleAdmin)
	e.addUser("bob", model.RoleUser)
	e.addUser("svc", model.RoleService)

	pk := syncedPasskey()
	if c, err := e.register("admin", pk); err != nil || c.Kind != string(identity.Passkey) {
		t.Fatalf("superadmin registers a passkey: kind %q, %v", c.Kind, err)
	}
	if _, _, err := e.login("admin", pk); err != nil {
		t.Fatal(err)
	}
	if _, err := e.register("amy", hardwareKey(v)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.register("bob", syncedPasskey()); err != nil {
		t.Fatal(err)
	}
	st := e.a.KeyRuleStatus()
	if st.Enforced || st.Mode != db.HardwareKeysWarn || !st.Roots || st.Models != 1 {
		t.Fatalf("status %+v", st)
	}
	if !slices.Equal(st.WithoutHardware, []string{"admin"}) || st.Superadmins != 1 || st.SuperadminsReady != 0 || st.SuperadminsSigningIn != 1 {
		t.Fatalf("status %+v", st)
	}
	want := []auth.KeyRuleAccount{{Username: "admin", Role: model.RoleSuperadmin, Other: 1}, {Username: "amy", Role: model.RoleAdmin, Hardware: 1}}
	if !slices.Equal(st.Accounts, want) {
		t.Fatalf("accounts %+v", st.Accounts)
	}
	admin, amy, bob := e.userNamed("admin"), e.userNamed("amy"), e.userNamed("bob")
	e.a.Store.View(func(r *store.View) error {
		if !e.a.LacksHardwareKey(r, admin) || e.a.LacksHardwareKey(r, amy) || e.a.LacksHardwareKey(r, bob) {
			t.Error("who lacks a hardware key")
		}
		return nil
	})
}

// Turning the rule on for people who already use security keys: a key that
// registered before the master checked attestation is on file as no
// hardware key, and the same authenticator has to register again to prove
// what it is. Its old registration is therefore not among the keys the
// browser is told to refuse, for an account held to hardware keys on a
// server that can recognise one; everywhere else nothing changes.
func TestSecurityKeyFromBeforeTheRuleCanRegisterAgain(t *testing.T) {
	e := setup(t)
	v := webauthntest.NewVendor("Example Keys")
	e.addUser("bob", model.RoleUser)
	old, bobs := webauthntest.New(rpID, origin, false), webauthntest.New(rpID, origin, false)
	oldCred, err := e.register("admin", old)
	if err != nil {
		t.Fatal(err)
	}
	bobCred, err := e.register("bob", bobs)
	if err != nil {
		t.Fatal(err)
	}
	_, adminSess, err := e.login("admin", old)
	if err != nil {
		t.Fatal(err)
	}
	_, bobSess, err := e.login("bob", bobs)
	if err != nil {
		t.Fatal(err)
	}
	excluded := func(sess model.Session) []string {
		t.Helper()
		_, opts, _, _, err := e.a.BeginAddKey(sess, e.user(sess))
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, c := range opts.ExcludeCredentials {
			ids = append(ids, c.ID)
		}
		return ids
	}
	// No roots: as before, every key on file is excluded.
	if got := excluded(adminSess); !slices.Equal(got, []string{b64(oldCred.CredentialID)}) {
		t.Fatalf("no roots, the superadmin's excluded keys: %v", got)
	}
	e.attest(v)
	if got := excluded(adminSess); len(got) != 0 {
		t.Fatalf("with roots, the superadmin's key from before is still excluded: %v", got)
	}
	if got := excluded(bobSess); !slices.Equal(got, []string{b64(bobCred.CredentialID)}) {
		t.Fatalf("a user's excluded keys: %v", got)
	}
	// The authenticator registers again (a new credential on the same
	// device), now attested; once it is a hardware key it is excluded
	// like any other.
	again := hardwareKey(v)
	hwCred, err := e.addKey(adminSess, again, "the same key, attested")
	if err != nil || hwCred.Kind != string(identity.HardwareKey) {
		t.Fatalf("registering again: kind %q, %v", hwCred.Kind, err)
	}
	if got := excluded(adminSess); !slices.Equal(got, []string{b64(hwCred.CredentialID)}) {
		t.Fatalf("after registering again: %v", got)
	}
	// Enforced: the old registration signs nobody in, so it can be
	// removed with the new key's touch, and the hardware key, the only
	// one that still signs the superadmin in, can't.
	e.hardwareKeys(db.HardwareKeysEnforce)
	_, hwSess, err := e.login("admin", again)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.removeKey(hwSess, hwCred.ID); !errors.Is(err, auth.ErrLastKey) {
		t.Fatalf("removing the only hardware key of a superadmin who also has a passkey: %v", err)
	}
	if _, err := e.removeKey(hwSess, oldCred.ID); err != nil {
		t.Fatalf("removing the old registration: %v", err)
	}
	if ks := e.keys(hwSess.UserID); len(ks) != 1 || ks[0].ID != hwCred.ID {
		t.Fatalf("keys left: %+v", ks)
	}
}
