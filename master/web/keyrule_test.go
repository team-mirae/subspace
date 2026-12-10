// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// registerOverHTTP runs the registration pages' two requests for a new
// link of username with key k, and returns the options the browser was
// sent and the answer to the finish request.
func (h *harness) registerOverHTTP(username string, k *webauthntest.Key) (opts map[string]any, resp *http.Response, out map[string]any) {
	h.t.Helper()
	link, _, err := h.a.NewRegistrationLink(store.Actor{Host: "test"}, username, 0)
	if err != nil {
		h.t.Fatal(err)
	}
	tok := link[strings.LastIndex(link, "/")+1:]
	resp, out = h.post("/api/register/begin", map[string]string{"token": tok}, nil)
	if resp.StatusCode != 200 {
		return nil, resp, out
	}
	opts = out["publicKey"].(map[string]any)
	cd, ao := k.Create(unb64(opts["challenge"].(string)), unb64(opts["user"].(map[string]any)["id"].(string)))
	resp, out = h.post("/api/register/finish", map[string]any{
		"token": tok, "ceremony": out["ceremony"], "nickname": "key",
		"credential": map[string]any{"id": b64(k.CredentialID), "rawId": b64(k.CredentialID), "type": "public-key",
			"response": map[string]string{"clientDataJSON": b64(cd), "attestationObject": b64(ao)}},
	}, nil)
	return opts, resp, out
}

func (h *harness) signInOverHTTP(username string, k *webauthntest.Key) (*http.Response, map[string]any) {
	h.t.Helper()
	resp, out := h.post("/api/login/begin", map[string]string{"username": username}, nil)
	if resp.StatusCode != 200 {
		h.t.Fatalf("login begin: %d %v", resp.StatusCode, out)
	}
	cd, ad, sig := k.Get(unb64(out["publicKey"].(map[string]any)["challenge"].(string)))
	return h.post("/api/login/finish", map[string]any{
		"ceremony": out["ceremony"],
		"credential": map[string]any{"id": b64(k.CredentialID), "rawId": b64(k.CredentialID), "type": "public-key",
			"response": map[string]string{"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig)}},
	}, nil)
}

func (h *harness) hardwareKeys(mode string) {
	h.t.Helper()
	if err := h.a.Store.Update(store.Actor{Host: "test"}, "config.set", func(tx *store.Tx) error {
		c, _ := store.Get(tx, db.Config, db.ConfigID)
		c.HardwareKeys = mode
		return store.Put(tx, db.Config, c)
	}); err != nil {
		h.t.Fatal(err)
	}
}

// The hardware-key rule for superadmins and admins over the pages' API:
// what a browser sees of it. A synced passkey must neither register nor
// sign in a superadmin once the rule is enforced. (Six ceremonies are begun
// here without a session, which is what one address may start at once.)
func TestHardwareKeyRuleOverHTTP(t *testing.T) {
	h := newHarness(t) // hardware_keys = warn, no attestation roots
	approved := [16]byte{0x7e, 0x57}
	vendor := webauthntest.NewVendor("Example Keys")

	// Not enforced: the superadmin's passkey registers and signs in, and
	// the account page says what is coming.
	legacy := syncedPasskey(h)
	opts, resp, out := h.registerOverHTTP("admin", legacy)
	if resp.StatusCode != 200 || opts["attestation"] != "none" {
		t.Fatalf("not enforced, a superadmin registers a passkey: %d %v (attestation %v)", resp.StatusCode, out, opts["attestation"])
	}
	if resp, out := h.signInOverHTTP("admin", legacy); resp.StatusCode != 200 {
		t.Fatalf("not enforced, a superadmin signs in with a passkey: %d %v", resp.StatusCode, out)
	}
	// Nothing to tell them while the server could not recognise a
	// hardware key if they added one.
	if resp, body := h.get("/home"); resp.StatusCode != 200 || strings.Contains(body, `data-testid="hardware-key-warning"`) {
		t.Fatalf("the account page (%d) asks for a hardware key the server can't recognise", resp.StatusCode)
	}
	h.a.WA.AttestationRoots, h.a.HardwareAAGUIDs = vendor.Pool(), [][16]byte{approved}
	if resp, body := h.get("/home"); resp.StatusCode != 200 || !strings.Contains(body, `data-testid="hardware-key-warning"`) {
		t.Fatalf("the account page of a superadmin without a hardware key (%d) has no notice", resp.StatusCode)
	}

	// Enforced: the session made with the passkey is over, the passkey no
	// longer signs the superadmin in, and no other registers; both
	// answers say why.
	h.hardwareKeys(db.HardwareKeysEnforce)
	if resp, _ := h.get("/home"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("enforced: the session made with a passkey still opens the account page (%d)", resp.StatusCode)
	}
	if resp, out := h.signInOverHTTP("admin", legacy); resp.StatusCode != http.StatusForbidden || out["error"] != auth.ErrHardwareKeyNeeded.Error() {
		t.Fatalf("enforced, a superadmin signs in with a passkey: %d %v", resp.StatusCode, out)
	}
	opts, resp, out = h.registerOverHTTP("admin", syncedPasskey(h))
	if resp.StatusCode != http.StatusForbidden || out["error"] != auth.ErrHardwareKeyNeeded.Error() {
		t.Fatalf("enforced, a superadmin registers a passkey: %d %v", resp.StatusCode, out)
	}
	sel := opts["authenticatorSelection"].(map[string]any)
	if opts["attestation"] != "direct" || sel["authenticatorAttachment"] != "cross-platform" || sel["userVerification"] != "required" || sel["residentKey"] != "preferred" {
		t.Fatalf("enforced, the options a superadmin's browser gets: attestation %v, %v", opts["attestation"], sel)
	}
	// A hardware key does both.
	hw := webauthntest.New("127.0.0.1", h.origin, false)
	hw.Vendor, hw.AAGUID = vendor, approved
	if _, resp, out = h.registerOverHTTP("admin", hw); resp.StatusCode != 200 {
		t.Fatalf("enforced, a superadmin registers a hardware key: %d %v", resp.StatusCode, out)
	}
	if resp, out := h.signInOverHTTP("admin", hw); resp.StatusCode != 200 {
		t.Fatalf("enforced, a superadmin signs in with a hardware key: %d %v", resp.StatusCode, out)
	}
	if resp, body := h.get("/home"); resp.StatusCode != 200 || strings.Contains(body, `data-testid="hardware-key-warning"`) {
		t.Fatalf("the account page of a superadmin with a hardware key (%d)", resp.StatusCode)
	}
}

func syncedPasskey(h *harness) *webauthntest.Key {
	k := webauthntest.New("127.0.0.1", h.origin, false)
	k.BackupEligible, k.BackedUp = true, true
	return k
}

// Under the enforced rule an ordinary user keeps passkeys (with
// attestation roots configured, every registration without trusted
// attestation used to be refused, whoever it was for); and a superadmin on
// a server that can't recognise a hardware key is told so before touching
// one.
func TestUsersKeepPasskeysUnderHardwareKeyRule(t *testing.T) {
	h := newHarness(t)
	h.hardwareKeys(db.HardwareKeysEnforce)
	if err := h.a.Store.Update(store.Actor{Host: "test"}, "user.add", func(tx *store.Tx) error {
		return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser}, CreatedAt: tx.Now()})
	}); err != nil {
		t.Fatal(err)
	}
	_, resp, out := h.registerOverHTTP("admin", syncedPasskey(h))
	if resp.StatusCode != http.StatusForbidden || out["error"] != auth.ErrNoHardwareModels.Error() {
		t.Fatalf("enforced, no attestation roots, a superadmin begins registering: %d %v", resp.StatusCode, out)
	}

	h.a.WA.AttestationRoots, h.a.HardwareAAGUIDs = webauthntest.NewVendor("Example Keys").Pool(), [][16]byte{{0x7e, 0x57}}
	bob := syncedPasskey(h)
	opts, resp, out := h.registerOverHTTP("bob", bob)
	if resp.StatusCode != 200 {
		t.Fatalf("enforced, a user registers a passkey: %d %v", resp.StatusCode, out)
	}
	// Asked what the key is (a hardware key is then recorded as one), not
	// for a security key.
	sel := opts["authenticatorSelection"].(map[string]any)
	if _, has := sel["authenticatorAttachment"]; has || opts["attestation"] != "direct" {
		t.Fatalf("the options a user's browser gets: attestation %v, %v", opts["attestation"], sel)
	}
	if resp, out := h.signInOverHTTP("bob", bob); resp.StatusCode != 200 {
		t.Fatalf("enforced, a user signs in with a passkey: %d %v", resp.StatusCode, out)
	}
	if resp, body := h.get("/home"); resp.StatusCode != 200 || strings.Contains(body, `data-testid="hardware-key-warning"`) {
		t.Fatalf("a user's account page (%d)", resp.StatusCode)
	}
}
