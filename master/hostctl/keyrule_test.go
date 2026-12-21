// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"crypto/x509"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// giveKey stores an active key of this kind for the user.
func giveKey(t *testing.T, c *coord.Coordinator, username, kind string) {
	t.Helper()
	if err := c.Store.Update(hostActor, "test", func(tx *store.Tx) error {
		u, err := userByName(tx, username)
		if err != nil {
			return err
		}
		id := db.NewID()
		return store.Insert(tx, db.Credentials, model.Credential{ID: id, UserID: u.ID, RPID: c.Deploy.RPID, CredentialID: []byte(id),
			COSEAlg: model.COSEAlgES256, PublicKey: []byte{1}, Kind: kind, Status: model.CredentialActive, CreatedAt: tx.Now()})
	}); err != nil {
		t.Fatal(err)
	}
}

func hardwareKeysOf(c *coord.Coordinator) (mode string) {
	c.Store.View(func(v *store.View) error { mode = db.HardwareKeys(v); return nil })
	return mode
}

// The switch for the hardware-key rule is a host command: master
// config set hardware_keys enforce|warn. Enforcing says who it leaves
// outside, and when that is every superadmin who can sign in today it
// has to be asked for twice (-force): no superadmin is locked out without
// the operator having chosen that.
func TestConfigSetHardwareKeys(t *testing.T) {
	c, _ := relayWorld(t) // hardware_keys = warn; superadmin "admin"
	mustRun(t, c, "user add", "amy", "-role", "admin")
	mustRun(t, c, "user add", "bob")
	giveKey(t, c, "admin", "") // registered before attestation was checked
	giveKey(t, c, "amy", "passkey")
	giveKey(t, c, "bob", "passkey")

	if out := mustRun(t, c, "config show"); !strings.Contains(out, "hardware_keys    warn\n") {
		t.Fatalf("config show:\n%s", out)
	}
	out := mustRun(t, c, "status")
	for _, want := range []string{
		"hardware keys for superadmins and admins: NOT ENFORCED (hardware_keys: warn)",
		"attestation roots: no, approved models: 0",
		"would be refused once enforced: admin, amy\n",
		"to enforce: master config set hardware_keys enforce",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("status lacks %q:\n%s", want, out)
		}
	}
	if out := mustRun(t, c, "user list"); !strings.Contains(out, "1 (pq 0, hardware 0)") {
		t.Fatalf("user list:\n%s", out)
	}
	mustRefuse(t, c, "want enforce or warn", "config set", "hardware_keys", "off")
	// No superadmin has a hardware key, and one signs in today.
	mustRefuse(t, c, "locks every superadmin out (admin could sign in until now)", "config set", "hardware_keys", "enforce")
	if got := hardwareKeysOf(c); got != db.HardwareKeysWarn {
		t.Fatalf("a refused change was recorded: %q", got)
	}
	// With a hardware key on one superadmin it goes through, and names the
	// accounts that are now outside.
	giveKey(t, c, "admin", "hardware")
	c.Auth.WA.AttestationRoots, c.Auth.HardwareAAGUIDs = x509.NewCertPool(), [][16]byte{{1}}
	out = mustRun(t, c, "config set", "hardware_keys", "enforce")
	if got := hardwareKeysOf(c); got != db.HardwareKeysEnforce {
		t.Fatalf("recorded %q", got)
	}
	if !strings.Contains(out, "hardware_keys = enforce") || !strings.Contains(out, "refused until they register one: amy\n") ||
		!strings.Contains(out, "master recover NAME") || strings.Contains(out, "WARNING") {
		t.Fatalf("config set hardware_keys enforce:\n%s", out)
	}
	if out := mustRun(t, c, "config set", "hardware_keys", "enforce"); !strings.Contains(out, "already enforce") {
		t.Fatalf("set twice:\n%s", out)
	}
	out = mustRun(t, c, "status")
	for _, want := range []string{
		"hardware keys for superadmins and admins: enforced (attestation roots: yes, approved models: 1)",
		"without a hardware key, can't sign in: amy (master recover NAME)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("status lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "CRITICAL: no superadmin") || strings.Contains(out, "NO KEY CAN REGISTER") {
		t.Fatalf("status:\n%s", out)
	}
	if out := mustRun(t, c, "user list"); !strings.Contains(out, "2 (pq 0, hardware 1)") {
		t.Fatalf("user list:\n%s", out)
	}
	// What a link is for is said with the link.
	if out := mustRun(t, c, "recover", "amy"); !strings.Contains(out, "amy must register a hardware key of an approved model") {
		t.Fatalf("recover:\n%s", out)
	}
	if out := mustRun(t, c, "user register-link", "bob"); strings.Contains(out, "hardware key") {
		t.Fatalf("a user's link:\n%s", out)
	}
	// A server that can't recognise a hardware key says so wherever it matters.
	c.Auth.WA.AttestationRoots, c.Auth.HardwareAAGUIDs = nil, nil
	if out := mustRun(t, c, "status"); !strings.Contains(out, "NO KEY CAN REGISTER AS A HARDWARE KEY") {
		t.Fatalf("status without roots:\n%s", out)
	}
	if out := mustRun(t, c, "recover", "amy"); !strings.Contains(out, "WARNING: amy must register a hardware key") || !strings.Contains(out, "can't be used until") {
		t.Fatalf("recover without roots:\n%s", out)
	}
	// With no server running, what the server was given is not known.
	if r := ExecuteOffline(c, Request{Cmd: "status", Caller: "test"}); !strings.Contains(r.Output, "enforced (attestation roots and approved models: unknown, no server is running") ||
		strings.Contains(r.Output, "NO KEY CAN REGISTER") {
		t.Fatalf("offline status:\n%s%s", r.Output, r.Error)
	}

	// Back to warn, and enforcing with -force although it locks the only
	// superadmin out: the operator's choice, and the output says how they
	// get back in.
	out = mustRun(t, c, "config set", "hardware_keys", "warn")
	if !strings.Contains(out, "NOT enforced") || hardwareKeysOf(c) != db.HardwareKeysWarn {
		t.Fatalf("config set hardware_keys warn:\n%s", out)
	}
	if err := c.Store.Update(hostActor, "test", func(tx *store.Tx) error {
		for _, k := range store.List(tx, db.Credentials) {
			if k.Kind == "hardware" {
				k.Status = model.CredentialRemoved
				if err := store.Put(tx, db.Credentials, k); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, c, "-force", "config set", "hardware_keys", "enforce")
	out = mustRun(t, c, "config set", "hardware_keys", "enforce", "-force")
	if hardwareKeysOf(c) != db.HardwareKeysEnforce || !strings.Contains(out, "refused until they register one: admin, amy\n") ||
		!strings.Contains(out, "WARNING: this server has no attestation roots and 0 approved model(s)") {
		t.Fatalf("config set hardware_keys enforce -force:\n%s", out)
	}
	if out := mustRun(t, c, "status"); !strings.Contains(out, "CRITICAL: no superadmin has a hardware key; none can sign in") {
		t.Fatalf("status with every superadmin outside:\n%s", out)
	}
}

// A new network where nobody has a key yet can be switched either way
// without -force: nobody loses anything.
func TestConfigSetHardwareKeysBeforeAnyKey(t *testing.T) {
	c, _ := relayWorld(t)
	mustRun(t, c, "config set", "hardware_keys", "enforce")
	if hardwareKeysOf(c) != db.HardwareKeysEnforce {
		t.Fatal("not recorded")
	}
	mustRun(t, c, "config set", "hardware_keys", "warn")
}

// The fingerprint command prints what a node pins at enrollment, for
// scripts that enroll one on this host's word (deploy-next.sh).
func TestFingerprintCommand(t *testing.T) {
	c, _ := relayWorld(t)
	out := strings.TrimSpace(mustRun(t, c, "fingerprint"))
	if out == "" || out != c.Fingerprint() {
		t.Fatalf("fingerprint prints %q, the coordinator's is %q", out, c.Fingerprint())
	}
	if r := ExecuteOffline(c, Request{Cmd: "fingerprint", Caller: "test"}); r.Error == "" {
		t.Fatal("fingerprint answered with no server running")
	}
}
