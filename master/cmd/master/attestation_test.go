// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	modelA = "cb69481e-8ff7-4039-93ec-0a2729a154a8"
	modelB = "ee882879721c491397753dfcce97072a"
)

// What master serve is given to recognise hardware keys with: a file of
// attestation roots, and models by flag, by file or both.
func TestAttestationPolicy(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	vendor := webauthntest.NewVendor("Example Keys")
	roots := write("roots.pem", "# a comment\n"+string(vendor.RootPEM())+string(webauthntest.NewVendor("Other Keys").RootPEM()))

	// Nothing given: nothing configured.
	if kp, err := attestationPolicy("", "", ""); err != nil || kp.Roots != nil || len(kp.Models) != 0 {
		t.Fatalf("no flags: %+v, %v", kp, err)
	}
	// Models that no attestation vouches for mean nothing.
	for _, c := range [][2]string{{modelA, ""}, {"", write("lonely", modelA+"\n")}} {
		if _, err := attestationPolicy("", c[0], c[1]); err == nil {
			t.Errorf("models (%q, %q) accepted without attestation roots", c[0], c[1])
		}
	}
	// A file that is named must be there and make sense.
	for _, bad := range [][3]string{
		{filepath.Join(dir, "missing.pem"), "", ""},
		{roots, "not-a-uuid", ""},
		{roots, "", filepath.Join(dir, "missing-models")},
		{roots, "", write("bad-models", modelA+"\nnot-a-uuid\n")},
		{write("broken.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), "", ""},
	} {
		if _, err := attestationPolicy(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("accepted roots %s, models %q, models file %s", bad[0], bad[1], bad[2])
		}
	}
	// Both ways of naming models add up; comments, blank lines and
	// repeats in the file are fine.
	models := write("models", "# approved models\n\n"+modelA+"   # Example Key 5\n"+strings.ToUpper(modelB)+"\n"+modelA+"\n")
	kp, err := attestationPolicy(roots, modelA, models)
	if err != nil {
		t.Fatal(err)
	}
	if kp.Roots == nil || kp.RootCount != 2 || len(kp.Models) != 2 || kp.Models[0][0] != 0xcb || kp.Models[1][0] != 0xee {
		t.Fatalf("policy %+v", kp)
	}
	if kp, err = attestationPolicy(roots, modelA+", "+modelB, ""); err != nil || len(kp.Models) != 2 {
		t.Fatalf("models by flag: %+v, %v", kp, err)
	}
}

// master key-policy is what an install script asks before it replaces
// the files and restarts the server: it fails on exactly the files master
// serve would not start on.
func TestKeyPolicyCommand(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	v := webauthntest.NewVendor("Example Keys")
	roots := write("roots.pem", string(v.RootPEM()))
	models := write("models", "# one model\n7e57c0de-0000-4000-8000-00000000a001\n")
	emptyRoots, emptyModels := write("empty.pem", attestationRootsPlaceholder), write("empty", allowedAAGUIDsPlaceholder)
	for _, c := range []struct {
		name string
		args []string
		ok   bool
		says string
	}{
		{"filled in", []string{"-attestation-roots", roots, "-allowed-aaguids-file", models}, true, "attestation roots: 1, approved models: 1"},
		{"as installed", []string{"-attestation-roots", emptyRoots, "-allowed-aaguids-file", emptyModels}, true, "no key can be recognised"},
		{"roots only", []string{"-attestation-roots", roots, "-allowed-aaguids-file", emptyModels}, true, "no key can be recognised"},
		{"nothing", nil, true, "attestation roots: 0, approved models: 0"},
		{"a model that is not an AAGUID", []string{"-attestation-roots", roots, "-allowed-aaguids-file", write("bad", "7e57c0de\n")}, false, ""},
		{"a broken certificate", []string{"-attestation-roots", write("bad.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), "-allowed-aaguids-file", models}, false, ""},
		{"a missing file", []string{"-attestation-roots", filepath.Join(dir, "none.pem"), "-allowed-aaguids-file", models}, false, ""},
		{"models without roots", []string{"-allowed-aaguids-file", models}, false, ""},
		{"a stray argument", []string{"-attestation-roots", roots, "models"}, false, ""},
	} {
		var out bytes.Buffer
		err := cmdKeyPolicy(c.args, &out)
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v, want ok=%v", c.name, err, c.ok)
			continue
		}
		if !strings.Contains(out.String(), c.says) {
			t.Errorf("%s: says %q, want %q in it", c.name, out.String(), c.says)
		}
		// The command and the server agree.
		if len(c.args) == 4 {
			if _, serveErr := attestationPolicy(c.args[1], "", c.args[3]); (serveErr == nil) != c.ok {
				t.Errorf("%s: master serve would read these files with %v", c.name, serveErr)
			}
		}
	}
}

// master.service and deploy/next start the server with the two files, and
// install creates them without a certificate or a model in them (whose
// keys a network accepts is its operator's choice): the server starts on
// those and knows no hardware key, and a file the operator filled in is
// never replaced.
func TestInstallGivesTheServerItsKeyPolicyFiles(t *testing.T) {
	for _, want := range []string{
		"ExecStart=/usr/local/bin/master serve ",
		" -attestation-roots /etc/master/attestation-roots.pem",
		" -allowed-aaguids-file /etc/master/allowed-aaguids",
	} {
		if !strings.Contains(unitText, want) {
			t.Errorf("master.service lacks %q:\n%s", want, unitText)
		}
	}
	dir := t.TempDir()
	roots, models := filepath.Join(dir, "attestation-roots.pem"), filepath.Join(dir, "allowed-aaguids")
	gid := os.Getgid()
	for path, text := range map[string]string{roots: attestationRootsPlaceholder, models: allowedAAGUIDsPlaceholder} {
		if err := createIfAbsent(path, text, gid, 0o640); err != nil && os.Geteuid() == 0 {
			t.Fatal(err)
		} else if err != nil {
			// Not root: the file is there, only its owner could not be set.
			if _, serr := os.Stat(path); serr != nil {
				t.Fatal(err)
			}
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o027 != 0 {
			t.Fatalf("%s: %v, %v", path, fi, err)
		}
	}
	kp, err := attestationPolicy(roots, "", models)
	if err != nil || kp.Roots != nil || kp.RootCount != 0 || len(kp.Models) != 0 {
		t.Fatalf("the files as installed: %+v, %v", kp, err)
	}
	// The operator's files stay.
	vendor := webauthntest.NewVendor("Example Keys")
	os.WriteFile(roots, vendor.RootPEM(), 0o640)
	os.WriteFile(models, []byte(modelA+"\n"), 0o640)
	for path, text := range map[string]string{roots: attestationRootsPlaceholder, models: allowedAAGUIDsPlaceholder} {
		if err := createIfAbsent(path, text, gid, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if kp, err = attestationPolicy(roots, "", models); err != nil || kp.RootCount != 1 || len(kp.Models) != 1 {
		t.Fatalf("the operator's files after another install: %+v, %v", kp, err)
	}
	// Something else at the path (a link) is not written through.
	victim, link := filepath.Join(dir, "victim"), filepath.Join(dir, "link")
	os.WriteFile(victim, []byte("keep"), 0o600)
	os.Symlink(victim, link)
	if err := createIfAbsent(link, "x", gid, 0o640); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("written through a link: %q", b)
	}
}

// keyRuleNetwork is a sign-in service on a new store: as master init
// leaves it with -hardware-keys mode, or (mode "") as a version before
// the setting left it. Its superadmin is "admin".
func keyRuleNetwork(t *testing.T, mode string) *auth.Service {
	t.Helper()
	s, _, err := store.Open(t.TempDir(), db.Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d := validate.Deployment{ControlHost: "control.example.test", RPID: "control.example.test", MeshDomain: "mesh.example.test",
		GateDomain: "gate.example.test", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	if mode != "" {
		if _, err := db.Init(s, testHost, d, "admin", mode); err != nil {
			t.Fatal(err)
		}
	} else if err := s.Update(testHost, "init", func(tx *store.Tx) error {
		if err := store.Insert(tx, db.Config, db.ConfigRow{ID: db.ConfigID, Deployment: d}); err != nil {
			return err
		}
		return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: "admin", Status: model.UserActive,
			Roles: []string{model.RoleSuperadmin}, CreatedAt: tx.Now()})
	}); err != nil {
		t.Fatal(err)
	}
	he, _ := hostenv.FromVars(nil)
	return auth.New(s, &webauthn.Config{RPID: d.RPID, Origin: "https://" + d.ControlHost, RequireUV: true}, he, "https://"+d.ControlHost)
}

// giveKey stores an active key of this kind for the user.
func giveKey(t *testing.T, a *auth.Service, username, kind string) {
	t.Helper()
	if err := a.Store.Update(testHost, "test", func(tx *store.Tx) error {
		for _, u := range store.List(tx, db.Users) {
			if u.Username == username {
				id := db.NewID()
				return store.Insert(tx, db.Credentials, model.Credential{ID: id, UserID: u.ID, RPID: a.WA.RPID, CredentialID: []byte(id),
					COSEAlg: model.COSEAlgES256, PublicKey: []byte{1}, Kind: kind, Status: model.CredentialActive, CreatedAt: tx.Now()})
			}
		}
		t.Fatalf("no user %s", username)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func hardwareKeysOf(a *auth.Service) (mode string) {
	a.Store.View(func(v *store.View) error { mode = db.HardwareKeys(v); return nil })
	return mode
}

// start runs the start-up step of master serve and returns its log.
func start(t *testing.T, a *auth.Service, roots, models string) string {
	t.Helper()
	var buf bytes.Buffer
	if err := applyKeyPolicy(a, testHost, slog.New(slog.NewTextHandler(&buf, nil)), roots, "", models); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// An upgrade must not lock a running network out: a store from
// before the hardware_keys setting keeps the rule as it stood, whatever
// files the new unit names, and the server says loudly that it is off and
// whom it would refuse.
func TestUpgradeKeepsSuperadminsSigningIn(t *testing.T) {
	dir := t.TempDir()
	vendor := webauthntest.NewVendor("Example Keys")
	empty, noModels := filepath.Join(dir, "empty.pem"), filepath.Join(dir, "no-models")
	os.WriteFile(empty, []byte(attestationRootsPlaceholder), 0o600)
	os.WriteFile(noModels, []byte(allowedAAGUIDsPlaceholder), 0o600)
	roots, models := filepath.Join(dir, "roots.pem"), filepath.Join(dir, "models")
	os.WriteFile(roots, vendor.RootPEM(), 0o600)
	os.WriteFile(models, []byte(modelA+"\n"), 0o600)

	notEnforced := func(t *testing.T, log string, names ...string) {
		t.Helper()
		line := ""
		for _, l := range strings.Split(log, "\n") {
			if strings.Contains(l, "NOT ENFORCED") {
				line = l
			}
		}
		if !strings.Contains(line, "level=ERROR") || !strings.Contains(line, "would_be_refused="+strings.Join(names, ",")) ||
			!strings.Contains(line, "master config set hardware_keys enforce") {
			t.Fatalf("the start-up log does not say loudly that the rule is off, and for whom:\n%s", log)
		}
	}

	t.Run("the install path's unit, files as installed", func(t *testing.T) {
		a := keyRuleNetwork(t, "")
		giveKey(t, a, "admin", "") // registered before any attestation was checked
		log := start(t, a, empty, noModels)
		if got := hardwareKeysOf(a); got != db.HardwareKeysWarn {
			t.Fatalf("recorded %q", got)
		}
		notEnforced(t, log, "admin")
		// The operator fills the files in and restarts: still their
		// decision when to enforce.
		log = start(t, a, roots, models)
		if got := hardwareKeysOf(a); got != db.HardwareKeysWarn {
			t.Fatalf("after the files were filled in: %q", got)
		}
		notEnforced(t, log, "admin")
	})
	t.Run("files filled in before the first start of the new version", func(t *testing.T) {
		a := keyRuleNetwork(t, "")
		giveKey(t, a, "admin", "")
		log := start(t, a, roots, models)
		if got := hardwareKeysOf(a); got != db.HardwareKeysWarn {
			t.Fatalf("recorded %q: the only superadmin key is not a hardware key, and enforcing locks them out", got)
		}
		notEnforced(t, log, "admin")
	})
	t.Run("a network that enforced the rule keeps enforcing it", func(t *testing.T) {
		a := keyRuleNetwork(t, "")
		giveKey(t, a, "admin", "hardware")
		log := start(t, a, roots, models)
		if got := hardwareKeysOf(a); got != db.HardwareKeysEnforce {
			t.Fatalf("recorded %q", got)
		}
		if strings.Contains(log, "NOT ENFORCED") || strings.Contains(log, "level=ERROR") {
			t.Fatalf("log:\n%s", log)
		}
	})
	t.Run("with attestation roots and no key registered yet, nobody is locked out", func(t *testing.T) {
		a := keyRuleNetwork(t, "")
		start(t, a, roots, models)
		if got := hardwareKeysOf(a); got != db.HardwareKeysEnforce {
			t.Fatalf("recorded %q", got)
		}
	})
	t.Run("without attestation roots and no key registered yet, the rule stays off", func(t *testing.T) {
		// Nobody to lock out, but nothing to recognise a hardware key
		// with either: enforcing would refuse the first superadmin's
		// registration link.
		a := keyRuleNetwork(t, "")
		log := start(t, a, empty, noModels)
		if got := hardwareKeysOf(a); got != db.HardwareKeysWarn {
			t.Fatalf("recorded %q", got)
		}
		if !strings.Contains(log, "NOT ENFORCED") {
			t.Fatalf("log:\n%s", log)
		}
	})
}

// A network that enforces the rule says at start when it can't work: no
// roots or models (nobody can register), accounts left outside, and no
// superadmin able to sign in.
func TestStartReportsAnEnforcedRuleThatCannotWork(t *testing.T) {
	dir := t.TempDir()
	vendor := webauthntest.NewVendor("Example Keys")
	empty, noModels := filepath.Join(dir, "empty.pem"), filepath.Join(dir, "no-models")
	os.WriteFile(empty, []byte(attestationRootsPlaceholder), 0o600)
	os.WriteFile(noModels, []byte(allowedAAGUIDsPlaceholder), 0o600)
	roots, models := filepath.Join(dir, "roots.pem"), filepath.Join(dir, "models")
	os.WriteFile(roots, vendor.RootPEM(), 0o600)
	os.WriteFile(models, []byte(modelA+"\n"), 0o600)

	// A new network (master init enforces), files as installed.
	a := keyRuleNetwork(t, db.HardwareKeysEnforce)
	log := start(t, a, empty, noModels)
	if !strings.Contains(log, "level=ERROR") || !strings.Contains(log, "can't recognise one") || !strings.Contains(log, empty) {
		t.Fatalf("enforced without roots or models:\n%s", log)
	}
	if hardwareKeysOf(a) != db.HardwareKeysEnforce {
		t.Fatal("the setting changed")
	}
	// Roots without models are no better.
	if log = start(t, a, roots, noModels); !strings.Contains(log, "can't recognise one") {
		t.Fatalf("enforced with roots and no models:\n%s", log)
	}
	// Both given: nothing to complain about before the first key.
	if log = start(t, a, roots, models); strings.Contains(log, "level=ERROR") || !strings.Contains(log, "hardware keys are enforced") {
		t.Fatalf("enforced, configured, no key yet:\n%s", log)
	}
	// A superadmin whose only key is not a hardware key is outside.
	giveKey(t, a, "admin", "passkey")
	log = start(t, a, roots, models)
	if !strings.Contains(log, "NO SUPERADMIN CAN SIGN IN") || !strings.Contains(log, "accounts=admin") || !strings.Contains(log, "master recover NAME") {
		t.Fatalf("enforced, the superadmin has a passkey only:\n%s", log)
	}
	giveKey(t, a, "admin", "hardware")
	if log = start(t, a, roots, models); strings.Contains(log, "level=ERROR") || strings.Contains(log, "level=WARN") {
		t.Fatalf("enforced, the superadmin has a hardware key:\n%s", log)
	}
	// Not enforced by the operator's choice: said at every start.
	a = keyRuleNetwork(t, db.HardwareKeysWarn)
	if log = start(t, a, roots, models); !strings.Contains(log, "level=ERROR") || !strings.Contains(log, "NOT ENFORCED") {
		t.Fatalf("hardware_keys = warn:\n%s", log)
	}
}
