// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func testRootPEM(t *testing.T, name string) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// fakeTrustStore stands in for the system trust store.
func fakeTrustStore(t *testing.T) map[string]bool {
	t.Helper()
	store := map[string]bool{}
	rec := filepath.Join(t.TempDir(), "trusted-root.pem")
	oldRec, oldIn, oldRm, oldPresent := trustRecord, installTrust, removeTrust, trustPresent
	t.Cleanup(func() { trustRecord, installTrust, removeTrust, trustPresent = oldRec, oldIn, oldRm, oldPresent })
	trustRecord = func() string { return rec }
	removeTrust = func(_ []byte, name string) error { delete(store, name); return nil }
	trustPresent = func(name string) bool { return store[name] }
	return store
}

// The root trust install put in place is found again after logout has
// wiped the state, through the record kept beside it.
func TestUntrustAfterLogout(t *testing.T) {
	store := fakeTrustStore(t)
	root := testRootPEM(t, "subspace mesh root")
	store["subspace mesh root"] = true
	if err := recordTrust(root); err != nil {
		t.Fatal(err)
	}
	// The daemon no longer knows its root (state reset).
	names, err := untrustRoots(nil, "")
	if err != nil || !slices.Equal(names, []string{"subspace mesh root"}) || store["subspace mesh root"] {
		t.Fatalf("removed %q, %v; store %v", names, err, store)
	}
	if _, err := os.Stat(trustRecord()); err == nil {
		t.Fatal("record kept after the root was removed")
	}

	// Installed by an older version (no record): the daemon's root is
	// removed if it is there, and nothing is done if it isn't.
	store["subspace mesh root"] = true
	if names, err := untrustRoots(root, "subspace mesh root"); err != nil || len(names) != 1 || store["subspace mesh root"] {
		t.Fatalf("without a record: %q, %v", names, err)
	}
	removed := false
	removeTrust = func([]byte, string) error { removed = true; return nil }
	if names, _ := untrustRoots(root, "subspace mesh root"); len(names) != 0 || removed {
		t.Fatal("removed a root that wasn't installed")
	}
}

// Logout and uninstall undo setup-host: the drop-in, and the CA and host
// certificate files it names, with sshd reloaded. A drop-in someone else
// wrote at that path is left alone.
func TestRemoveHostSetup(t *testing.T) {
	dir := t.TempDir()
	dropIn := filepath.Join(dir, "50-subspace.conf")
	ca := filepath.Join(dir, "subspace_user_ca.pub")
	cert := filepath.Join(dir, "ssh_host_ed25519_key-cert.pub")
	key := filepath.Join(dir, "ssh_host_ed25519_key")
	for _, f := range []string{ca, cert, key} {
		os.WriteFile(f, []byte("x\n"), 0o644)
	}
	old, oldReload := hostSetupDropIn, reloadSSHD
	t.Cleanup(func() { hostSetupDropIn, reloadSSHD = old, oldReload })
	hostSetupDropIn = dropIn
	reloads := 0
	reloadSSHD = func() { reloads++ }

	if files, err := removeHostSetup(); err != nil || files != nil || reloads != 0 {
		t.Fatalf("no drop-in: %q %v", files, err)
	}
	os.WriteFile(dropIn, []byte("# my own\nHostCertificate "+cert+"\n"), 0o644)
	if files, _ := removeHostSetup(); files != nil || readOK(dropIn) == false || readOK(cert) == false {
		t.Fatal("removed a drop-in setup-host didn't write")
	}
	os.WriteFile(dropIn, []byte(setupHostMarker+" (subspace ssh setup-host)\nHostCertificate "+cert+"\nTrustedUserCAKeys "+ca+"\nAuthorizedPrincipalsFile none\n"), 0o644)
	files, err := removeHostSetup()
	if err != nil || !slices.Equal(files, []string{dropIn, cert, ca}) || reloads != 1 {
		t.Fatalf("removed %q, %v, %d reloads", files, err, reloads)
	}
	if readOK(dropIn) || readOK(ca) || readOK(cert) || !readOK(key) {
		t.Fatal("wrong files left")
	}
}

func readOK(p string) bool { _, err := os.Stat(p); return err == nil }

// A logout says what is left to do on the coordinator, if there is anything.
func TestStillListed(t *testing.T) {
	if s := stillListed("laptop.core.subspace.example.com"); !strings.Contains(s, "master node delete laptop)") {
		t.Errorf("after a logout: %q", s)
	}
	if s := stillListed(""); s != "" {
		t.Errorf("a node that wasn't enrolled: %q", s)
	}
}
