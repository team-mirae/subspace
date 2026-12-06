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
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/server/webauthn"
	"github.com/team-mirae/subspace/server/webauthn/webauthntest"
)

// The attestation policy is opt-in (round-8 #70): without flags any key
// that verifies the user registers; with -attestation-roots a key without
// trusted attestation (here a software key's "none") is refused.
func TestAttestationPolicy(t *testing.T) {
	const rp, origin = "control.example.test", "https://control.example.test"
	register := func(wa *webauthn.Config) error {
		k := webauthntest.New(rp, origin, false)
		challenge := make([]byte, 32)
		rand.Read(challenge)
		cd, ao := k.Create(challenge, []byte("user"))
		_, err := wa.VerifyRegistration(challenge, cd, ao)
		return err
	}
	wa := &webauthn.Config{RPID: rp, Origin: origin, RequireUV: true}
	if err := attestationPolicy("", "", wa); err != nil || wa.AttestationRoots != nil {
		t.Fatalf("no flags: %v", err)
	}
	if err := register(wa); err != nil {
		t.Fatalf("a software key without the policy: %v", err)
	}
	if err := attestationPolicy("", "cb69481e-8ff7-4039-93ec-0a2729a154a8", wa); err == nil {
		t.Fatal("AAGUIDs without attestation roots accepted")
	}

	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Attestation Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	roots := filepath.Join(dir, "roots.pem")
	os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	empty := filepath.Join(dir, "empty.pem")
	os.WriteFile(empty, []byte("not a certificate\n"), 0o600)

	for _, bad := range [][2]string{{empty, ""}, {filepath.Join(dir, "missing.pem"), ""}, {roots, "not-a-uuid"}} {
		if err := attestationPolicy(bad[0], bad[1], &webauthn.Config{}); err == nil {
			t.Errorf("accepted roots %s, models %q", bad[0], bad[1])
		}
	}
	wa = &webauthn.Config{RPID: rp, Origin: origin, RequireUV: true}
	if err := attestationPolicy(roots, "cb69481e-8ff7-4039-93ec-0a2729a154a8, ee882879721c491397753dfcce97072a", wa); err != nil {
		t.Fatal(err)
	}
	if wa.AttestationRoots == nil || len(wa.AllowedAAGUIDs) != 2 || wa.AllowedAAGUIDs[1][0] != 0xee {
		t.Fatalf("policy %+v", wa)
	}
	if err := register(wa); err == nil || !strings.Contains(err.Error(), "attestation required") {
		t.Fatalf("a key without trusted attestation registered: %v", err)
	}
}
