// SPDX-License-Identifier: BSD-2-Clause

package webauthn

import (
	"crypto/rand"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
)

const attRP, attOrigin = "rp.example.test", "https://rp.example.test"

var attModel = [16]byte{0x7e, 0x57, 0xc0, 0xde}

func attRegister(cfg *Config, k *webauthntest.Key) (*Registration, error) {
	challenge := make([]byte, 32)
	rand.Read(challenge)
	cd, ao := k.Create(challenge, []byte("user"))
	return cfg.VerifyRegistration(challenge, cd, ao)
}

// A registration says whether a configured vendor vouches for the key
// (AttestationTrusted), whether the vendor's certificate names its model
// (AttestationNamesModel) and what the key says about itself (flags,
// AAGUID). It is refused for none of them: the caller's rule decides who
// needs what, so that a key without attestation still registers.
func TestRegistrationReportsTrustAndBackupFlags(t *testing.T) {
	vendor, other := webauthntest.NewVendor("Example Keys"), webauthntest.NewVendor("Other Keys")
	register := func(cfg *Config, k *webauthntest.Key) *Registration {
		t.Helper()
		reg, err := attRegister(cfg, k)
		if err != nil {
			t.Fatal(err)
		}
		return reg
	}
	attested := func(eddsa bool) *webauthntest.Key {
		k := webauthntest.New(attRP, attOrigin, eddsa)
		k.Vendor, k.AAGUID = vendor, attModel
		return k
	}
	withRoots := &Config{RPID: attRP, Origin: attOrigin, RequireUV: true, AttestationRoots: vendor.Pool()}

	for _, eddsa := range []bool{false, true} {
		reg := register(withRoots, attested(eddsa))
		if !reg.AttestationTrusted || !reg.AttestationNamesModel || !reg.AttestationVerified || reg.AttestationFormat != "packed" ||
			reg.AAGUID != attModel || reg.Flags&(FlagBE|FlagBS) != 0 {
			t.Fatalf("a vendor's key (EdDSA %v): %+v", eddsa, reg)
		}
	}
	// The same key where its vendor is not trusted, or nobody is, or the
	// pool of roots is empty.
	for name, cfg := range map[string]*Config{
		"another vendor's root": {RPID: attRP, Origin: attOrigin, RequireUV: true, AttestationRoots: other.Pool()},
		"no roots":              {RPID: attRP, Origin: attOrigin, RequireUV: true},
		"an empty pool":         {RPID: attRP, Origin: attOrigin, RequireUV: true, AttestationRoots: x509.NewCertPool()},
	} {
		if reg := register(cfg, attested(false)); reg.AttestationTrusted || reg.AttestationNamesModel || !reg.AttestationVerified {
			t.Fatalf("%s: %+v", name, reg)
		}
	}
	// A key that sends no attestation registers, untrusted, with whatever
	// model it claims.
	plain := webauthntest.New(attRP, attOrigin, false)
	plain.AAGUID = attModel
	if reg := register(withRoots, plain); reg.AttestationTrusted || reg.AttestationNamesModel || reg.AttestationFormat != "none" || reg.AAGUID != attModel {
		t.Fatalf("an unattested key: %+v", reg)
	}
	// A synced passkey says so in its flags, attested or not.
	synced := attested(false)
	synced.BackupEligible, synced.BackedUp = true, true
	if reg := register(withRoots, synced); reg.Flags&FlagBE == 0 || reg.Flags&FlagBS == 0 || !reg.AttestationTrusted {
		t.Fatalf("a backed-up key: %+v", reg)
	}
}

// What must never count as a vendor vouching for a model, with that
// vendor's root configured: every way to send something weaker than a
// packed statement from an attestation certificate that chains to the root
// and names the model the key claims.
func TestAttestationThatVouchesForNothing(t *testing.T) {
	root := webauthntest.NewVendor("Example Keys")
	cfg := &Config{RPID: attRP, Origin: attOrigin, RequireUV: true, AttestationRoots: root.Pool()}
	other := [16]byte{0x0b, 0xad}

	// vendor is the trusted vendor's signing key with one knob turned.
	vendor := func(turn func(v *webauthntest.Vendor)) *webauthntest.Vendor {
		v := *root
		turn(&v)
		return &v
	}
	key := func(v *webauthntest.Vendor) *webauthntest.Key {
		k := webauthntest.New(attRP, attOrigin, false)
		k.Vendor, k.AAGUID = v, attModel
		return k
	}

	// Registers, and is trusted for nothing.
	self := webauthntest.New(attRP, attOrigin, false)
	self.SelfAttest, self.AAGUID = true, attModel
	untrusted := map[string]*webauthntest.Key{
		"self attestation (the credential key signs for itself)": self,
		"an expired attestation certificate":                     key(vendor(func(v *webauthntest.Vendor) { v.Expired = true })),
		"a certificate issued by one that is not a CA":           key(vendor(func(v *webauthntest.Vendor) { v.ViaLeaf = true })),
		"a signature algorithm this package can't check (RS256)": key(vendor(func(v *webauthntest.Vendor) { v.Alg = -257 })),
	}
	// The same statement under the name of a format this package does not
	// evaluate: its certificates are not looked at, so it can't borrow the
	// trust a packed statement would get.
	for _, f := range []string{"fido-u2f", "tpm", "android-key", "android-safetynet", "apple", "compound", "Packed", "packed "} {
		f := f
		untrusted["sent as format "+f] = key(vendor(func(v *webauthntest.Vendor) { v.Format = f }))
	}
	for name, k := range untrusted {
		reg, err := attRegister(cfg, k)
		if err != nil {
			t.Errorf("%s: does not register (a user's key would be turned away): %v", name, err)
			continue
		}
		if reg.AttestationTrusted || reg.AttestationNamesModel {
			t.Errorf("%s: trusted=%v names model=%v", name, reg.AttestationTrusted, reg.AttestationNamesModel)
		}
	}

	// A certificate under the root that names no model: the chain holds
	// (trusted, as WebAuthn §8.2 has it), and the model is not vouched for.
	reg, err := attRegister(cfg, key(vendor(func(v *webauthntest.Vendor) { v.NoModelInCert = true })))
	if err != nil || !reg.AttestationTrusted || reg.AttestationNamesModel {
		t.Fatalf("a certificate without the AAGUID extension: %+v, %v", reg, err)
	}
	// Through an intermediate CA sent with the statement: vouched for.
	reg, err = attRegister(cfg, key(vendor(func(v *webauthntest.Vendor) { v.Intermediate = true })))
	if err != nil || !reg.AttestationTrusted || !reg.AttestationNamesModel {
		t.Fatalf("a chain through an intermediate CA: %+v, %v", reg, err)
	}

	// A certificate for another model than the key claims is a statement
	// that contradicts itself: refused outright (§8.2 step 2), with or
	// without roots.
	for _, c := range []*Config{cfg, {RPID: attRP, Origin: attOrigin, RequireUV: true}} {
		if _, err := attRegister(c, key(vendor(func(v *webauthntest.Vendor) { v.CertModel = &other }))); err == nil || !strings.Contains(err.Error(), "AAGUID does not match") {
			t.Fatalf("certificate for another model: %v", err)
		}
	}

	// "none" with a statement attached is malformed, not a passkey.
	none := key(vendor(func(v *webauthntest.Vendor) { v.Format = "none" }))
	if _, err := attRegister(cfg, none); err == nil {
		t.Fatal("\"none\" attestation carrying a statement registered")
	}
}
