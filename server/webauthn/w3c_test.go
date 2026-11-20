// SPDX-License-Identifier: BSD-2-Clause

package webauthn

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// W3C Web Authentication Level 3, §16 "Test Vectors" (testdata/w3c_vectors.json,
// extracted from https://www.w3.org/TR/webauthn-3/). RP ID example.org,
// origin https://example.org.
func loadVectors(t *testing.T) map[string]map[string]string {
	t.Helper()
	b, err := os.ReadFile("testdata/w3c_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]map[string]string
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func h(t *testing.T, v map[string]string, k string) []byte {
	t.Helper()
	s, ok := v[k]
	if !ok {
		t.Fatalf("vector has no %s", k)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func w3cConfig() *Config {
	return &Config{RPID: "example.org", Origin: "https://example.org"}
}

func TestW3CVectors(t *testing.T) {
	vs := loadVectors(t)
	root, err := x509.ParseCertificate(h(t, vs["attestation-root-cert"], "reg_attestation_ca_cert"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)

	type expect struct {
		regErr   string // substring; "" = must succeed
		verified bool   // attestation signature checked
		trusted  bool   // chains to the W3C test root
		attFmt   string
	}
	cases := map[string]expect{
		"none-es256":                    {attFmt: "none"},
		"none-es256-long-credential-id": {attFmt: "none"},
		"packed-self-es256":             {attFmt: "packed", verified: true},
		"packed-es256":                  {attFmt: "packed", verified: true, trusted: true},
		"packed-eddsa":                  {attFmt: "packed", verified: true, trusted: true},
		"none-es256-crossOrigin":        {regErr: "cross-origin"},
		"none-es256-topOrigin":          {regErr: "cross-origin"},
		"packed-es384":                  {regErr: "unsupported COSE key"},
		"packed-es512":                  {regErr: "unsupported COSE key"},
		"packed-rs256":                  {regErr: "unsupported COSE key"},
		"packed-ed448":                  {regErr: "unsupported COSE key"},
		// Formats we don't verify: accepted (unverified) when attestation
		// isn't required, refused when it is.
		"tpm-es256":         {attFmt: "tpm"},
		"android-key-es256": {attFmt: "android-key"},
		"apple-es256":       {attFmt: "apple"},
		"fido-u2f-es256":    {attFmt: "fido-u2f"},
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			v, ok := vs[name]
			if !ok {
				t.Fatal("missing vector")
			}
			cfg := w3cConfig()
			reg, err := cfg.VerifyRegistration(h(t, v, "reg_challenge"), h(t, v, "reg_clientDataJSON"), h(t, v, "reg_attestationObject"))
			if want.regErr != "" {
				if err == nil || !strings.Contains(err.Error(), want.regErr) {
					t.Fatalf("want error containing %q, got %v", want.regErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(reg.CredentialID, h(t, v, "reg_credential_id")) {
				t.Fatal("credential id mismatch")
			}
			if !bytes.Equal(reg.AAGUID[:], h(t, v, "reg_aaguid")) {
				t.Fatal("aaguid mismatch")
			}
			if reg.AttestationFormat != want.attFmt || reg.AttestationVerified != want.verified {
				t.Fatalf("attestation: fmt %q verified %v", reg.AttestationFormat, reg.AttestationVerified)
			}

			// With attestation required, only trusted chains pass.
			strict := w3cConfig()
			strict.AttestationRoots = roots
			sreg, serr := strict.VerifyRegistration(h(t, v, "reg_challenge"), h(t, v, "reg_clientDataJSON"), h(t, v, "reg_attestationObject"))
			if want.trusted != (serr == nil) {
				t.Fatalf("attestation required: trusted=%v, err=%v", want.trusted, serr)
			}
			if serr == nil && !sreg.AttestationTrusted {
				t.Fatal("accepted but not marked trusted")
			}

			// Authentication with the registered key.
			as, err := cfg.VerifyAssertion(h(t, v, "auth_challenge"), h(t, v, "auth_clientDataJSON"),
				h(t, v, "auth_authenticatorData"), h(t, v, "auth_signature"), reg.PublicKey, 0)
			if err != nil {
				t.Fatalf("assertion: %v", err)
			}
			// UV is required in production; the vectors set it randomly.
			uvCfg := w3cConfig()
			uvCfg.RequireUV = true
			_, uvErr := uvCfg.VerifyAssertion(h(t, v, "auth_challenge"), h(t, v, "auth_clientDataJSON"),
				h(t, v, "auth_authenticatorData"), h(t, v, "auth_signature"), reg.PublicKey, 0)
			if hasUV := as.Flags&FlagUV != 0; hasUV != (uvErr == nil) {
				t.Fatalf("RequireUV: flag %v, err %v", hasUV, uvErr)
			}

			// Negative checks on the same assertion.
			wrongChal := h(t, v, "auth_challenge")
			wrongChal[0] ^= 1
			if _, err := cfg.VerifyAssertion(wrongChal, h(t, v, "auth_clientDataJSON"), h(t, v, "auth_authenticatorData"), h(t, v, "auth_signature"), reg.PublicKey, 0); err == nil {
				t.Fatal("wrong challenge accepted")
			}
			badSig := h(t, v, "auth_signature")
			badSig[len(badSig)-1] ^= 1
			if _, err := cfg.VerifyAssertion(h(t, v, "auth_challenge"), h(t, v, "auth_clientDataJSON"), h(t, v, "auth_authenticatorData"), badSig, reg.PublicKey, 0); err == nil {
				t.Fatal("bad signature accepted")
			}
			other := &Config{RPID: "example.com", Origin: "https://example.org"}
			if _, err := other.VerifyAssertion(h(t, v, "auth_challenge"), h(t, v, "auth_clientDataJSON"), h(t, v, "auth_authenticatorData"), h(t, v, "auth_signature"), reg.PublicKey, 0); err == nil {
				t.Fatal("wrong RP ID accepted")
			}
			wrongOrigin := &Config{RPID: "example.org", Origin: "https://evil.example.org"}
			if _, err := wrongOrigin.VerifyAssertion(h(t, v, "auth_challenge"), h(t, v, "auth_clientDataJSON"), h(t, v, "auth_authenticatorData"), h(t, v, "auth_signature"), reg.PublicKey, 0); err == nil {
				t.Fatal("wrong origin accepted")
			}
			// Registration data can't be replayed as an assertion.
			if _, err := cfg.VerifyAssertion(h(t, v, "reg_challenge"), h(t, v, "reg_clientDataJSON"), h(t, v, "auth_authenticatorData"), h(t, v, "auth_signature"), reg.PublicKey, 0); err == nil {
				t.Fatal("create-type client data accepted for get")
			}
		})
	}
}

// AAGUID allowlist applies when attestation is required.
func TestAAGUIDAllowlist(t *testing.T) {
	vs := loadVectors(t)
	root, _ := x509.ParseCertificate(h(t, vs["attestation-root-cert"], "reg_attestation_ca_cert"))
	roots := x509.NewCertPool()
	roots.AddCert(root)
	v := vs["packed-es256"]
	cfg := w3cConfig()
	cfg.AttestationRoots = roots
	cfg.AllowedAAGUIDs = [][16]byte{{1, 2, 3}}
	if _, err := cfg.VerifyRegistration(h(t, v, "reg_challenge"), h(t, v, "reg_clientDataJSON"), h(t, v, "reg_attestationObject")); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("model outside allowlist: %v", err)
	}
	var ok [16]byte
	copy(ok[:], h(t, v, "reg_aaguid"))
	cfg.AllowedAAGUIDs = append(cfg.AllowedAAGUIDs, ok)
	if _, err := cfg.VerifyRegistration(h(t, v, "reg_challenge"), h(t, v, "reg_clientDataJSON"), h(t, v, "reg_attestationObject")); err != nil {
		t.Fatal(err)
	}
}

func TestSignCountClone(t *testing.T) {
	v := loadVectors(t)["packed-self-es256"]
	cfg := w3cConfig()
	reg, err := cfg.VerifyRegistration(h(t, v, "reg_challenge"), h(t, v, "reg_clientDataJSON"), h(t, v, "reg_attestationObject"))
	if err != nil {
		t.Fatal(err)
	}
	args := func(stored uint32) (*Assertion, error) {
		return cfg.VerifyAssertion(h(t, v, "auth_challenge"), h(t, v, "auth_clientDataJSON"), h(t, v, "auth_authenticatorData"), h(t, v, "auth_signature"), reg.PublicKey, stored)
	}
	a, err := args(0)
	if err != nil {
		t.Fatal(err)
	}
	if a.SignCount == 0 {
		t.Skip("vector has a zero counter")
	}
	if a.CloneWarning {
		t.Fatal("first use flagged")
	}
	if a, _ := args(a.SignCount); !a.CloneWarning {
		t.Fatal("non-increasing counter not flagged")
	}
}
