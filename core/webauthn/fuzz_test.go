// SPDX-License-Identifier: BSD-2-Clause

package webauthn

import (
	"bytes"
	"testing"

	"github.com/team-mirae/subspace/core/cbor"
)

// FuzzAuthData feeds arbitrary bytes to the parsers of authenticator data
// and credential keys, which come from the browser before anything about it
// is known. None may panic, and what is read are the bytes at their place:
// a flag that announces a part which isn't there, or a part no flag
// announces, is refused.
func FuzzAuthData(f *testing.F) {
	f.Add(make([]byte, 37))
	f.Add(make([]byte, 38))
	f.Add(append(append(make([]byte, 32), FlagAT|1, 0, 0, 0, 1), make([]byte, 18)...))
	for name, v := range loadVectors(f) {
		if v["reg_attestationObject"] == "" {
			continue // the root the others chain to
		}
		obj, err := cbor.Decode(h(f, v, "reg_attestationObject"))
		if err != nil {
			f.Fatal(name, err)
		}
		m, err := cbor.Map(obj)
		if err != nil {
			f.Fatal(name, err)
		}
		authData, err := cbor.Bytes(m, "authData")
		if err != nil {
			f.Fatal(name, err)
		}
		f.Add(authData)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		ParsePublicKey(in)
		a, err := ParseAuthData(in)
		if err != nil {
			return
		}
		if !bytes.Equal(a.RPIDHash[:], in[:32]) || a.Flags != in[32] {
			t.Fatal("wrong hash or flags")
		}
		at := a.Flags&FlagAT != 0
		if at != (len(a.CredentialID) > 0) || at != (len(a.PublicKey) > 0) {
			t.Fatalf("flags %#x with a credential id of %d bytes and a key of %d", a.Flags, len(a.CredentialID), len(a.PublicKey))
		}
		if !at && a.Flags&FlagED == 0 && len(in) != 37 {
			t.Fatalf("%d bytes nothing announces", len(in)-37)
		}
		if at {
			if len(a.CredentialID) > MaxCredentialIDLen || !bytes.HasPrefix(in[37+18:], append(bytes.Clone(a.CredentialID), a.PublicKey...)) {
				t.Fatal("credential id or key not as sent")
			}
			ParsePublicKey(a.PublicKey)
		}
	})
}

// FuzzAssertion hands a genuine signature with arbitrary authenticator and
// client data to the check of a sign-in: it holds for what was signed and
// for nothing else.
func FuzzAssertion(f *testing.F) {
	v := loadVectors(f)["none-es256"]
	cfg := w3cConfig()
	reg, err := cfg.VerifyRegistration(h(f, v, "reg_challenge"), h(f, v, "reg_clientDataJSON"), h(f, v, "reg_attestationObject"))
	if err != nil {
		f.Fatal(err)
	}
	challenge, client, auth, sig := h(f, v, "auth_challenge"), h(f, v, "auth_clientDataJSON"), h(f, v, "auth_authenticatorData"), h(f, v, "auth_signature")
	if _, err := cfg.VerifyAssertion(challenge, client, auth, sig, reg.PublicKey, 0); err != nil {
		f.Fatal(err)
	}
	f.Add(client, auth)
	f.Fuzz(func(t *testing.T, c, a []byte) {
		_, err := cfg.VerifyAssertion(challenge, c, a, sig, reg.PublicKey, 0)
		if err == nil && !(bytes.Equal(c, client) && bytes.Equal(a, auth)) {
			t.Fatalf("a signature over other data was taken:\n%x\n%s", a, c)
		}
	})
}
