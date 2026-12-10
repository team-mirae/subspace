// SPDX-License-Identifier: BSD-2-Clause

// Package webauthntest is a software authenticator for tests: it produces
// registration and assertion responses the way a hardware key and browser
// would, with knobs for the failure modes tests need (no user verification,
// wrong origin, counter rewind) and for the kinds of key the master tells
// apart: a synced passkey (backup flags), a model (AAGUID), and a key whose
// vendor vouches for it ("packed" attestation from a test Vendor).
package webauthntest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"sort"
)

// Key is a software authenticator holding one credential.
type Key struct {
	RPID   string
	Origin string
	UV     bool   // set the user-verified flag
	Count  uint32 // signature counter; incremented before each assertion
	EdDSA  bool   // Ed25519 instead of P-256

	// AAGUID is the authenticator model the key says it is.
	AAGUID [16]byte
	// BackupEligible and BackedUp set the BE and BS flags: a synced
	// passkey sets both, a hardware key neither.
	BackupEligible, BackedUp bool
	// Vendor, if set, attests new credentials ("packed", with its
	// certificate chain) instead of sending "none". SelfAttest, without a
	// Vendor, sends "packed" self attestation: the credential key signs
	// for itself.
	Vendor     *Vendor
	SelfAttest bool

	CredentialID []byte
	UserHandle   []byte // set by Create (discoverable credential)
	ec           *ecdsa.PrivateKey
	ed           ed25519.PrivateKey
}

// New returns a key for rpID/origin with user verification enabled.
func New(rpID, origin string, eddsa bool) *Key {
	k := &Key{RPID: rpID, Origin: origin, UV: true, EdDSA: eddsa, CredentialID: make([]byte, 32)}
	rand.Read(k.CredentialID)
	if eddsa {
		_, k.ed, _ = ed25519.GenerateKey(rand.Reader)
	} else {
		k.ec, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return k
}

// FromSeed returns the Ed25519 key that seed (32 bytes) gives, with this
// credential id: a key a test can hold again after the store it registered
// in was written elsewhere (a store fixture from another version).
func FromSeed(rpID, origin string, seed, credentialID []byte) *Key {
	return &Key{RPID: rpID, Origin: origin, UV: true, EdDSA: true, CredentialID: credentialID, ed: ed25519.NewKeyFromSeed(seed)}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (k *Key) clientData(typ string, challenge []byte) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": b64(challenge), "origin": k.Origin, "crossOrigin": false})
	return b
}

func (k *Key) flags(at bool) byte {
	f := byte(0x01) // UP
	if k.UV {
		f |= 0x04
	}
	if k.BackupEligible {
		f |= 0x08
	}
	if k.BackedUp {
		f |= 0x10
	}
	if at {
		f |= 0x40
	}
	return f
}

func (k *Key) coseKey() []byte {
	if k.EdDSA {
		return encodeMap(map[int64]any{1: int64(1), 3: int64(-8), -1: int64(6), -2: []byte(k.ed.Public().(ed25519.PublicKey))})
	}
	pt, _ := k.ec.PublicKey.Bytes() // 0x04 || x || y
	return encodeMap(map[int64]any{1: int64(2), 3: int64(-7), -1: int64(1), -2: pt[1:33], -3: pt[33:65]})
}

// Create answers navigator.credentials.create(): it returns clientDataJSON
// and an attestation object: "none" unless the key has a Vendor or attests
// for itself.
func (k *Key) Create(challenge, userHandle []byte) (clientDataJSON, attestationObject []byte) {
	k.UserHandle = userHandle
	rpHash := sha256.Sum256([]byte(k.RPID))
	ad := append([]byte{}, rpHash[:]...)
	ad = append(ad, k.flags(true))
	ad = binary.BigEndian.AppendUint32(ad, k.Count)
	ad = append(ad, k.AAGUID[:]...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(k.CredentialID)))
	ad = append(ad, k.CredentialID...)
	ad = append(ad, k.coseKey()...)
	cd := k.clientData("webauthn.create", challenge)
	if k.Vendor == nil && k.SelfAttest {
		h := sha256.Sum256(cd)
		alg, sig := int64(-7), k.sign(append(append([]byte{}, ad...), h[:]...))
		if k.EdDSA {
			alg = -8
		}
		return cd, encodeTextMap(map[string]any{"fmt": "packed", "attStmt": map[string]any{"alg": alg, "sig": sig}, "authData": ad})
	}
	if k.Vendor == nil {
		return cd, encodeTextMap(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	}
	return cd, encodeTextMap(map[string]any{"fmt": k.Vendor.format(), "attStmt": k.Vendor.statement(k.AAGUID, ad, cd), "authData": ad})
}

// Get answers navigator.credentials.get().
func (k *Key) Get(challenge []byte) (clientDataJSON, authenticatorData, signature []byte) {
	k.Count++
	rpHash := sha256.Sum256([]byte(k.RPID))
	ad := append([]byte{}, rpHash[:]...)
	ad = append(ad, k.flags(false))
	ad = binary.BigEndian.AppendUint32(ad, k.Count)
	cd := k.clientData("webauthn.get", challenge)
	h := sha256.Sum256(cd)
	return cd, ad, k.sign(append(append([]byte{}, ad...), h[:]...))
}

// sign signs msg with the credential key.
func (k *Key) sign(msg []byte) []byte {
	if k.EdDSA {
		return ed25519.Sign(k.ed, msg)
	}
	d := sha256.Sum256(msg)
	sig, _ := ecdsa.SignASN1(rand.Reader, k.ec, d[:])
	return sig
}

// ---- minimal CBOR encoder (test-only) ----

func head(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	case n < 1<<32:
		return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
	}
	return binary.BigEndian.AppendUint64([]byte{major<<5 | 27}, n)
}

func encode(v any) []byte {
	switch x := v.(type) {
	case int64:
		if x >= 0 {
			return head(0, uint64(x))
		}
		return head(1, uint64(-1-x))
	case []byte:
		return append(head(2, uint64(len(x))), x...)
	case string:
		return append(head(3, uint64(len(x))), x...)
	case map[string]any:
		return encodeTextMap(x)
	case map[int64]any:
		return encodeMap(x)
	case []any:
		out := head(4, uint64(len(x)))
		for _, e := range x {
			out = append(out, encode(e)...)
		}
		return out
	}
	panic("webauthntest: cannot encode")
}

func encodeMap(m map[int64]any) []byte {
	keys := make([]int64, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	out := head(5, uint64(len(m)))
	for _, k := range keys {
		out = append(out, encode(k)...)
		out = append(out, encode(m[k])...)
	}
	return out
}

func encodeTextMap(m map[string]any) []byte {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := head(5, uint64(len(m)))
	for _, k := range keys {
		out = append(out, encode(k)...)
		out = append(out, encode(m[k])...)
	}
	return out
}
