// SPDX-License-Identifier: BSD-2-Clause

// Package suite is the crypto module of the new design: the only package that
// names a public-key algorithm. Everything else asks for a Suite and handles
// opaque keys, ciphertexts and signatures.
//
// A Suite bundles a hybrid KEM (classical + post-quantum, both must be broken
// to recover a shared key), a hybrid signature (both halves must verify), an
// AEAD and a KDF. Every encoded key, ciphertext and signature is meant to
// travel tagged with its suite id (Tag, Untag), so a value of one suite is
// never read as another. Swapping algorithms means adding a suite and moving
// the network to it; no caller changes.
//
// The suites:
//
//	sx1  KEM:      P-521 ECDH + ML-KEM-1024
//	     sig:      ECDSA P-521 (SHA-512) + ML-DSA-87
//	     root sig: ECDSA P-521 + ML-DSA-87 + SLH-DSA-SHAKE-256s
//	     AEAD: ChaCha20-Poly1305, KDF: HKDF-SHA-512
package suite

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
)

// ID identifies a suite on the wire and at rest. Zero is never a valid suite.
type ID uint16

// The registered suites.
const (
	SX1 ID = 1
)

// Errors.
var (
	ErrUnknownSuite  = errors.New("suite: unknown suite")
	ErrSuiteMismatch = errors.New("suite: value belongs to another suite")
	ErrMalformed     = errors.New("suite: malformed value")
	ErrDecapsulate   = errors.New("suite: decapsulation failed")
	ErrVerify        = errors.New("suite: signature verification failed")
	ErrContext       = errors.New("suite: signature context longer than 255 bytes")
)

// A Suite is one complete set of algorithms.
type Suite interface {
	ID() ID
	Name() string
	KEM() KEM
	// Signature is the everyday hybrid signature (classical + ML-DSA).
	Signature() Signature
	// RootSignature adds a hash-based signature (SLH-DSA) to Signature, for
	// keys that sign rarely and must outlast a break of lattice cryptography:
	// the root CA, the release key, the master's identity. All three halves
	// must verify. Signing takes a second or more; signatures are about 35 KB.
	RootSignature() Signature
	// NewAEAD returns the suite's AEAD for a key of AEADKeySize bytes.
	NewAEAD(key []byte) (cipher.AEAD, error)
	AEADKeySize() int
	// KDF derives n bytes from secret, bound to salt and info.
	KDF(secret, salt []byte, info string, n int) ([]byte, error)
	// Hash returns the suite's hash of the concatenation of parts, each
	// length-prefixed, under a domain label (for transcripts and fingerprints).
	Hash(label string, parts ...[]byte) []byte
}

// KEM is a hybrid key-encapsulation mechanism.
type KEM interface {
	// GenerateKey returns a new random decapsulation key.
	GenerateKey() (DecapsulationKey, error)
	// NewDecapsulationKey parses the private encoding (DecapsulationKey.Bytes).
	NewDecapsulationKey(b []byte) (DecapsulationKey, error)
	// NewEncapsulationKey parses a public encoding (EncapsulationKey.Bytes).
	NewEncapsulationKey(b []byte) (EncapsulationKey, error)
	EncapsulationKeySize() int
	CiphertextSize() int
	SharedKeySize() int
}

// EncapsulationKey is the public half of a KEM key.
type EncapsulationKey interface {
	Suite() ID
	Bytes() []byte
	// Encapsulate returns a fresh shared key and the ciphertext that carries it.
	Encapsulate() (sharedKey, ciphertext []byte, err error)
}

// DecapsulationKey is the private half of a KEM key.
type DecapsulationKey interface {
	Suite() ID
	// Bytes is the private encoding; keep it secret.
	Bytes() []byte
	EncapsulationKey() EncapsulationKey
	Decapsulate(ciphertext []byte) (sharedKey []byte, err error)
}

// Signature is a hybrid signature scheme.
type Signature interface {
	GenerateKey() (PrivateKey, error)
	// NewPrivateKey parses the private encoding (PrivateKey.Bytes).
	NewPrivateKey(b []byte) (PrivateKey, error)
	// NewPublicKey parses a public encoding (PublicKey.Bytes).
	NewPublicKey(b []byte) (PublicKey, error)
	PublicKeySize() int
	// MaxSignatureSize bounds an encoded signature.
	MaxSignatureSize() int
}

// PrivateKey signs. The context separates purposes (a certificate, a
// manifest, a map): a signature made under one context never verifies under
// another. Contexts are at most 255 bytes.
type PrivateKey interface {
	Suite() ID
	// Bytes is the private encoding; keep it secret.
	Bytes() []byte
	Public() PublicKey
	Sign(context string, message []byte) ([]byte, error)
}

// PublicKey verifies.
type PublicKey interface {
	Suite() ID
	Bytes() []byte
	Verify(context string, message, signature []byte) error
	Equal(PublicKey) bool
}

var registry = map[ID]Suite{
	SX1: sx1,
}

// Lookup returns the suite with the given id.
func Lookup(id ID) (Suite, error) {
	s, ok := registry[id]
	if !ok {
		return nil, fmt.Errorf("%w: %d", ErrUnknownSuite, id)
	}
	return s, nil
}

// All returns the registered suite ids in ascending order.
func All() []ID {
	out := make([]ID, 0, len(registry))
	for id := range registry {
		out = append(out, id)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// Tag prefixes an encoded value with its suite id.
func Tag(id ID, b []byte) []byte {
	out := make([]byte, 2, 2+len(b))
	binary.BigEndian.PutUint16(out, uint16(id))
	return append(out, b...)
}

// Untag splits a tagged value. It does not check that the suite is known.
func Untag(b []byte) (ID, []byte, error) {
	if len(b) < 2 {
		return 0, nil, ErrMalformed
	}
	id := ID(binary.BigEndian.Uint16(b))
	if id == 0 {
		return 0, nil, ErrMalformed
	}
	return id, b[2:], nil
}

// UntagFor splits a tagged value and checks that it belongs to want.
func UntagFor(want ID, b []byte) ([]byte, error) {
	id, rest, err := Untag(b)
	if err != nil {
		return nil, err
	}
	if id != want {
		return nil, ErrSuiteMismatch
	}
	return rest, nil
}

// ParsePublicKey parses a tagged signature public key of any registered suite.
func ParsePublicKey(tagged []byte) (PublicKey, error) {
	id, b, err := Untag(tagged)
	if err != nil {
		return nil, err
	}
	s, err := Lookup(id)
	if err != nil {
		return nil, err
	}
	return s.Signature().NewPublicKey(b)
}

// ParseEncapsulationKey parses a tagged KEM public key of any registered suite.
func ParseEncapsulationKey(tagged []byte) (EncapsulationKey, error) {
	id, b, err := Untag(tagged)
	if err != nil {
		return nil, err
	}
	s, err := Lookup(id)
	if err != nil {
		return nil, err
	}
	return s.KEM().NewEncapsulationKey(b)
}

// ParseRootPublicKey parses a tagged root-signature public key of any
// registered suite.
func ParseRootPublicKey(tagged []byte) (PublicKey, error) {
	id, b, err := Untag(tagged)
	if err != nil {
		return nil, err
	}
	s, err := Lookup(id)
	if err != nil {
		return nil, err
	}
	return s.RootSignature().NewPublicKey(b)
}
