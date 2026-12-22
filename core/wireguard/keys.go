// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// KeySize is the size of Curve25519 keys and of the pre-shared key.
const KeySize = 32

// PrivateKey is a Curve25519 private key, stored clamped.
type PrivateKey [KeySize]byte

// PublicKey is a Curve25519 public key.
type PublicKey [KeySize]byte

// PresharedKey is the 32-byte symmetric key mixed into the handshake. The
// zero value means "no PSK" in WireGuard terms; subspace never uses it on a
// real tunnel (docs/spec.md §2, fail-closed).
type PresharedKey [KeySize]byte

var errBadKey = errors.New("wireguard: bad key encoding")

// GeneratePrivateKey returns a new random private key read from r
// (crypto/rand if nil).
func GeneratePrivateKey(r io.Reader) (PrivateKey, error) {
	if r == nil {
		r = rand.Reader
	}
	var k PrivateKey
	defer clear(k[:]) // the caller has a copy, and this one is on the heap
	if _, err := io.ReadFull(r, k[:]); err != nil {
		return PrivateKey{}, err
	}
	k.clamp()
	return k, nil
}

func (k *PrivateKey) clamp() {
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
}

// Public returns the public key for k.
func (k PrivateKey) Public() PublicKey {
	p, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		panic(err) // any 32 bytes are a valid X25519 scalar
	}
	var pub PublicKey
	copy(pub[:], p.PublicKey().Bytes())
	return pub
}

// IsZero reports whether k is all zeros, in constant time.
func (k PrivateKey) IsZero() bool { return isZero(k[:]) }

// IsZero reports whether k is all zeros.
func (k PublicKey) IsZero() bool { return isZero(k[:]) }

// IsZero reports whether k is all zeros, in constant time.
func (k PresharedKey) IsZero() bool { return isZero(k[:]) }

// Equal compares two public keys in constant time.
func (k PublicKey) Equal(o PublicKey) bool { return subtle.ConstantTimeCompare(k[:], o[:]) == 1 }

func isZero(b []byte) bool {
	var z [KeySize]byte
	return subtle.ConstantTimeCompare(b, z[:]) == 1
}

// String returns the standard base64 form used by wg(8).
func (k PublicKey) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// String hides the key; use Base64 when the encoding is really needed.
// Format does the same for every fmt verb (%d and %#v would print the
// bytes), LogValue for log/slog (whose JSON handler would).
func (k PrivateKey) String() string             { return "(private key)" }
func (k PrivateKey) Format(f fmt.State, _ rune) { io.WriteString(f, k.String()) }
func (k PrivateKey) LogValue() slog.Value       { return slog.StringValue(k.String()) }

// String hides the key: a PresharedKey is the post-quantum PSK, and a %v
// or a log line on one, or on a struct that holds one in an exported field
// (a peer configuration, a finished PQ exchange), would print it in full
// (findings #83). Format and LogValue as for PrivateKey.
func (k PresharedKey) String() string             { return "(preshared key)" }
func (k PresharedKey) Format(f fmt.State, _ rune) { io.WriteString(f, k.String()) }
func (k PresharedKey) LogValue() slog.Value       { return slog.StringValue(k.String()) }

// Base64 returns the wg(8) base64 encoding of the private key.
func (k PrivateKey) Base64() string { return base64.StdEncoding.EncodeToString(k[:]) }

// ParsePrivateKey decodes a wg(8) base64 private key and clamps it.
func ParsePrivateKey(s string) (PrivateKey, error) {
	var k PrivateKey
	if err := decode32(s, k[:]); err != nil {
		return k, err
	}
	k.clamp()
	return k, nil
}

// ParsePublicKey decodes a wg(8) base64 public key.
func ParsePublicKey(s string) (PublicKey, error) {
	var k PublicKey
	return k, decode32(s, k[:])
}

// ParsePresharedKey decodes a wg(8) base64 pre-shared key.
func ParsePresharedKey(s string) (PresharedKey, error) {
	var k PresharedKey
	return k, decode32(s, k[:])
}

func decode32(s string, dst []byte) error {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != KeySize {
		return fmt.Errorf("%w: want 32 bytes of base64", errBadKey)
	}
	copy(dst, b)
	return nil
}

// dh computes X25519(priv, pub) and rejects an all-zero result (low-order
// public key), as the whitepaper requires.
func dh(priv *ecdh.PrivateKey, pub []byte) ([KeySize]byte, error) {
	var out [KeySize]byte
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return out, errBadPoint
	}
	ss, err := priv.ECDH(p) // returns an error for an all-zero output
	if err != nil {
		return out, errBadPoint
	}
	copy(out[:], ss)
	clear(ss) // the caller wipes out, and can't reach this one
	return out, nil
}

var errBadPoint = errors.New("wireguard: invalid public key (low-order point)")
