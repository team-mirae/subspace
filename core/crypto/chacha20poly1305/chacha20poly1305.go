// SPDX-License-Identifier: BSD-2-Clause

// Package chacha20poly1305 implements the AEAD_CHACHA20_POLY1305 construction
// of RFC 8439 §2.8 and its extended-nonce variant XChaCha20-Poly1305
// (draft-irtf-cfrg-xchacha). Both satisfy crypto/cipher.AEAD.
//
// WireGuard uses ChaCha20-Poly1305 for transport data and handshake fields,
// and XChaCha20-Poly1305 for cookie replies.
package chacha20poly1305

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"

	"github.com/team-mirae/subspace/core/crypto/chacha20"
	"github.com/team-mirae/subspace/core/crypto/poly1305"
)

const (
	// KeySize is the key size in bytes.
	KeySize = 32
	// NonceSize is the ChaCha20-Poly1305 nonce size in bytes.
	NonceSize = 12
	// NonceSizeX is the XChaCha20-Poly1305 nonce size in bytes.
	NonceSizeX = 24
	// Overhead is the tag size in bytes.
	Overhead = 16

	// maxPlaintext is the RFC 8439 limit: 2^32-1 blocks of 64 bytes, less
	// block 0 which keys Poly1305.
	maxPlaintext = (1<<32 - 1) * 64
)

var errOpen = errors.New("chacha20poly1305: message authentication failed")

type aead struct {
	key [KeySize]byte
}

type xaead struct {
	key [KeySize]byte
}

// New returns a ChaCha20-Poly1305 AEAD for a 32-byte key.
func New(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("chacha20poly1305: key must be 32 bytes")
	}
	a := &aead{}
	copy(a.key[:], key)
	return a, nil
}

// NewX returns an XChaCha20-Poly1305 AEAD for a 32-byte key.
func NewX(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("chacha20poly1305: key must be 32 bytes")
	}
	a := &xaead{}
	copy(a.key[:], key)
	return a, nil
}

func (*aead) NonceSize() int  { return NonceSize }
func (*aead) Overhead() int   { return Overhead }
func (*xaead) NonceSize() int { return NonceSizeX }
func (*xaead) Overhead() int  { return Overhead }

func (a *aead) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceSize {
		panic("chacha20poly1305: bad nonce length")
	}
	return seal(&a.key, nonce, dst, plaintext, additionalData)
}

func (a *aead) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		panic("chacha20poly1305: bad nonce length")
	}
	return open(&a.key, nonce, dst, ciphertext, additionalData)
}

func (a *xaead) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceSizeX {
		panic("chacha20poly1305: bad nonce length")
	}
	key, n := a.derive(nonce)
	defer clear(key[:])
	return seal(&key, n[:], dst, plaintext, additionalData)
}

func (a *xaead) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceSizeX {
		panic("chacha20poly1305: bad nonce length")
	}
	key, n := a.derive(nonce)
	defer clear(key[:])
	return open(&key, n[:], dst, ciphertext, additionalData)
}

// derive turns an XChaCha20 key and 24-byte nonce into a ChaCha20 subkey and
// 12-byte nonce: subkey = HChaCha20(key, nonce[:16]), nonce' = 0^4 || nonce[16:].
func (a *xaead) derive(nonce []byte) ([KeySize]byte, [NonceSize]byte) {
	var hn [chacha20.HNonceSize]byte
	copy(hn[:], nonce[:16])
	key := chacha20.HChaCha20(&a.key, &hn)
	var n [NonceSize]byte
	copy(n[4:], nonce[16:24])
	return key, n
}

func seal(key *[KeySize]byte, nonce, dst, plaintext, ad []byte) []byte {
	if uint64(len(plaintext)) > maxPlaintext {
		panic("chacha20poly1305: plaintext too large")
	}
	ret, out := sliceForAppend(dst, len(plaintext)+Overhead)
	ct, tag := out[:len(plaintext)], out[len(plaintext):]

	c, polyKey := setup(key, nonce)
	c.XORKeyStream(ct, plaintext)

	var t [poly1305.TagSize]byte
	authenticate(&t, &polyKey, ad, ct)
	copy(tag, t[:])
	clear(polyKey[:])
	return ret
}

func open(key *[KeySize]byte, nonce, dst, ciphertext, ad []byte) ([]byte, error) {
	if len(ciphertext) < Overhead {
		return nil, errOpen
	}
	if uint64(len(ciphertext)) > maxPlaintext+Overhead {
		return nil, errOpen
	}
	ct, tag := ciphertext[:len(ciphertext)-Overhead], ciphertext[len(ciphertext)-Overhead:]

	c, polyKey := setup(key, nonce)
	var want [poly1305.TagSize]byte
	authenticate(&want, &polyKey, ad, ct)
	clear(polyKey[:])
	if subtle.ConstantTimeCompare(want[:], tag) != 1 {
		return nil, errOpen
	}

	ret, out := sliceForAppend(dst, len(ct))
	c.XORKeyStream(out, ct)
	return ret, nil
}

// setup returns a ChaCha20 cipher positioned at block 1 and the Poly1305 key
// taken from the first 32 bytes of block 0 (RFC 8439 §2.6).
func setup(key *[KeySize]byte, nonce []byte) (*chacha20.Cipher, [poly1305.KeySize]byte) {
	c, err := chacha20.New(key[:], nonce)
	if err != nil {
		panic(err) // sizes are checked by the callers
	}
	var block [chacha20.BlockSize]byte
	c.XORKeyStream(block[:], block[:])
	var polyKey [poly1305.KeySize]byte
	copy(polyKey[:], block[:])
	clear(block[:])
	c.SetCounter(1)
	return c, polyKey
}

// authenticate computes the RFC 8439 §2.8 tag over
// ad || pad16 || ct || pad16 || le64(len(ad)) || le64(len(ct)).
func authenticate(out *[poly1305.TagSize]byte, key *[poly1305.KeySize]byte, ad, ct []byte) {
	var pad [16]byte
	m := poly1305.New(key)
	m.Write(ad)
	if r := len(ad) % 16; r != 0 {
		m.Write(pad[:16-r])
	}
	m.Write(ct)
	if r := len(ct) % 16; r != 0 {
		m.Write(pad[:16-r])
	}
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(ad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ct)))
	m.Write(lens[:])
	m.Sum(out)
}

// sliceForAppend extends in by n bytes, reusing its capacity when possible,
// and returns the whole slice and the n-byte tail.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}
