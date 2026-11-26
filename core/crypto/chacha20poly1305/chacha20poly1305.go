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
	"github.com/team-mirae/subspace/core/crypto/internal/alias"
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

const noKey = "chacha20poly1305: no key (never set, or wiped)"

// Key is a ChaCha20-Poly1305 key held by value, for callers that seal and
// open on a hot path and want to erase the key when they are done with it.
// Seal and Open on a Key are direct calls, so the nonce, the cipher state
// and the one-time Poly1305 key stay on the caller's stack and are
// overwritten before the call returns; through the cipher.AEAD that New
// returns, every call moves the nonce to the heap. The zero value holds no
// key: Seal and Open panic on it, as they do after Wipe.
//
// A Key is not safe for use at the same time as its own SetKey or Wipe;
// callers that share one take a lock (as wireguard.Keypair does).
type Key struct {
	k   [KeySize]byte
	set bool
}

// SetKey stores a 32-byte key.
func (k *Key) SetKey(key *[KeySize]byte) { k.k, k.set = *key, true }

// Wipe overwrites the key.
func (k *Key) Wipe() { *k = Key{} }

// Seal encrypts and authenticates plaintext, authenticates additionalData,
// and appends the result to dst. The output may share memory with plaintext
// only by starting at the same byte (sealing in place).
func (k *Key) Seal(dst []byte, nonce *[NonceSize]byte, plaintext, additionalData []byte) []byte {
	if !k.set {
		panic(noKey)
	}
	return seal(&k.k, nonce, dst, plaintext, additionalData)
}

// Open authenticates ciphertext and additionalData, decrypts, and appends
// the plaintext to dst. Nothing is written unless the tag is right. The
// output may share memory with ciphertext only by starting at the same
// byte.
func (k *Key) Open(dst []byte, nonce *[NonceSize]byte, ciphertext, additionalData []byte) ([]byte, error) {
	if !k.set {
		panic(noKey)
	}
	return open(&k.k, nonce, dst, ciphertext, additionalData)
}

type aead struct{ k Key }

type xaead struct{ k Key }

// New returns a ChaCha20-Poly1305 AEAD for a 32-byte key.
func New(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("chacha20poly1305: key must be 32 bytes")
	}
	a := &aead{}
	a.k.SetKey((*[KeySize]byte)(key))
	return a, nil
}

// NewX returns an XChaCha20-Poly1305 AEAD for a 32-byte key.
func NewX(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("chacha20poly1305: key must be 32 bytes")
	}
	a := &xaead{}
	a.k.SetKey((*[KeySize]byte)(key))
	return a, nil
}

func (*aead) NonceSize() int  { return NonceSize }
func (*aead) Overhead() int   { return Overhead }
func (*xaead) NonceSize() int { return NonceSizeX }
func (*xaead) Overhead() int  { return Overhead }

// Wipe overwrites the key; the AEAD panics when used afterwards. Both
// AEADs have it, for holders of the cipher.AEAD that New and NewX return.
func (a *aead) Wipe()  { a.k.Wipe() }
func (a *xaead) Wipe() { a.k.Wipe() }

func (a *aead) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceSize {
		panic("chacha20poly1305: bad nonce length")
	}
	return a.k.Seal(dst, (*[NonceSize]byte)(nonce), plaintext, additionalData)
}

func (a *aead) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		panic("chacha20poly1305: bad nonce length")
	}
	return a.k.Open(dst, (*[NonceSize]byte)(nonce), ciphertext, additionalData)
}

func (a *xaead) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceSizeX {
		panic("chacha20poly1305: bad nonce length")
	}
	if !a.k.set {
		panic(noKey)
	}
	key, n := a.derive(nonce)
	defer clear(key[:])
	return seal(&key, &n, dst, plaintext, additionalData)
}

func (a *xaead) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceSizeX {
		panic("chacha20poly1305: bad nonce length")
	}
	if !a.k.set {
		panic(noKey)
	}
	key, n := a.derive(nonce)
	defer clear(key[:])
	return open(&key, &n, dst, ciphertext, additionalData)
}

// derive turns an XChaCha20 key and 24-byte nonce into a ChaCha20 subkey and
// 12-byte nonce: subkey = HChaCha20(key, nonce[:16]), nonce' = 0^4 || nonce[16:].
func (a *xaead) derive(nonce []byte) ([KeySize]byte, [NonceSize]byte) {
	var hn [chacha20.HNonceSize]byte
	copy(hn[:], nonce[:16])
	key := chacha20.HChaCha20(&a.k.k, &hn)
	var n [NonceSize]byte
	copy(n[4:], nonce[16:24])
	return key, n
}

func seal(key *[KeySize]byte, nonce *[NonceSize]byte, dst, plaintext, ad []byte) []byte {
	if uint64(len(plaintext)) > maxPlaintext {
		panic("chacha20poly1305: plaintext too large")
	}
	ret, out := sliceForAppend(dst, len(plaintext)+Overhead)
	// Output over an input not yet read gives wrong bytes with no error:
	// refuse it, as golang.org/x/crypto does.
	if alias.InexactOverlap(out, plaintext) {
		panic("chacha20poly1305: invalid buffer overlap of output and input")
	}
	if alias.AnyOverlap(out, ad) {
		panic("chacha20poly1305: invalid buffer overlap of output and additional data")
	}
	ct, tag := out[:len(plaintext)], out[len(plaintext):]

	// The cipher state holds the expanded key. It lives here, on the stack,
	// and is overwritten before returning.
	var c chacha20.Cipher
	var polyKey [poly1305.KeySize]byte
	setup(&c, &polyKey, key, nonce)
	c.XORKeyStream(ct, plaintext)
	c.Wipe()

	var t [poly1305.TagSize]byte
	authenticate(&t, &polyKey, ad, ct)
	copy(tag, t[:])
	clear(polyKey[:])
	return ret
}

func open(key *[KeySize]byte, nonce *[NonceSize]byte, dst, ciphertext, ad []byte) ([]byte, error) {
	if len(ciphertext) < Overhead {
		return nil, errOpen
	}
	if uint64(len(ciphertext)) > maxPlaintext+Overhead {
		return nil, errOpen
	}
	ct, tag := ciphertext[:len(ciphertext)-Overhead], ciphertext[len(ciphertext)-Overhead:]
	// The same overlap rules as in seal, checked before the tag so that a
	// wrong call fails every time. Only output inside dst's own capacity
	// can overlap anything; a new slice is made after the tag is checked.
	if total := len(dst) + len(ct); cap(dst) >= total {
		out := dst[len(dst):total]
		if alias.InexactOverlap(out, ct) {
			panic("chacha20poly1305: invalid buffer overlap of output and input")
		}
		if alias.AnyOverlap(out, ad) {
			panic("chacha20poly1305: invalid buffer overlap of output and additional data")
		}
	}

	var c chacha20.Cipher
	var polyKey [poly1305.KeySize]byte
	setup(&c, &polyKey, key, nonce)
	var want [poly1305.TagSize]byte
	authenticate(&want, &polyKey, ad, ct)
	clear(polyKey[:])
	if subtle.ConstantTimeCompare(want[:], tag) != 1 {
		c.Wipe()
		return nil, errOpen
	}

	ret, out := sliceForAppend(dst, len(ct))
	c.XORKeyStream(out, ct)
	c.Wipe()
	return ret, nil
}

// setup positions c at block 1 for key and nonce, and writes the Poly1305
// key, the first 32 bytes of block 0 (RFC 8439 §2.6), to polyKey.
func setup(c *chacha20.Cipher, polyKey *[poly1305.KeySize]byte, key *[KeySize]byte, nonce *[NonceSize]byte) {
	c.Init(key, nonce)
	var block [chacha20.BlockSize]byte
	c.XORKeyStream(block[:], block[:])
	copy(polyKey[:], block[:])
	clear(block[:])
	c.SetCounter(1)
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
