// SPDX-License-Identifier: BSD-2-Clause

// Package chacha20 implements the ChaCha20 stream cipher with a 96-bit nonce
// and 32-bit block counter as specified in RFC 8439, and the HChaCha20 key
// derivation used by XChaCha20.
//
// ChaCha20 on its own provides no authentication; use it only to build
// authenticated constructions such as chacha20poly1305.
package chacha20

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"

	"github.com/team-mirae/subspace/core/crypto/internal/alias"
)

const (
	// KeySize is the ChaCha20 key size in bytes.
	KeySize = 32
	// NonceSize is the RFC 8439 nonce size in bytes.
	NonceSize = 12
	// HNonceSize is the HChaCha20 input nonce size in bytes.
	HNonceSize = 16
	// BlockSize is the size of one keystream block in bytes.
	BlockSize = 64
)

// The constant "expand 32-byte k" as little-endian words.
const (
	c0 = 0x61707865
	c1 = 0x3320646e
	c2 = 0x79622d32
	c3 = 0x6b206574
)

// quarterRound is the ChaCha quarter round (RFC 8439 §2.1).
func quarterRound(a, b, c, d uint32) (uint32, uint32, uint32, uint32) {
	a += b
	d ^= a
	d = bits.RotateLeft32(d, 16)
	c += d
	b ^= c
	b = bits.RotateLeft32(b, 12)
	a += b
	d ^= a
	d = bits.RotateLeft32(d, 8)
	c += d
	b ^= c
	b = bits.RotateLeft32(b, 7)
	return a, b, c, d
}

// rounds applies the 20 ChaCha rounds (10 column + 10 diagonal double rounds)
// to x in place.
func rounds(x *[16]uint32) {
	x0, x1, x2, x3 := x[0], x[1], x[2], x[3]
	x4, x5, x6, x7 := x[4], x[5], x[6], x[7]
	x8, x9, x10, x11 := x[8], x[9], x[10], x[11]
	x12, x13, x14, x15 := x[12], x[13], x[14], x[15]
	for i := 0; i < 10; i++ {
		x0, x4, x8, x12 = quarterRound(x0, x4, x8, x12)
		x1, x5, x9, x13 = quarterRound(x1, x5, x9, x13)
		x2, x6, x10, x14 = quarterRound(x2, x6, x10, x14)
		x3, x7, x11, x15 = quarterRound(x3, x7, x11, x15)
		x0, x5, x10, x15 = quarterRound(x0, x5, x10, x15)
		x1, x6, x11, x12 = quarterRound(x1, x6, x11, x12)
		x2, x7, x8, x13 = quarterRound(x2, x7, x8, x13)
		x3, x4, x9, x14 = quarterRound(x3, x4, x9, x14)
	}
	x[0], x[1], x[2], x[3] = x0, x1, x2, x3
	x[4], x[5], x[6], x[7] = x4, x5, x6, x7
	x[8], x[9], x[10], x[11] = x8, x9, x10, x11
	x[12], x[13], x[14], x[15] = x12, x13, x14, x15
}

// Cipher is a ChaCha20 keystream positioned at a block counter and an offset
// within the current block. It is not safe for concurrent use. The zero
// value has no key and panics when used: make one with New, or with Init on
// a value the caller holds (on its stack, for a state that never reaches
// the heap).
type Cipher struct {
	key     [8]uint32
	nonce   [3]uint32
	counter uint32
	// ready is set by New and Init. Without it a zero Cipher would run on
	// the all-zero key.
	ready bool
	// done is set once the block with counter 2^32-1 has been generated; any
	// further keystream would repeat the counter, so XORKeyStream panics.
	done bool

	buf  [BlockSize]byte // current keystream block
	left int             // bytes at the end of buf not used yet; 0 = none buffered
}

// New returns a Cipher for a 32-byte key and a 12-byte nonce, starting at
// block counter 0.
func New(key, nonce []byte) (*Cipher, error) {
	if len(key) != KeySize {
		return nil, errors.New("chacha20: key must be 32 bytes")
	}
	if len(nonce) != NonceSize {
		return nil, errors.New("chacha20: nonce must be 12 bytes")
	}
	c := &Cipher{}
	c.Init((*[KeySize]byte)(key), (*[NonceSize]byte)(nonce))
	return c, nil
}

// Init makes c a cipher for key and nonce at block counter 0, like New but
// in place: whatever c held is overwritten and nothing is allocated.
func (c *Cipher) Init(key *[KeySize]byte, nonce *[NonceSize]byte) {
	*c = Cipher{ready: true}
	for i := range c.key {
		c.key[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	for i := range c.nonce {
		c.nonce[i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
}

// Wipe overwrites the key and any buffered keystream. c is unusable until
// the next Init.
func (c *Cipher) Wipe() { *c = Cipher{} }

// SetCounter repositions the keystream at the start of block counter n,
// discarding any buffered keystream. It only moves forward: a counter
// before the block already reached would produce the same keystream twice,
// and SetCounter panics instead.
func (c *Cipher) SetCounter(n uint32) {
	if c.done || n < c.counter {
		panic("chacha20: SetCounter would repeat keystream")
	}
	c.counter = n
	c.left = 0
}

// block computes the keystream block for the current counter into out.
func (c *Cipher) block(out *[BlockSize]byte) {
	s := [16]uint32{
		c0, c1, c2, c3,
		c.key[0], c.key[1], c.key[2], c.key[3],
		c.key[4], c.key[5], c.key[6], c.key[7],
		c.counter, c.nonce[0], c.nonce[1], c.nonce[2],
	}
	x := s
	rounds(&x)
	for i := range x {
		binary.LittleEndian.PutUint32(out[4*i:], x[i]+s[i])
	}
}

// next produces the keystream block for the current counter and advances it.
// It panics if the 32-bit counter space is exhausted.
func (c *Cipher) next(out *[BlockSize]byte) {
	if c.done {
		panic("chacha20: block counter exhausted")
	}
	c.block(out)
	c.counter++
	if c.counter == 0 {
		c.done = true
	}
}

// XORKeyStream XORs each byte of src with the keystream and writes the result
// to dst. dst and src must overlap entirely or not at all, and len(dst) must
// be at least len(src): it panics otherwise, and if the message would wrap
// the 32-bit block counter (RFC 8439 limits one key/nonce pair to 256 GiB).
func (c *Cipher) XORKeyStream(dst, src []byte) {
	if !c.ready {
		panic("chacha20: cipher used without a key")
	}
	if len(dst) < len(src) {
		panic("chacha20: output smaller than input")
	}
	dst = dst[:len(src)]
	if alias.InexactOverlap(dst, src) {
		panic("chacha20: invalid buffer overlap")
	}
	// Drain any buffered keystream first.
	if c.left > 0 {
		n := subtle.XORBytes(dst, src, c.buf[BlockSize-c.left:])
		c.left -= n
		dst, src = dst[n:], src[n:]
	}
	var ks [BlockSize]byte
	for len(src) >= BlockSize {
		c.next(&ks)
		subtle.XORBytes(dst, src[:BlockSize], ks[:])
		dst, src = dst[BlockSize:], src[BlockSize:]
	}
	clear(ks[:]) // keystream of the message just processed
	if len(src) > 0 {
		c.next(&c.buf)
		c.left = BlockSize - subtle.XORBytes(dst, src, c.buf[:])
	}
}

// Block writes the keystream block for key, nonce and counter into out
// (RFC 8439 §2.3).
func Block(out *[BlockSize]byte, key *[KeySize]byte, nonce *[NonceSize]byte, counter uint32) {
	var c Cipher
	c.Init(key, nonce)
	c.counter = counter
	c.block(out)
	c.Wipe()
}

// HChaCha20 derives a 32-byte subkey from a 32-byte key and the first 16
// bytes of an XChaCha20 nonce (draft-irtf-cfrg-xchacha §2.2).
func HChaCha20(key *[KeySize]byte, nonce *[HNonceSize]byte) [KeySize]byte {
	x := [16]uint32{c0, c1, c2, c3}
	for i := 0; i < 8; i++ {
		x[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	for i := 0; i < 4; i++ {
		x[12+i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	rounds(&x)
	var out [KeySize]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint32(out[4*i:], x[i])
		binary.LittleEndian.PutUint32(out[16+4*i:], x[12+i])
	}
	return out
}
