// SPDX-License-Identifier: BSD-2-Clause

// Package chacha20 implements the ChaCha20 stream cipher with a 96-bit nonce
// and 32-bit block counter as specified in RFC 8439, and the HChaCha20 key
// derivation used by XChaCha20.
//
// ChaCha20 on its own provides no authentication; use it only to build
// authenticated constructions such as chacha20poly1305.
package chacha20

import (
	"encoding/binary"
	"errors"
	"math/bits"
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
	for i := 0; i < 10; i++ {
		x[0], x[4], x[8], x[12] = quarterRound(x[0], x[4], x[8], x[12])
		x[1], x[5], x[9], x[13] = quarterRound(x[1], x[5], x[9], x[13])
		x[2], x[6], x[10], x[14] = quarterRound(x[2], x[6], x[10], x[14])
		x[3], x[7], x[11], x[15] = quarterRound(x[3], x[7], x[11], x[15])
		x[0], x[5], x[10], x[15] = quarterRound(x[0], x[5], x[10], x[15])
		x[1], x[6], x[11], x[12] = quarterRound(x[1], x[6], x[11], x[12])
		x[2], x[7], x[8], x[13] = quarterRound(x[2], x[7], x[8], x[13])
		x[3], x[4], x[9], x[14] = quarterRound(x[3], x[4], x[9], x[14])
	}
}

// Cipher is a ChaCha20 keystream positioned at a block counter and an offset
// within the current block. It is not safe for concurrent use.
type Cipher struct {
	key     [8]uint32
	nonce   [3]uint32
	counter uint32
	// done is set once the block with counter 2^32-1 has been generated; any
	// further keystream would repeat the counter, so XORKeyStream panics.
	done bool

	buf [BlockSize]byte // current keystream block
	off int             // bytes of buf already used; BlockSize = none buffered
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
	c := &Cipher{off: BlockSize}
	for i := range c.key {
		c.key[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	for i := range c.nonce {
		c.nonce[i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	return c, nil
}

// SetCounter repositions the keystream at the start of block counter n,
// discarding any buffered keystream.
func (c *Cipher) SetCounter(n uint32) {
	c.counter = n
	c.done = false
	c.off = BlockSize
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
// be at least len(src). It panics if the message would wrap the 32-bit block
// counter (RFC 8439 limits one key/nonce pair to 256 GiB).
func (c *Cipher) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("chacha20: output smaller than input")
	}
	dst = dst[:len(src)]
	// Drain any buffered keystream first.
	if c.off < BlockSize {
		n := subtleXOR(dst, src, c.buf[c.off:])
		c.off += n
		dst, src = dst[n:], src[n:]
	}
	var ks [BlockSize]byte
	for len(src) >= BlockSize {
		c.next(&ks)
		subtleXOR(dst, src, ks[:])
		dst, src = dst[BlockSize:], src[BlockSize:]
	}
	if len(src) > 0 {
		c.next(&c.buf)
		c.off = subtleXOR(dst, src, c.buf[:])
	}
}

// subtleXOR sets dst[i] = src[i] ^ ks[i] for the shorter of src and ks, and
// returns the number of bytes written.
func subtleXOR(dst, src, ks []byte) int {
	n := min(len(src), len(ks))
	for i := 0; i < n; i++ {
		dst[i] = src[i] ^ ks[i]
	}
	return n
}

// Block writes the keystream block for key, nonce and counter into out
// (RFC 8439 §2.3).
func Block(out *[BlockSize]byte, key *[KeySize]byte, nonce *[NonceSize]byte, counter uint32) {
	c, _ := New(key[:], nonce[:])
	c.counter = counter
	c.block(out)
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
