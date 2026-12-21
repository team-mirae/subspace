// SPDX-License-Identifier: BSD-2-Clause

// Package reference holds plain implementations of ChaCha20, Poly1305 and
// ChaCha20-Poly1305 (RFC 8439): one block at a time, in the order in which
// the RFC writes it, with the arithmetic and the rules on the block counter
// that subspace shipped until v0.5.18. The tests of chacha20, poly1305 and
// chacha20poly1305 compare the faster code with it, on inputs that no
// published vector covers.
//
// Only tests import it (scripts/check.sh): no binary contains it. It is
// kept simple on purpose: it doesn't erase keys, it compares tags in
// variable time, and it is not to be made faster.
package reference

import (
	"encoding/binary"
	"math/bits"
)

// Cipher is a ChaCha20 keystream at a position.
type Cipher struct {
	key     [8]uint32
	nonce   [3]uint32
	counter uint32
	done    bool // the block with counter 2^32-1 has been used
	buf     [64]byte
	left    int // bytes at the end of buf not used yet
}

// NewCipher returns the keystream of key and nonce from block 0.
func NewCipher(key *[32]byte, nonce *[12]byte) *Cipher {
	c := &Cipher{}
	for i := range c.key {
		c.key[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	for i := range c.nonce {
		c.nonce[i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	return c
}

// SetCounter moves forward to the start of block n. It panics on a move
// back into keystream already used.
func (c *Cipher) SetCounter(n uint32) {
	if c.done || n < c.counter {
		panic("reference: SetCounter would repeat keystream")
	}
	c.counter = n
	c.left = 0
}

func quarterRound(x *[16]uint32, a, b, c, d int) {
	x[a] += x[b]
	x[d] = bits.RotateLeft32(x[d]^x[a], 16)
	x[c] += x[d]
	x[b] = bits.RotateLeft32(x[b]^x[c], 12)
	x[a] += x[b]
	x[d] = bits.RotateLeft32(x[d]^x[a], 8)
	x[c] += x[d]
	x[b] = bits.RotateLeft32(x[b]^x[c], 7)
}

// next computes the block at the counter into buf and advances.
func (c *Cipher) next() {
	if c.done {
		panic("reference: block counter exhausted")
	}
	s := [16]uint32{
		0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
		c.key[0], c.key[1], c.key[2], c.key[3],
		c.key[4], c.key[5], c.key[6], c.key[7],
		c.counter, c.nonce[0], c.nonce[1], c.nonce[2],
	}
	x := s
	for range 10 {
		quarterRound(&x, 0, 4, 8, 12)
		quarterRound(&x, 1, 5, 9, 13)
		quarterRound(&x, 2, 6, 10, 14)
		quarterRound(&x, 3, 7, 11, 15)
		quarterRound(&x, 0, 5, 10, 15)
		quarterRound(&x, 1, 6, 11, 12)
		quarterRound(&x, 2, 7, 8, 13)
		quarterRound(&x, 3, 4, 9, 14)
	}
	for i := range x {
		binary.LittleEndian.PutUint32(c.buf[4*i:], x[i]+s[i])
	}
	c.left = len(c.buf)
	c.counter++
	c.done = c.counter == 0
}

// XORKeyStream writes src xor the keystream to dst. It panics past the last
// block.
func (c *Cipher) XORKeyStream(dst, src []byte) {
	for i := range src {
		if c.left == 0 {
			c.next()
		}
		dst[i] = src[i] ^ c.buf[len(c.buf)-c.left]
		c.left--
	}
}
