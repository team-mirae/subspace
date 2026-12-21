// SPDX-License-Identifier: BSD-2-Clause

// Package poly1305 implements the Poly1305 one-time authenticator
// (RFC 8439 §2.5).
//
// A key must authenticate only one message. Reusing a key lets an attacker
// forge tags; the chacha20poly1305 package derives a fresh key per message.
//
// The implementation keeps the accumulator in three 64-bit limbs, multiplies
// with math/bits.Mul64 and has no secret-dependent branches or table lookups.
package poly1305

import (
	"crypto/subtle"
	"encoding/binary"
	"math/bits"
)

const (
	// KeySize is the size of a one-time key (r || s) in bytes.
	KeySize = 32
	// TagSize is the size of an authenticator tag in bytes.
	TagSize = 16
	// blockSize is the number of message bytes absorbed per block.
	blockSize = 16
)

// Clamping masks for r (RFC 8439 §2.5): clear the top four bits of bytes
// 3, 7, 11, 15 and the bottom two bits of bytes 4, 8, 12.
const (
	rMask0 = 0x0FFFFFFC0FFFFFFF
	rMask1 = 0x0FFFFFFC0FFFFFFC
)

// MAC computes a Poly1305 tag incrementally. The zero value is not usable;
// create one with New. It is not safe for concurrent use.
type MAC struct {
	h0, h1, h2 uint64 // accumulator, partially reduced mod 2^130-5
	r0, r1     uint64 // clamped r
	s0, s1     uint64 // s

	buf [blockSize]byte
	n   int // bytes buffered in buf
	// keyed is set by New and cleared by Sum, which erases the key. A MAC
	// without its key would give the all-zero tag for every message, so
	// Write and Sum panic instead.
	keyed bool
}

const unkeyed = "poly1305: MAC used after Sum, or not made with New"

// New returns a MAC keyed with a 32-byte one-time key.
func New(key *[KeySize]byte) *MAC {
	return &MAC{
		r0:    binary.LittleEndian.Uint64(key[0:8]) & rMask0,
		r1:    binary.LittleEndian.Uint64(key[8:16]) & rMask1,
		s0:    binary.LittleEndian.Uint64(key[16:24]),
		s1:    binary.LittleEndian.Uint64(key[24:32]),
		keyed: true,
	}
}

// Write absorbs p. It never returns an error. It panics after Sum.
func (m *MAC) Write(p []byte) (int, error) {
	if !m.keyed {
		panic(unkeyed)
	}
	n := len(p)
	if m.n > 0 {
		k := copy(m.buf[m.n:], p)
		m.n += k
		p = p[k:]
		if m.n < blockSize {
			return n, nil
		}
		m.blocks(m.buf[:], 1)
		m.n = 0
	}
	if whole := len(p) &^ (blockSize - 1); whole > 0 {
		m.blocks(p[:whole], 1)
		p = p[whole:]
	}
	if len(p) > 0 {
		m.n = copy(m.buf[:], p)
	}
	return n, nil
}

// blocks absorbs the 16-byte blocks of p, each with the 2^128 bit set to
// hibit: it adds the block to the accumulator and multiplies by r, reducing
// mod 2^130-5. The accumulator stays in registers from one block to the
// next.
func (m *MAC) blocks(p []byte, hibit uint64) {
	h0, h1, h2 := m.h0, m.h1, m.h2
	r0, r1 := m.r0, m.r1
	for len(p) >= blockSize {
		var c uint64
		h0, c = bits.Add64(h0, binary.LittleEndian.Uint64(p[0:8]), 0)
		h1, c = bits.Add64(h1, binary.LittleEndian.Uint64(p[8:16]), c)
		h2 += c + hibit

		// h * r. h2 is at most 7 and r0, r1 are below 2^60, so h2*r0 and
		// h2*r1 fit in 64 bits, and each sum below fits in 128 bits.
		h0r0hi, h0r0lo := bits.Mul64(h0, r0)
		h1r0hi, h1r0lo := bits.Mul64(h1, r0)
		h0r1hi, h0r1lo := bits.Mul64(h0, r1)
		h1r1hi, h1r1lo := bits.Mul64(h1, r1)
		h2r0 := h2 * r0
		h2r1 := h2 * r1

		// m1 = h1*r0 + h0*r1, m2 = h1*r1 + h2*r0 (128-bit each).
		m1lo, c := bits.Add64(h1r0lo, h0r1lo, 0)
		m1hi, _ := bits.Add64(h1r0hi, h0r1hi, c)
		m2lo, c := bits.Add64(h1r1lo, h2r0, 0)
		m2hi, _ := bits.Add64(h1r1hi, 0, c)

		// t = t3:t2:t1:t0 is the full product.
		t0 := h0r0lo
		t1, c := bits.Add64(m1lo, h0r0hi, 0)
		t2, c := bits.Add64(m2lo, m1hi, c)
		t3, _ := bits.Add64(h2r1, m2hi, c)

		// Reduce: t = lo + hi*2^130 with lo = t mod 2^130, and 2^130 = 5
		// mod p, so t = lo + 4*hi + hi. 4*hi is (t3:t2) with the low two
		// bits cleared.
		h0, c = bits.Add64(t0, t2&^3, 0)
		h1, c = bits.Add64(t1, t3, c)
		h2 = (t2 & 3) + c
		h0, c = bits.Add64(h0, t2>>2|t3<<62, 0)
		h1, c = bits.Add64(h1, t3>>2, c)
		h2 += c

		p = p[blockSize:]
	}
	m.h0, m.h1, m.h2 = h0, h1, h2
}

// Sum writes the tag to out and erases the key: a one-time key must not
// authenticate a second message. Using the MAC afterwards panics.
func (m *MAC) Sum(out *[TagSize]byte) {
	if !m.keyed {
		panic(unkeyed)
	}
	if m.n > 0 {
		// Final partial block: append 0x01, pad with zeros, no 2^128 bit.
		var b [blockSize]byte
		copy(b[:], m.buf[:m.n])
		b[m.n] = 1
		m.blocks(b[:], 0)
	}

	// Fully reduce: h < 2p here, so subtract p once if h >= p. Compute
	// g = h + 5 - 2^130; h >= p exactly when bit 130 of h + 5 is set.
	h0, h1, h2 := m.h0, m.h1, m.h2
	g0, c := bits.Add64(h0, 5, 0)
	g1, c := bits.Add64(h1, 0, c)
	g2 := h2 + c
	mask := 0 - (g2 >> 2) // all ones if h >= p
	h0 = h0&^mask | g0&mask
	h1 = h1&^mask | g1&mask

	// tag = (h + s) mod 2^128
	h0, c = bits.Add64(h0, m.s0, 0)
	h1, _ = bits.Add64(h1, m.s1, c)
	binary.LittleEndian.PutUint64(out[0:8], h0)
	binary.LittleEndian.PutUint64(out[8:16], h1)

	*m = MAC{} // wipe key and state
}

// Sum computes the tag of msg under key in one call.
func Sum(out *[TagSize]byte, msg []byte, key *[KeySize]byte) {
	m := New(key)
	m.Write(msg)
	m.Sum(out)
}

// Verify reports, in constant time, whether tag is the tag of msg under key.
func Verify(tag *[TagSize]byte, msg []byte, key *[KeySize]byte) bool {
	var want [TagSize]byte
	Sum(&want, msg, key)
	return subtle.ConstantTimeCompare(tag[:], want[:]) == 1
}
