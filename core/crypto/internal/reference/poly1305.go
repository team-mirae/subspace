// SPDX-License-Identifier: BSD-2-Clause

package reference

import (
	"encoding/binary"
	"math/bits"
)

// MAC computes a Poly1305 tag, one block at a time.
type MAC struct {
	h0, h1, h2 uint64
	r0, r1     uint64
	s0, s1     uint64
	buf        [16]byte
	n          int
}

// NewMAC returns a MAC for a one-time key.
func NewMAC(key *[32]byte) *MAC {
	return &MAC{
		r0: binary.LittleEndian.Uint64(key[0:8]) & 0x0FFFFFFC0FFFFFFF,
		r1: binary.LittleEndian.Uint64(key[8:16]) & 0x0FFFFFFC0FFFFFFC,
		s0: binary.LittleEndian.Uint64(key[16:24]),
		s1: binary.LittleEndian.Uint64(key[24:32]),
	}
}

// Write absorbs p.
func (m *MAC) Write(p []byte) {
	for len(p) > 0 {
		k := copy(m.buf[m.n:], p)
		m.n += k
		p = p[k:]
		if m.n == len(m.buf) {
			m.block(1)
			m.n = 0
		}
	}
}

// block absorbs buf, with the 2^128 bit set to hibit.
func (m *MAC) block(hibit uint64) {
	var c uint64
	h0, h1, h2 := m.h0, m.h1, m.h2
	h0, c = bits.Add64(h0, binary.LittleEndian.Uint64(m.buf[0:8]), 0)
	h1, c = bits.Add64(h1, binary.LittleEndian.Uint64(m.buf[8:16]), c)
	h2 += c + hibit

	h0r0hi, h0r0lo := bits.Mul64(h0, m.r0)
	h1r0hi, h1r0lo := bits.Mul64(h1, m.r0)
	h0r1hi, h0r1lo := bits.Mul64(h0, m.r1)
	h1r1hi, h1r1lo := bits.Mul64(h1, m.r1)
	m1lo, c := bits.Add64(h1r0lo, h0r1lo, 0)
	m1hi, _ := bits.Add64(h1r0hi, h0r1hi, c)
	m2lo, c := bits.Add64(h1r1lo, h2*m.r0, 0)
	m2hi, _ := bits.Add64(h1r1hi, 0, c)
	t0 := h0r0lo
	t1, c := bits.Add64(m1lo, h0r0hi, 0)
	t2, c := bits.Add64(m2lo, m1hi, c)
	t3, _ := bits.Add64(h2*m.r1, m2hi, c)

	h0, c = bits.Add64(t0, t2&^3, 0)
	h1, c = bits.Add64(t1, t3, c)
	h2 = (t2 & 3) + c
	h0, c = bits.Add64(h0, t2>>2|t3<<62, 0)
	h1, c = bits.Add64(h1, t3>>2, c)
	h2 += c
	m.h0, m.h1, m.h2 = h0, h1, h2
}

// Sum returns the tag. m must not be used afterwards.
func (m *MAC) Sum() (tag [16]byte) {
	if m.n > 0 {
		clear(m.buf[m.n:])
		m.buf[m.n] = 1
		m.block(0)
	}
	h0, h1, h2 := m.h0, m.h1, m.h2
	g0, c := bits.Add64(h0, 5, 0)
	g1, c := bits.Add64(h1, 0, c)
	mask := 0 - ((h2 + c) >> 2)
	h0 = h0&^mask | g0&mask
	h1 = h1&^mask | g1&mask
	h0, c = bits.Add64(h0, m.s0, 0)
	h1, _ = bits.Add64(h1, m.s1, c)
	binary.LittleEndian.PutUint64(tag[0:8], h0)
	binary.LittleEndian.PutUint64(tag[8:16], h1)
	return tag
}
