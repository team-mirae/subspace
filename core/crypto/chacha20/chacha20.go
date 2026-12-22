// SPDX-License-Identifier: BSD-2-Clause

// Package chacha20 implements the ChaCha20 stream cipher with a 96-bit nonce
// and 32-bit block counter as specified in RFC 8439, and the HChaCha20 key
// derivation used by XChaCha20.
//
// ChaCha20 on its own provides no authentication; use it only to build
// authenticated constructions such as chacha20poly1305.
//
// On arm64 and amd64, xorWide computes several blocks at once in assembly
// (wide_arm64.s, wide_amd64.s) with instructions that every such CPU has.
// The Go code here computes the blocks left over, and all blocks on other
// architectures or with the build tag purego. Neither has a branch or a
// memory address that depends on the key or on data.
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
// to in and writes the result to x, which may be in itself.
func rounds(x, in *[16]uint32) {
	x0, x1, x2, x3 := in[0], in[1], in[2], in[3]
	x4, x5, x6, x7 := in[4], in[5], in[6], in[7]
	x8, x9, x10, x11 := in[8], in[9], in[10], in[11]
	x12, x13, x14, x15 := in[12], in[13], in[14], in[15]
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

// wideSize is how many bytes xorWide handles in one call.
const wideSize = wideBlocks * BlockSize

// Cipher is a ChaCha20 keystream positioned at a block counter and an offset
// within the current block. It is not safe for concurrent use. The zero
// value has no key and panics when used: make one with New, or with Init on
// a value the caller holds (on its stack, for a state that never reaches
// the heap).
type Cipher struct {
	// state is the input of the block function (RFC 8439 §2.3): constants,
	// key, block counter and nonce. Word 12, the counter, is set from
	// counter before each use.
	state [16]uint32
	// counter is the next block to compute, and 2^32 once there is none
	// left: any further keystream would repeat, so XORKeyStream panics.
	counter uint64
	// ready is set by New and Init. Without it a zero Cipher would run on
	// the all-zero key.
	ready bool

	// buf ends with the left bytes of keystream that were computed but not
	// used yet, those of the blocks just before counter. All before them
	// is zero: keystream is overwritten as it is used.
	buf  [wideSize]byte
	left int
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
	if c.ready { // or else it is all zero already
		c.Wipe()
	}
	c.state[0], c.state[1], c.state[2], c.state[3] = c0, c1, c2, c3
	for i := range 8 {
		c.state[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	for i := range 3 {
		c.state[13+i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	c.ready = true
}

// InitAEAD is Init for a message of size bytes that is authenticated with
// Poly1305 (RFC 8439 §2.8): it writes the one-time key, which is the first
// half of block 0 (§2.6), to polyKey and leaves c at the start of block 1.
// size only decides how much keystream is computed at once; a wrong one
// costs time, not correctness.
func (c *Cipher) InitAEAD(polyKey *[32]byte, key *[KeySize]byte, nonce *[NonceSize]byte, size int) {
	c.Init(key, nonce)
	c.fill(BlockSize + size)
	block := c.buf[wideSize-c.left:][:BlockSize]
	copy(polyKey[:], block)
	clear(block)
	c.left -= BlockSize
}

// Wipe overwrites the key and any buffered keystream. c is unusable until
// the next Init.
func (c *Cipher) Wipe() { *c = Cipher{} }

// SetCounter repositions the keystream at the start of block counter n,
// discarding any buffered keystream. It only moves forward: a counter
// before the block already reached would produce the same keystream twice,
// and SetCounter panics instead.
func (c *Cipher) SetCounter(n uint32) {
	// Whole blocks still in buf were computed but never given out.
	if uint64(n) < c.counter-uint64(c.left/BlockSize) {
		panic("chacha20: SetCounter would repeat keystream")
	}
	c.counter = uint64(n)
	clear(c.buf[wideSize-c.left:])
	c.left = 0
}

// canWide reports whether the next wideBlocks blocks can be computed in one
// call: the counter doesn't wrap within them.
func (c *Cipher) canWide() bool { return c.counter+wideBlocks <= 1<<32 }

// xorWide XORs the next wideBlocks blocks onto src into dst.
func (c *Cipher) xorWide(dst, src *[wideSize]byte) {
	c.state[12] = uint32(c.counter)
	xorWide(dst, src, &c.state)
	c.counter += wideBlocks
}

// xorBlocks XORs the next len(src)/BlockSize whole blocks onto src into dst.
func (c *Cipher) xorBlocks(dst, src []byte) {
	for len(src) >= BlockSize {
		c.state[12] = uint32(c.counter)
		xorBlock((*[BlockSize]byte)(dst), (*[BlockSize]byte)(src), &c.state)
		c.counter++
		dst, src = dst[BlockSize:], src[BlockSize:]
	}
}

// fill computes keystream into buf, which must have none left: wideBlocks
// blocks if that pays for the want bytes about to be used, otherwise one.
// The caller has checked that there is a block left.
func (c *Cipher) fill(want int) {
	b := c.buf[wideSize-BlockSize:]
	if want > wideMin && c.canWide() {
		b = c.buf[:]
		c.xorWide((*[wideSize]byte)(b), (*[wideSize]byte)(b)) // onto zeros
	} else {
		c.xorBlocks(b, b)
	}
	c.left = len(b)
}

// drain XORs buffered keystream onto as much of src as there is of it, and
// returns that length.
func (c *Cipher) drain(dst, src []byte) int {
	ks := c.buf[wideSize-c.left:]
	n := subtle.XORBytes(dst, src, ks)
	clear(ks[:n])
	c.left -= n
	return n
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
	if n := len(src) - c.left; n > 0 && (uint64(n)+BlockSize-1)/BlockSize > 1<<32-c.counter {
		panic("chacha20: block counter exhausted")
	}
	if c.left > 0 {
		n := c.drain(dst, src)
		dst, src = dst[n:], src[n:]
	}
	for len(src) >= wideSize && c.canWide() {
		c.xorWide((*[wideSize]byte)(dst), (*[wideSize]byte)(src))
		dst, src = dst[wideSize:], src[wideSize:]
	}
	if len(src) <= wideMin || !c.canWide() {
		n := len(src) &^ (BlockSize - 1)
		c.xorBlocks(dst[:n], src[:n])
		dst, src = dst[n:], src[n:]
	}
	if len(src) > 0 {
		c.fill(len(src))
		c.drain(dst, src)
	}
}

// xorBlock XORs one keystream block, computed from state, onto src into dst
// (RFC 8439 §2.3 and §2.4).
func xorBlock(dst, src *[BlockSize]byte, state *[16]uint32) {
	var x [16]uint32 // no copy of state: that would leave the key in vector registers
	rounds(&x, state)
	// Two words at a time: the keystream is never in memory on its own.
	for i := 0; i < 16; i += 2 {
		ks := uint64(x[i]+state[i]) | uint64(x[i+1]+state[i+1])<<32
		binary.LittleEndian.PutUint64(dst[4*i:], binary.LittleEndian.Uint64(src[4*i:])^ks)
	}
	clear(x[:]) // with the keystream, it gives the key
}

// Block writes the keystream block for key, nonce and counter into out
// (RFC 8439 §2.3).
func Block(out *[BlockSize]byte, key *[KeySize]byte, nonce *[NonceSize]byte, counter uint32) {
	var c Cipher
	c.Init(key, nonce)
	c.counter = uint64(counter)
	clear(out[:])
	c.xorBlocks(out[:], out[:])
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
	rounds(&x, &x)
	var out [KeySize]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint32(out[4*i:], x[i])
		binary.LittleEndian.PutUint32(out[16+4*i:], x[12+i])
	}
	clear(x[:]) // the rounds can be undone: all of x gives the key
	return out
}
