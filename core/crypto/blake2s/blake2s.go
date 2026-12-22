// SPDX-License-Identifier: BSD-2-Clause

// Package blake2s implements the BLAKE2s hash function (RFC 7693), unkeyed
// and keyed, with digest sizes from 1 to 32 bytes.
//
// WireGuard uses unkeyed BLAKE2s-256 as HASH (and inside HMAC for its KDF),
// and keyed BLAKE2s-128 as MAC for the mac1 and mac2 fields.
package blake2s

import (
	"encoding/binary"
	"errors"
	"hash"
	"math/bits"
)

const (
	// BlockSize is the BLAKE2s block size in bytes.
	BlockSize = 64
	// Size is the BLAKE2s-256 digest size in bytes.
	Size = 32
	// Size128 is the BLAKE2s-128 digest size in bytes.
	Size128 = 16
	// MaxKeySize is the largest key BLAKE2s accepts, in bytes.
	MaxKeySize = 32
)

var iv = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

// sigma is the message word schedule, copied from RFC 7693 §2.7 (the table,
// not from memory); BLAKE2s uses 10 rounds.
var sigma = [10][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}

// Digest is a BLAKE2s hash state. It implements hash.Hash.
type Digest struct {
	h      [8]uint32
	t      uint64 // bytes compressed so far
	buf    [BlockSize]byte
	n      int // bytes buffered in buf; a full block is kept until more data arrives
	size   int
	key    [MaxKeySize]byte
	keyLen int
}

var _ hash.Hash = (*Digest)(nil)

// New returns a BLAKE2s digest producing size bytes (1..32), keyed with key
// (0..32 bytes; empty means unkeyed).
func New(size int, key []byte) (*Digest, error) {
	d := &Digest{}
	if err := d.Init(size, key); err != nil {
		return nil, err
	}
	return d, nil
}

// Init makes d a fresh digest producing size bytes, keyed with key, like
// New but in place: a Digest the caller holds on its stack never reaches
// the heap, which callers hashing secrets want (see Wipe).
func (d *Digest) Init(size int, key []byte) error {
	if size < 1 || size > Size {
		return errors.New("blake2s: digest size must be 1..32 bytes")
	}
	if len(key) > MaxKeySize {
		return errors.New("blake2s: key longer than 32 bytes")
	}
	*d = Digest{size: size, keyLen: len(key)}
	copy(d.key[:], key)
	d.Reset()
	return nil
}

// Wipe overwrites the state, the buffered input and the key. d is unusable
// until the next Init.
func (d *Digest) Wipe() { *d = Digest{} }

// New256 returns a BLAKE2s-256 digest, keyed if key is non-empty.
func New256(key []byte) (*Digest, error) { return New(Size, key) }

// New128 returns a BLAKE2s-128 digest, keyed if key is non-empty.
func New128(key []byte) (*Digest, error) { return New(Size128, key) }

// Sum256 returns the unkeyed BLAKE2s-256 digest of data.
func Sum256(data []byte) [Size]byte {
	d, _ := New(Size, nil)
	d.Write(data)
	var out [Size]byte
	d.checkSum(&out)
	return out
}

// Reset restores the initial state, including the key block for keyed
// digests.
func (d *Digest) Reset() {
	d.h = iv
	// Parameter block word 0: digest length, key length, fanout 1, depth 1.
	d.h[0] ^= 0x01010000 ^ uint32(d.keyLen)<<8 ^ uint32(d.size)
	d.t = 0
	d.n = 0
	clear(d.buf[:])
	if d.keyLen > 0 {
		// The key, zero-padded to a full block, is the first message block.
		copy(d.buf[:], d.key[:d.keyLen])
		d.n = BlockSize
	}
}

// Size returns the digest size in bytes.
func (d *Digest) Size() int { return d.size }

// BlockSize returns the block size in bytes.
func (d *Digest) BlockSize() int { return BlockSize }

// Write absorbs p. It never returns an error.
func (d *Digest) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		// The last block must be compressed with the final flag, so a full
		// buffer is only compressed once we know more data follows.
		if d.n == BlockSize {
			d.t += BlockSize
			d.compress(d.buf[:], false)
			d.n = 0
		}
		k := copy(d.buf[d.n:], p)
		d.n += k
		p = p[k:]
	}
	return n, nil
}

// Sum appends the digest to b without changing the state. It keeps no copy
// of the digest, which may be a key (HMAC, WireGuard's KDF).
func (d *Digest) Sum(b []byte) []byte {
	var out [Size]byte
	dd := *d
	dd.checkSum(&out)
	dd.Wipe() // the copy held the key and everything hashed so far
	b = append(b, out[:d.size]...)
	clear(out[:])
	return b
}

// checkSum ends the hash and writes all of its state to out; the digest is
// the first d.size bytes of it.
func (d *Digest) checkSum(out *[Size]byte) {
	d.t += uint64(d.n)
	clear(d.buf[d.n:])
	d.compress(d.buf[:], true)
	for i := range d.h { // not its values: that ranges over a copy
		binary.LittleEndian.PutUint32(out[4*i:], d.h[i])
	}
}

// compress is the BLAKE2s compression function F (RFC 7693 §3.2).
func (d *Digest) compress(block []byte, final bool) {
	var m [16]uint32
	for i := range m {
		m[i] = binary.LittleEndian.Uint32(block[4*i:])
	}
	// The working vector is in variables, not in an array, so that it stays
	// in registers.
	v0, v1, v2, v3 := d.h[0], d.h[1], d.h[2], d.h[3]
	v4, v5, v6, v7 := d.h[4], d.h[5], d.h[6], d.h[7]
	v8, v9, v10, v11 := iv[0], iv[1], iv[2], iv[3]
	v12, v13, v14, v15 := iv[4]^uint32(d.t), iv[5]^uint32(d.t>>32), iv[6], iv[7]
	if final {
		v14 = ^v14
	}
	for r := range sigma {
		// Every index in sigma is below 16; the mask tells the compiler.
		s := &sigma[r]
		v0, v4, v8, v12 = g(v0, v4, v8, v12, m[s[0]&15], m[s[1]&15])
		v1, v5, v9, v13 = g(v1, v5, v9, v13, m[s[2]&15], m[s[3]&15])
		v2, v6, v10, v14 = g(v2, v6, v10, v14, m[s[4]&15], m[s[5]&15])
		v3, v7, v11, v15 = g(v3, v7, v11, v15, m[s[6]&15], m[s[7]&15])
		v0, v5, v10, v15 = g(v0, v5, v10, v15, m[s[8]&15], m[s[9]&15])
		v1, v6, v11, v12 = g(v1, v6, v11, v12, m[s[10]&15], m[s[11]&15])
		v2, v7, v8, v13 = g(v2, v7, v8, v13, m[s[12]&15], m[s[13]&15])
		v3, v4, v9, v14 = g(v3, v4, v9, v14, m[s[14]&15], m[s[15]&15])
	}
	d.h[0] ^= v0 ^ v8
	d.h[1] ^= v1 ^ v9
	d.h[2] ^= v2 ^ v10
	d.h[3] ^= v3 ^ v11
	d.h[4] ^= v4 ^ v12
	d.h[5] ^= v5 ^ v13
	d.h[6] ^= v6 ^ v14
	d.h[7] ^= v7 ^ v15
	clear(m[:]) // a key block, or what an HMAC or a KDF hashes
}

// g is the BLAKE2s mixing function G with rotations 16, 12, 8, 7.
func g(a, b, c, d, x, y uint32) (uint32, uint32, uint32, uint32) {
	a += b + x
	d = bits.RotateLeft32(d^a, -16)
	c += d
	b = bits.RotateLeft32(b^c, -12)
	a += b + y
	d = bits.RotateLeft32(d^a, -8)
	c += d
	b = bits.RotateLeft32(b^c, -7)
	return a, b, c, d
}
