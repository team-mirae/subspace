// SPDX-License-Identifier: BSD-2-Clause

package chacha20

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"

	"github.com/team-mirae/subspace/core/crypto/internal/reference"
)

// testInput returns a key, a nonce and n bytes of message that depend on
// seed only.
func testInput(seed uint64, n int) (key [KeySize]byte, nonce [NonceSize]byte, msg []byte) {
	r := rand.NewChaCha8([32]byte{byte(seed), byte(seed >> 8), 1})
	r.Read(key[:])
	r.Read(nonce[:])
	msg = make([]byte, n)
	r.Read(msg)
	return key, nonce, msg
}

// xorWide computes what the block function computes for wideBlocks counters
// in a row, wherever its buffers lie, in place or not, and writes nothing
// around them.
func TestXorWide(t *testing.T) {
	const canary = 0xa5
	for seed := range uint64(64) {
		key, nonce, msg := testInput(seed, wideSize)
		counter := uint32(seed) * 0x04104107 // up to about 2^32
		switch seed {
		case 0:
			key, nonce, msg, counter = [KeySize]byte{}, [NonceSize]byte{}, make([]byte, wideSize), 0
		case 1:
			key, nonce = [KeySize]byte(bytes.Repeat([]byte{0xff}, KeySize)), [NonceSize]byte(bytes.Repeat([]byte{0xff}, NonceSize))
		case 2:
			counter = 1<<32 - wideBlocks // the last ones there are
		}
		var c Cipher
		c.Init(&key, &nonce)
		c.state[12] = counter
		state := c.state
		want := make([]byte, wideSize)
		ref := reference.NewCipher(&key, &nonce)
		ref.SetCounter(counter)
		ref.XORKeyStream(want, msg)

		off := int(seed % 17)
		buf := bytes.Repeat([]byte{canary}, wideSize+64)
		xorWide((*[wideSize]byte)(buf[off:]), (*[wideSize]byte)(msg), &c.state)
		if !bytes.Equal(buf[off:off+wideSize], want) {
			t.Fatalf("seed %d: got\n%x\nwant\n%x", seed, buf[off:off+wideSize], want)
		}
		for i, b := range buf {
			if (i < off || i >= off+wideSize) && b != canary {
				t.Fatalf("seed %d: byte %d outside the output was written", seed, i-off)
			}
		}
		copy(buf[off:], msg)
		xorWide((*[wideSize]byte)(buf[off:]), (*[wideSize]byte)(buf[off:]), &c.state)
		if !bytes.Equal(buf[off:off+wideSize], want) {
			t.Fatalf("seed %d: in place: wrong output", seed)
		}
		if c.state != state {
			t.Fatalf("seed %d: the input state was changed", seed)
		}
	}
}

// Every length around the sizes at which XORKeyStream changes its way of
// working gives the reference's output, in place and into another buffer,
// and no byte after the output is touched.
func TestLengthsMatchReference(t *testing.T) {
	for n := range 3*wideSize + 2*BlockSize + 2 {
		key, nonce, msg := testInput(uint64(n), n)
		want := make([]byte, n)
		reference.NewCipher(&key, &nonce).XORKeyStream(want, msg)

		var c Cipher
		c.Init(&key, &nonce)
		got := make([]byte, n+1)
		got[n] = 0x5a
		c.XORKeyStream(got[:n], msg)
		if !bytes.Equal(got[:n], want) || got[n] != 0x5a {
			t.Fatalf("length %d: differs from the reference", n)
		}
		c.Init(&key, &nonce)
		c.XORKeyStream(msg, msg)
		if !bytes.Equal(msg, want) {
			t.Fatalf("length %d in place: differs from the reference", n)
		}
	}
}

// At the end of the counter space, every block there is can be used, and
// one byte more panics before anything is written.
func TestLastBlocks(t *testing.T) {
	for blocks := 1; blocks <= 2*wideBlocks+2; blocks++ {
		n := blocks * BlockSize
		key, nonce, msg := testInput(uint64(blocks), n+1)
		counter := -uint32(blocks)
		want := make([]byte, n)
		ref := reference.NewCipher(&key, &nonce)
		ref.SetCounter(counter)
		ref.XORKeyStream(want, msg[:n])

		for _, first := range []int{0, 1, BlockSize, n - 1} { // buffered keystream or none
			var c Cipher
			c.Init(&key, &nonce)
			c.SetCounter(counter)
			got := make([]byte, n)
			c.XORKeyStream(got[:first], msg[:first])
			c.XORKeyStream(got[first:], msg[first:n])
			if !bytes.Equal(got, want) {
				t.Fatalf("last %d blocks, %d bytes first: differs from the reference", blocks, first)
			}
			mustPanic(t, "a byte after the last block", func() { c.XORKeyStream(got[:1], msg[:1]) })
			mustPanic(t, "SetCounter after the last block", func() { c.SetCounter(1<<32 - 1) })
		}

		for _, first := range []int{0, 1, n - 1} {
			var c Cipher
			c.Init(&key, &nonce)
			c.SetCounter(counter)
			got := make([]byte, n+1)
			c.XORKeyStream(got[:first], msg[:first])
			mustPanic(t, "a message one byte too long", func() { c.XORKeyStream(got[first:], msg[first:]) })
			if !bytes.Equal(got[first:], make([]byte, n+1-first)) {
				t.Fatalf("last %d blocks, %d bytes first: output was written before the panic", blocks, first)
			}
		}
	}
}

// InitAEAD gives the Poly1305 key of RFC 8439 §2.6 and the keystream from
// block 1, whatever size it is told.
func TestInitAEAD(t *testing.T) {
	const n = 2*wideSize + 100
	key, nonce, msg := testInput(7, n)
	ref := reference.NewCipher(&key, &nonce)
	var block [BlockSize]byte
	ref.XORKeyStream(block[:], block[:])
	want := make([]byte, n)
	ref.XORKeyStream(want, msg)
	for _, size := range []int{0, 1, 63, 64, 65, 127, 128, 129, 192, 193, wideSize, n, 1 << 30} {
		var c Cipher
		var polyKey [32]byte
		c.InitAEAD(&polyKey, &key, &nonce, size)
		if !bytes.Equal(polyKey[:], block[:32]) {
			t.Fatalf("size %d: wrong Poly1305 key", size)
		}
		mustPanic(t, "SetCounter to the block of the Poly1305 key", func() { c.SetCounter(0) })
		got := make([]byte, n)
		c.XORKeyStream(got, msg)
		if !bytes.Equal(got, want) {
			t.Fatalf("size %d: wrong keystream after the Poly1305 key", size)
		}
	}
}

// Keystream that was used is no longer in the Cipher, and Wipe leaves
// nothing at all.
func TestKeystreamIsOverwritten(t *testing.T) {
	key, nonce, _ := testInput(9, 0)
	var c Cipher
	var polyKey [32]byte
	used := func(when string) {
		t.Helper()
		for i, b := range c.buf[:wideSize-c.left] {
			if b != 0 {
				t.Fatalf("%s: byte %d of used keystream is still there", when, i)
			}
		}
	}
	c.InitAEAD(&polyKey, &key, &nonce, 1280)
	used("after InitAEAD")
	buf := make([]byte, 1280)
	for _, n := range []int{1, 60, 3, 200, 1000} {
		c.XORKeyStream(buf[:n], buf[:n])
		used("after XORKeyStream")
	}
	c.XORKeyStream(buf[:1], buf[:1])
	c.SetCounter(1000)
	used("after SetCounter")
	c.XORKeyStream(buf[:1], buf[:1])
	c.Wipe()
	if c != (Cipher{}) {
		t.Fatal("Wipe left something behind")
	}
}

// Blocks computed ahead of use don't move the position: SetCounter still goes
// to any block from the first unused one on, and no further back.
func TestSetCounterWithKeystreamAhead(t *testing.T) {
	key, nonce, msg := testInput(11, 2*wideSize)
	for n := 1; n <= wideSize; n += 21 {
		reached := (n + BlockSize - 1) / BlockSize // the first block of which nothing was used
		for to := reached; to <= reached+wideBlocks; to++ {
			var c Cipher
			c.Init(&key, &nonce)
			ref := reference.NewCipher(&key, &nonce)
			got, want := make([]byte, len(msg)), make([]byte, len(msg))
			c.XORKeyStream(got[:n], msg[:n])
			mustPanic(t, "SetCounter into a block already used", func() { c.SetCounter(uint32(reached - 1)) })
			c.SetCounter(uint32(to))
			ref.SetCounter(uint32(to))
			c.XORKeyStream(got, msg)
			ref.XORKeyStream(want, msg)
			if !bytes.Equal(got, want) {
				t.Fatalf("%d bytes, then block %d: differs from the reference", n, to)
			}
		}
	}
}

// FuzzCipherMatchesReference runs the same calls on a Cipher and on the
// reference: message pieces of any length and moves of the counter, from any
// block. They give the same output, and panic at the same call.
func FuzzCipherMatchesReference(f *testing.F) {
	f.Add(uint64(1), uint32(0), []byte{0xff, 0x04, 0x10, 0x00, 0xff, 0x07})
	f.Add(uint64(2), uint32(1<<32-20), []byte{0x40, 0x00, 0x00, 0x02, 0xff, 0x04, 0x01, 0x00, 0x00, 0x03})
	f.Add(uint64(3), uint32(5), []byte{0x41, 0x00, 0x03, 0x80, 0x00, 0x05, 0x00, 0x80, 0xc1, 0x00})
	f.Fuzz(func(t *testing.T, seed uint64, counter uint32, ops []byte) {
		key, nonce, msg := testInput(seed, 0x800)
		var c Cipher
		c.Init(&key, &nonce)
		ref := reference.NewCipher(&key, &nonce)
		c.SetCounter(counter)
		ref.SetCounter(counter)
		at := counter
		panics := func(f func()) (p bool) {
			defer func() { p = recover() != nil }()
			f()
			return
		}
		for ; len(ops) >= 2 && len(ops) < 200; ops = ops[2:] {
			op := binary.LittleEndian.Uint16(ops)
			if op&0x8000 != 0 { // move, a few blocks on or back
				to := at + uint32(op&0xff) - 8
				p, q := panics(func() { c.SetCounter(to) }), panics(func() { ref.SetCounter(to) })
				if p != q {
					t.Fatalf("SetCounter(%d) after about block %d: panic %v, reference %v", to, at, p, q)
				}
				if !p {
					at = to
				}
				continue
			}
			n := int(op & 0x7ff)
			got, want := make([]byte, n), make([]byte, n)
			p, q := panics(func() { c.XORKeyStream(got, msg[:n]) }), panics(func() { ref.XORKeyStream(want, msg[:n]) })
			if p != q {
				t.Fatalf("%d bytes at about block %d: panic %v, reference %v", n, at, p, q)
			}
			if p {
				return
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("%d bytes at about block %d: output differs", n, at)
			}
			at += uint32(n / BlockSize)
		}
	})
}
