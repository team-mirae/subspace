// SPDX-License-Identifier: BSD-2-Clause

package chacha20

import (
	"bytes"
	"strconv"
	"testing"
)

func mustPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s: no panic", what)
		}
	}()
	f()
}

// Findings #81: the cipher refuses the misuse that would repeat keystream
// or give wrong output, as golang.org/x/crypto does.
func TestMisusePanics(t *testing.T) {
	key, nonce := make([]byte, KeySize), make([]byte, NonceSize)
	buf := make([]byte, 3*BlockSize)

	// Going back to a block already used repeats its keystream.
	c, _ := New(key, nonce)
	c.XORKeyStream(buf[:BlockSize+1], buf[:BlockSize+1]) // block 0, and block 1 in part
	mustPanic(t, "SetCounter(0) after use", func() { c.SetCounter(0) })
	mustPanic(t, "SetCounter back into a block partly used", func() { c.SetCounter(1) })
	c.SetCounter(2) // forward is fine (the rest of block 1 is dropped)
	c.SetCounter(2) // and so is the position it already has
	c.XORKeyStream(buf[:1], buf[:1])

	// After the last block nothing may follow, wherever the counter is set.
	c, _ = New(key, nonce)
	c.SetCounter(0xFFFFFFFF)
	c.XORKeyStream(buf[:BlockSize], buf[:BlockSize])
	mustPanic(t, "SetCounter after the counter wrapped", func() { c.SetCounter(5) })

	// Output over input that is still to be read.
	c, _ = New(key, nonce)
	mustPanic(t, "inexact overlap", func() { c.XORKeyStream(buf[1:], buf[:len(buf)-1]) })
	c.XORKeyStream(buf, buf)                           // in place
	c.XORKeyStream(buf[:BlockSize], buf[2*BlockSize:]) // separate parts of one array
	mustPanic(t, "short output", func() { c.XORKeyStream(buf[:1], buf[:2]) })

	// A Cipher that was never given a key, or was wiped, has none to run on.
	var zero Cipher
	mustPanic(t, "zero value", func() { zero.XORKeyStream(buf[:1], buf[:1]) })
	c.Wipe()
	mustPanic(t, "wiped", func() { c.XORKeyStream(buf[:1], buf[:1]) })
}

// Init on a value the caller holds gives the same keystream as New and
// allocates nothing: the AEAD keeps its per-message state on the stack
// this way (findings #48, P6).
func TestInitInPlace(t *testing.T) {
	var key [KeySize]byte
	var nonce [NonceSize]byte
	for i := range key {
		key[i] = byte(i)
	}
	nonce[3] = 9
	msg := bytes.Repeat([]byte("subspace"), 40)
	ref, _ := New(key[:], nonce[:])
	want := make([]byte, len(msg))
	ref.XORKeyStream(want, msg)

	var c Cipher
	got := make([]byte, len(msg))
	c.Init(&key, &nonce)
	c.XORKeyStream(got[:5], msg[:5]) // uneven pieces, across the block buffer
	c.XORKeyStream(got[5:], msg[5:])
	if !bytes.Equal(got, want) {
		t.Fatal("Init and New give different keystreams")
	}
	// Init again starts over, whatever was buffered.
	c.Init(&key, &nonce)
	c.XORKeyStream(got, msg)
	if !bytes.Equal(got, want) {
		t.Fatal("a second Init did not start over")
	}
	if n := testing.AllocsPerRun(100, func() {
		var c Cipher
		c.Init(&key, &nonce)
		c.XORKeyStream(got, msg)
		c.Wipe()
	}); n != 0 {
		t.Fatalf("a Cipher on the stack allocates %v times per message", n)
	}
}

func BenchmarkXORKeyStream(b *testing.B) {
	var key [KeySize]byte
	var nonce [NonceSize]byte
	for _, n := range []int{64, 1280} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			buf := make([]byte, n)
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for b.Loop() {
				var c Cipher
				c.Init(&key, &nonce)
				c.XORKeyStream(buf, buf)
			}
		})
	}
}
