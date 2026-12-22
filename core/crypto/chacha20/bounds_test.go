// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin || linux

package chacha20

import (
	"bytes"
	"runtime/debug"
	"syscall"
	"testing"
	"unsafe"

	"github.com/team-mirae/subspace/core/crypto/internal/reference"
)

// guardedPage returns one page of memory between two that can be neither
// read nor written.
func guardedPage(t *testing.T) []byte {
	t.Helper()
	size := syscall.Getpagesize()
	m, err := syscall.Mmap(-1, 0, 3*size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Munmap(m) })
	for _, guard := range [][]byte{m[:size], m[2*size:]} {
		if err := syscall.Mprotect(guard, syscall.PROT_NONE); err != nil {
			t.Fatal(err)
		}
	}
	return m[size : 2*size : 2*size]
}

// Nothing outside the output, the input and the state is read or written:
// each lies at the very start and at the very end of a page whose neighbours
// can't be touched. A canary shows writes only, and the race detector sees
// nothing of what assembly does.
func TestNothingOutsideTheBuffers(t *testing.T) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true)) // a failed test, not a crash
	dstPage, srcPage, statePage := guardedPage(t), guardedPage(t), guardedPage(t)
	for _, atEnd := range []bool{false, true} {
		place := func(page []byte, n int) []byte {
			if atEnd {
				return page[len(page)-n:]
			}
			return page[:n:n]
		}

		key, nonce, msg := testInput(400, wideSize)
		var c Cipher
		c.Init(&key, &nonce)
		state := (*[16]uint32)(unsafe.Pointer(&place(statePage, 64)[0]))
		*state = c.state
		dst, src := (*[wideSize]byte)(place(dstPage, wideSize)), (*[wideSize]byte)(place(srcPage, wideSize))
		copy(src[:], msg)
		want := make([]byte, wideSize)
		reference.NewCipher(&key, &nonce).XORKeyStream(want, msg)
		xorWide(dst, src, state)
		if !bytes.Equal(dst[:], want) {
			t.Fatalf("at the end %v: xorWide: differs from the reference", atEnd)
		}

		for n := range 2*wideSize + BlockSize + 2 {
			key, nonce, msg := testInput(uint64(n), n)
			dst, src := place(dstPage, n), place(srcPage, n)
			copy(src, msg)
			want := make([]byte, n)
			reference.NewCipher(&key, &nonce).XORKeyStream(want, msg)
			c.Init(&key, &nonce)
			c.XORKeyStream(dst, src)
			if !bytes.Equal(dst, want) {
				t.Fatalf("at the end %v, length %d: differs from the reference", atEnd, n)
			}
		}
	}
}

// xorWideAt calls xorWide with everything it works on on the stack, depth
// small frames further down. It returns the output, and whether the stack
// moved during the call.
//
//go:noinline
func xorWideAt(depth int, key *[KeySize]byte, nonce *[NonceSize]byte, out *[wideSize]byte) bool {
	if depth > 0 {
		return xorWideAt(depth-1, key, nonce, out)
	}
	return xorWideHere(key, nonce, out)
}

//go:noinline
func xorWideHere(key *[KeySize]byte, nonce *[NonceSize]byte, out *[wideSize]byte) bool {
	var c Cipher
	var buf [wideSize]byte
	c.Init(key, nonce)
	at := uintptr(unsafe.Pointer(&buf))
	xorWide(&buf, &buf, &c.state)
	moved := uintptr(unsafe.Pointer(&buf)) != at
	*out = buf
	return moved
}

// A goroutine's stack that is too small for the frame of xorWide moves when
// it is called, and the buffers and the state with it: xorWide works on them
// where they are then.
func TestStackMovesDuringXorWide(t *testing.T) {
	key, nonce, _ := testInput(500, 0)
	want := make([]byte, wideSize)
	reference.NewCipher(&key, &nonce).XORKeyStream(want, want)
	moves := 0
	for depth := range 1000 {
		got := new([wideSize]byte)
		moved := make(chan bool)
		go func() { moved <- xorWideAt(depth, &key, &nonce, got) }()
		if <-moved {
			moves++
		}
		if !bytes.Equal(got[:], want) {
			t.Fatalf("depth %d: wrong keystream", depth)
		}
	}
	t.Logf("the stack moved in %d of 1000 calls", moves)
	if moves == 0 {
		t.Error("the stack never moved during the call: this test shows nothing")
	}
}
