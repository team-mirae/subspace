// SPDX-License-Identifier: BSD-2-Clause

package blake2s

import (
	"bytes"
	"crypto/rand"
	"testing"
	"unsafe"
)

const residueSize = 8 << 10 // deeper than any call here reaches

// stackBelow copies the memory below its caller's frame: where the frames
// of the function that the caller called right before were. Go has no way to
// ask for it.
//
//go:norace
//go:nocheckptr
//go:noinline
func stackBelow(dst *[residueSize]byte) {
	var here byte
	for i := range dst {
		dst[i] = *(*byte)(unsafe.Add(unsafe.Pointer(&here), i-residueSize))
	}
}

// clearStack makes sure the stack is that deep, and overwrites it.
//
//go:noinline
func clearStack() {
	var b [2 * residueSize]byte
	overwrite(b[:])
}

//go:noinline
func overwrite(b []byte) { clear(b) }

// Write and Sum leave nothing in the stack frames they are done with: not
// the key, not what was hashed, and not the digest. In an HMAC or a KDF all
// of them are keys.
func TestLeavesNothingOnTheStack(t *testing.T) {
	const tries = 5
	look := new([residueSize]byte)
	found := map[string]int{}
	for range tries {
		var key [MaxKeySize]byte
		var msg [2*BlockSize + MaxKeySize]byte
		var out [Size]byte
		rand.Read(key[:])
		rand.Read(msg[:])
		see := func(step string) {
			for what, s := range map[string][]byte{"the key": key[:], "the message": msg[:], "the digest": out[:]} {
				for ; len(s) >= 16; s = s[16:] {
					if !bytes.Equal(s[:16], make([]byte, 16)) && bytes.Contains(look[:], s[:16]) {
						found[step+" left "+what]++
						break
					}
				}
			}
		}
		d := new(Digest)
		clearStack()
		d.Init(Size, key[:])
		stackBelow(look)
		see("Init")
		clearStack()
		d.Write(msg[:])
		stackBelow(look)
		see("Write")
		clearStack()
		d.Sum(out[:0])
		stackBelow(look)
		see("Sum")
	}
	// The runtime may write over the stack before the look at it, and so
	// hide something, but what a call leaves is there again the next time.
	for what, times := range found {
		t.Errorf("%s on the stack (%d of %d times)", what, times, tries)
	}
}
