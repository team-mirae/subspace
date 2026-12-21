// SPDX-License-Identifier: BSD-2-Clause

package poly1305

import (
	"bytes"
	"testing"

	"github.com/team-mirae/subspace/core/crypto/internal/reference"
)

// checkReference compares the tag of msg, absorbed in pieces of step bytes,
// with the reference's.
func checkReference(t *testing.T, key *[KeySize]byte, msg []byte, step int) {
	t.Helper()
	ref := reference.NewMAC(key)
	ref.Write(msg)
	want := ref.Sum()
	m := New(key)
	for i := 0; i < len(msg); i += step {
		m.Write(msg[i:min(i+step, len(msg))])
	}
	var got [TagSize]byte
	m.Sum(&got)
	if got != want {
		t.Fatalf("key %x, %d bytes in pieces of %d: tag %x, reference %x", *key, len(msg), step, got, want)
	}
}

// The limbs are at their largest with every bit of the message and of r
// set, and every carry runs through all of them: the tag still matches at
// each length.
func TestExtremesMatchReference(t *testing.T) {
	keys := [][KeySize]byte{
		[KeySize]byte(bytes.Repeat([]byte{0xff}, KeySize)),
		{},
		{0: 1},
		{8: 4},
		{15: 0x0f},
	}
	for _, fill := range []byte{0xff, 0x00, 0x80, 0xfb} {
		msg := bytes.Repeat([]byte{fill}, 1500)
		for n := range msg {
			if n > 200 && n%97 != 0 {
				continue
			}
			for i := range keys {
				checkReference(t, &keys[i], msg[:n], n+1)
				checkReference(t, &keys[i], msg[:n], 37)
			}
		}
	}
}

func FuzzMACMatchesReference(f *testing.F) {
	f.Add([]byte("one-time key"), []byte("message"), uint16(3))
	f.Add(bytes.Repeat([]byte{0xff}, KeySize), bytes.Repeat([]byte{0xff}, 1280), uint16(1280))
	f.Fuzz(func(t *testing.T, key, msg []byte, step uint16) {
		var k [KeySize]byte
		copy(k[:], key)
		checkReference(t, &k, msg, int(step)+1)
	})
}

func BenchmarkSum(b *testing.B) {
	key := [KeySize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	msg := make([]byte, 1280)
	var tag [TagSize]byte
	b.SetBytes(int64(len(msg)))
	for b.Loop() {
		Sum(&tag, msg, &key)
	}
}
