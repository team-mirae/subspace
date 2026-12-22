// SPDX-License-Identifier: BSD-2-Clause

package chacha20poly1305

import (
	"bytes"
	"math/rand/v2"
	"testing"

	"github.com/team-mirae/subspace/core/crypto/internal/reference"
)

// checkReference seals and opens msg with a Key and with the reference, in
// place and into new memory, and checks that they agree, on the message and
// on one with a bit of it changed.
func checkReference(t *testing.T, raw *[KeySize]byte, nonce *[NonceSize]byte, msg, ad []byte, flip int) {
	t.Helper()
	var k Key
	k.SetKey(raw)
	want := reference.Seal(raw, nonce, msg, ad)
	if got := k.Seal(nil, nonce, msg, ad); !bytes.Equal(got, want) {
		t.Fatalf("%d bytes, %d of additional data: Seal differs from the reference", len(msg), len(ad))
	}
	buf := append(make([]byte, 0, len(want)), msg...)
	if got := k.Seal(buf[:0], nonce, buf, ad); !bytes.Equal(got, want) {
		t.Fatalf("%d bytes, %d of additional data: Seal in place differs from the reference", len(msg), len(ad))
	}
	if got, err := k.Open(nil, nonce, want, ad); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("%d bytes, %d of additional data: Open: %v", len(msg), len(ad), err)
	}
	if got, err := k.Open(want[:0], nonce, want, ad); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("%d bytes, %d of additional data: Open in place: %v", len(msg), len(ad), err)
	}
	bad := reference.Seal(raw, nonce, msg, ad)
	bad[flip/8%len(bad)] ^= 1 << (flip % 8)
	before := bytes.Clone(bad)
	if _, ok := reference.Open(raw, nonce, bad, ad); ok {
		t.Fatal("the reference took a changed message")
	}
	if _, err := k.Open(bad[:0], nonce, bad, ad); err == nil {
		t.Fatalf("%d bytes, %d of additional data: Open took a message with bit %d changed", len(msg), len(ad), flip)
	}
	if !bytes.Equal(bad, before) {
		t.Fatal("Open wrote plaintext of a message it refused")
	}
}

// Every message length up to more than an Ethernet frame, with and without
// additional data.
func TestLengthsMatchReference(t *testing.T) {
	r := rand.NewChaCha8([32]byte{12})
	var raw [KeySize]byte
	var nonce [NonceSize]byte
	buf := make([]byte, 1700)
	for n := range len(buf) {
		r.Read(raw[:])
		r.Read(nonce[:])
		r.Read(buf[:n])
		checkReference(t, &raw, &nonce, buf[:n], nil, n*7)
		checkReference(t, &raw, &nonce, buf[:n], raw[:n%33], n*5)
	}
}

func FuzzAEADMatchesReference(f *testing.F) {
	f.Add(uint64(1), []byte("message"), []byte("additional data"), uint16(3))
	f.Add(uint64(2), make([]byte, 1280), []byte{}, uint16(9000))
	f.Fuzz(func(t *testing.T, seed uint64, msg, ad []byte, flip uint16) {
		r := rand.NewChaCha8([32]byte{byte(seed), byte(seed >> 8), byte(seed >> 16)})
		var raw [KeySize]byte
		var nonce [NonceSize]byte
		r.Read(raw[:])
		r.Read(nonce[:])
		checkReference(t, &raw, &nonce, msg, ad, int(flip))
	})
}
