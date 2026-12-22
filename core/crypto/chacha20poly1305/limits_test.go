// SPDX-License-Identifier: BSD-2-Clause

package chacha20poly1305

import (
	"bytes"
	"crypto/cipher"
	"testing"
)

// A nonce of another length than the AEAD's is refused, not cut or padded:
// two nonces that differ only in the part left out would be one nonce.
// (Wycheproof's vectors with other nonce lengths are skipped for this.)
func TestNonceLengthPanics(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	for _, c := range []struct {
		name string
		make func([]byte) (cipher.AEAD, error)
		size int
	}{{"ChaCha20-Poly1305", New, NonceSize}, {"XChaCha20-Poly1305", NewX, NonceSizeX}} {
		a, err := c.make(key)
		if err != nil {
			t.Fatal(err)
		}
		if a.NonceSize() != c.size {
			t.Fatalf("%s: NonceSize %d, want %d", c.name, a.NonceSize(), c.size)
		}
		sealed := a.Seal(nil, make([]byte, c.size), []byte("message"), nil)
		for n := range 33 {
			if n == c.size {
				continue
			}
			mustPanic(t, c.name+": Seal with a nonce of another length", func() { a.Seal(nil, make([]byte, n), []byte("message"), nil) })
			mustPanic(t, c.name+": Open with a nonce of another length", func() { a.Open(nil, make([]byte, n), sealed, nil) })
		}
		for _, n := range []int{0, 16, 31, 33, 64} {
			if _, err := c.make(make([]byte, n)); err == nil {
				t.Errorf("%s: a key of %d bytes was taken", c.name, n)
			}
		}
	}
}

// An empty message is authenticated like any other (it is WireGuard's
// keepalive and the last field of its response): no tag but the right one
// passes, nor a message cut short or made longer, and what Open returns
// with its error is nil, not the buffer it was given.
func TestOnlyTheWholeTagPasses(t *testing.T) {
	k, raw := testKey()
	ax, _ := NewX(raw[:])
	var nonce [NonceSize]byte
	nonceX := make([]byte, NonceSizeX)
	buf := make([]byte, 0, 256)
	refused := func(what string, msg, ad []byte) {
		t.Helper()
		if out, err := k.Open(buf, &nonce, msg, ad); err == nil || out != nil {
			t.Fatalf("%s: Open returned %x, %v", what, out, err)
		}
		if out, err := ax.Open(buf, nonceX, msg, ad); err == nil || out != nil {
			t.Fatalf("%s: XChaCha20 Open returned %x, %v", what, out, err)
		}
	}
	for _, size := range []int{0, 1, 16, 65} {
		for _, ad := range [][]byte{nil, []byte("additional data")} {
			pt := bytes.Repeat([]byte{0xa5}, size)
			sealed := k.Seal(nil, &nonce, pt, ad)
			if out, err := k.Open(buf, &nonce, sealed, ad); err != nil || !bytes.Equal(out, pt) {
				t.Fatalf("%d bytes: %x, %v", size, out, err)
			}
			for n := range sealed {
				refused("cut short", sealed[:n], ad)
			}
			refused("a byte longer", append(bytes.Clone(sealed), 0), ad)
			refused("other additional data", sealed, []byte("other"))
			for _, fill := range []byte{0x00, 0xff} {
				bad := bytes.Clone(sealed)
				copy(bad[size:], bytes.Repeat([]byte{fill}, Overhead))
				refused("a tag of one byte repeated", bad, ad)
			}
			for i := size; i < len(sealed); i++ {
				bad := bytes.Clone(sealed)
				bad[i] ^= 0x80
				refused("one bit of the tag changed", bad, ad)
			}
		}
	}
}

// RFC 8439 §2.8: at most 2^38 - 64 bytes of plaintext, after which the
// block counter would come round to the block that keys Poly1305.
func TestPlaintextLimit(t *testing.T) {
	if maxPlaintext != 274_877_906_880 {
		t.Fatalf("maxPlaintext is %d", uint64(maxPlaintext))
	}
}
