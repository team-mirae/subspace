// SPDX-License-Identifier: BSD-2-Clause

package xref

import (
	"bytes"
	"testing"

	xblake2s "golang.org/x/crypto/blake2s"
	xchacha20 "golang.org/x/crypto/chacha20"
	xaead "golang.org/x/crypto/chacha20poly1305"

	"github.com/team-mirae/subspace/core/crypto/blake2s"
	"github.com/team-mirae/subspace/core/crypto/chacha20"
	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
	"github.com/team-mirae/subspace/core/crypto/poly1305"
)

// fixed copies b into a fixed-size array, zero-padding or truncating.
func fixed32(b []byte) (k [32]byte) { copy(k[:], b); return }

func FuzzChaCha20(f *testing.F) {
	f.Add(make([]byte, 32), make([]byte, 12), uint32(0), []byte("hello"), uint16(7))
	f.Add(bytes.Repeat([]byte{0xff}, 32), bytes.Repeat([]byte{1}, 12), uint32(0xfffffff0), make([]byte, 300), uint16(64))
	// Long enough for the code that computes several blocks at once.
	f.Add(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 12), uint32(1), make([]byte, 1500), uint16(1500))
	f.Add(bytes.Repeat([]byte{9}, 32), bytes.Repeat([]byte{8}, 12), uint32(0xffffffe8), bytes.Repeat([]byte{3}, 24*64), uint16(700))
	f.Fuzz(func(t *testing.T, key, nonce []byte, counter uint32, msg []byte, chunk uint16) {
		k := fixed32(key)
		var n [12]byte
		copy(n[:], nonce)
		// Stay within the counter space so neither side panics.
		if blocks := uint64(len(msg)+63) / 64; uint64(counter)+blocks > 1<<32 {
			counter = 0
		}
		ref, err := xchacha20.NewUnauthenticatedCipher(k[:], n[:])
		if err != nil {
			t.Fatal(err)
		}
		ref.SetCounter(counter)
		want := make([]byte, len(msg))
		ref.XORKeyStream(want, msg)

		c, err := chacha20.New(k[:], n[:])
		if err != nil {
			t.Fatal(err)
		}
		c.SetCounter(counter)
		got := make([]byte, len(msg))
		step := int(chunk) + 1
		for i := 0; i < len(msg); i += step {
			j := min(i+step, len(msg))
			c.XORKeyStream(got[i:j], msg[i:j])
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("keystream mismatch (counter %d, len %d, chunk %d)", counter, len(msg), step)
		}
	})
}

func FuzzHChaCha20(f *testing.F) {
	f.Add(make([]byte, 32), make([]byte, 16))
	f.Fuzz(func(t *testing.T, key, nonce []byte) {
		k := fixed32(key)
		var n [16]byte
		copy(n[:], nonce)
		want, err := xchacha20.HChaCha20(k[:], n[:])
		if err != nil {
			t.Fatal(err)
		}
		got := chacha20.HChaCha20(&k, &n)
		if !bytes.Equal(got[:], want) {
			t.Fatal("HChaCha20 mismatch")
		}
	})
}

// Poly1305 is checked through the AEAD tag below (x/crypto's public poly1305
// package is deprecated) and directly against a big-integer reference here.
func FuzzPoly1305(f *testing.F) {
	f.Add(make([]byte, 32), []byte("msg"), uint8(3))
	f.Add(bytes.Repeat([]byte{0xff}, 32), bytes.Repeat([]byte{0xff}, 100), uint8(15))
	f.Fuzz(func(t *testing.T, key, msg []byte, chunk uint8) {
		k := fixed32(key)
		want := bigPoly1305(&k, msg)
		m := poly1305.New(&k)
		step := int(chunk) + 1
		for i := 0; i < len(msg); i += step {
			m.Write(msg[i:min(i+step, len(msg))])
		}
		var got [16]byte
		m.Sum(&got)
		if got != want {
			t.Fatalf("tag mismatch: got %x want %x", got, want)
		}
	})
}

func fuzzAEAD(t *testing.T, ours, ref interface {
	Seal(dst, nonce, plaintext, ad []byte) []byte
	Open(dst, nonce, ciphertext, ad []byte) ([]byte, error)
}, nonce, msg, ad []byte, flip uint16) {
	want := ref.Seal(nil, nonce, msg, ad)
	got := ours.Seal(nil, nonce, msg, ad)
	if !bytes.Equal(got, want) {
		t.Fatalf("seal mismatch (len %d, ad %d)", len(msg), len(ad))
	}
	pt, err := ours.Open(nil, nonce, want, ad)
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("open of reference ciphertext failed: %v", err)
	}
	bad := bytes.Clone(want)
	bad[int(flip)%len(bad)] ^= 1 << (flip % 8)
	_, errOurs := ours.Open(nil, nonce, bad, ad)
	_, errRef := ref.Open(nil, nonce, bad, ad)
	if (errOurs == nil) != (errRef == nil) || errOurs == nil {
		t.Fatalf("tampered ciphertext: ours err=%v ref err=%v", errOurs, errRef)
	}
}

func FuzzChaCha20Poly1305(f *testing.F) {
	f.Add(make([]byte, 32), make([]byte, 12), []byte("hello"), []byte("ad"), uint16(0))
	f.Add(make([]byte, 32), make([]byte, 12), []byte{}, []byte{}, uint16(5))
	f.Add(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 12), bytes.Repeat([]byte{3}, 1280), []byte{}, uint16(9001))
	f.Add(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 12), bytes.Repeat([]byte{3}, 1427), []byte("ad"), uint16(77))
	f.Fuzz(func(t *testing.T, key, nonce, msg, ad []byte, flip uint16) {
		k := fixed32(key)
		var n [12]byte
		copy(n[:], nonce)
		ours, _ := chacha20poly1305.New(k[:])
		ref, _ := xaead.New(k[:])
		fuzzAEAD(t, ours, ref, n[:], msg, ad, flip)
	})
}

func FuzzXChaCha20Poly1305(f *testing.F) {
	f.Add(make([]byte, 32), make([]byte, 24), []byte("hello"), []byte("ad"), uint16(0))
	f.Add(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 24), bytes.Repeat([]byte{3}, 900), []byte("ad"), uint16(77))
	f.Fuzz(func(t *testing.T, key, nonce, msg, ad []byte, flip uint16) {
		k := fixed32(key)
		var n [24]byte
		copy(n[:], nonce)
		ours, _ := chacha20poly1305.NewX(k[:])
		ref, _ := xaead.NewX(k[:])
		fuzzAEAD(t, ours, ref, n[:], msg, ad, flip)
	})
}

func FuzzBLAKE2s(f *testing.F) {
	f.Add([]byte{}, []byte{}, uint8(0), false)
	f.Add([]byte("key"), bytes.Repeat([]byte{1}, 200), uint8(63), true)
	f.Fuzz(func(t *testing.T, key, msg []byte, chunk uint8, short bool) {
		if len(key) > 32 {
			key = key[:32]
		}
		var want []byte
		var ours *blake2s.Digest
		var err error
		if short {
			// x/crypto's New128 requires a key (BLAKE2s-128 is MAC-only there).
			if len(key) == 0 {
				key = []byte{0}
			}
			ref, err := xblake2s.New128(key)
			if err != nil {
				t.Fatal(err)
			}
			ref.Write(msg)
			want = ref.Sum(nil)
			ours, err = blake2s.New128(key)
		} else {
			ref, err := xblake2s.New256(key)
			if err != nil {
				t.Fatal(err)
			}
			ref.Write(msg)
			want = ref.Sum(nil)
			ours, err = blake2s.New256(key)
		}
		if err != nil {
			t.Fatal(err)
		}
		step := int(chunk) + 1
		for i := 0; i < len(msg); i += step {
			ours.Write(msg[i:min(i+step, len(msg))])
		}
		if got := ours.Sum(nil); !bytes.Equal(got, want) {
			t.Fatalf("digest mismatch (key %d, len %d, chunk %d, 128=%v)", len(key), len(msg), step, short)
		}
		ours.Reset()
		ours.Write(msg)
		if got := ours.Sum(nil); !bytes.Equal(got, want) {
			t.Fatal("digest mismatch after Reset")
		}
	})
}
