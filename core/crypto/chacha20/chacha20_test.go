// SPDX-License-Identifier: BSD-2-Clause

package chacha20

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type rfcVector struct {
	ID         int     `json:"id"`
	Key        string  `json:"key"`
	Nonce      string  `json:"nonce"`
	Counter    *uint32 `json:"counter"`
	Keystream  string  `json:"keystream"`
	Plaintext  string  `json:"plaintext"`
	Ciphertext string  `json:"ciphertext"`
	OTK        string  `json:"otk"`
}

func loadRFC(t *testing.T) map[string][]rfcVector {
	t.Helper()
	b, err := os.ReadFile("../testdata/rfc8439.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string][]rfcVector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 8439 §2.3.2 and Appendix A.1: block function.
func TestBlockRFC8439(t *testing.T) {
	for _, v := range loadRFC(t)["A.1"] {
		var key [KeySize]byte
		var nonce [NonceSize]byte
		copy(key[:], unhex(t, v.Key))
		copy(nonce[:], unhex(t, v.Nonce))
		var out [BlockSize]byte
		Block(&out, &key, &nonce, *v.Counter)
		if want := unhex(t, v.Keystream); !bytes.Equal(out[:], want) {
			t.Errorf("A.1 #%d: got %x want %x", v.ID, out, want)
		}
	}
}

// Appendix A.2: encryption, also split into uneven chunks to exercise the
// keystream buffer.
func TestEncryptRFC8439(t *testing.T) {
	for _, v := range loadRFC(t)["A.2"] {
		pt, want := unhex(t, v.Plaintext), unhex(t, v.Ciphertext)
		for _, chunk := range []int{len(pt), 1, 7, 63, 64, 65} {
			c, err := New(unhex(t, v.Key), unhex(t, v.Nonce))
			if err != nil {
				t.Fatal(err)
			}
			c.SetCounter(*v.Counter)
			got := make([]byte, len(pt))
			for i := 0; i < len(pt); i += chunk {
				j := min(i+chunk, len(pt))
				c.XORKeyStream(got[i:j], pt[i:j])
			}
			if !bytes.Equal(got, want) {
				t.Errorf("A.2 #%d chunk %d: mismatch", v.ID, chunk)
			}
		}
	}
}

// draft-irtf-cfrg-xchacha-03 §2.2.1.
func TestHChaCha20(t *testing.T) {
	var key [KeySize]byte
	copy(key[:], unhex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
	var nonce [HNonceSize]byte
	copy(nonce[:], unhex(t, "000000090000004a0000000031415927"))
	got := HChaCha20(&key, &nonce)
	want := unhex(t, "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
	if !bytes.Equal(got[:], want) {
		t.Fatalf("got %x want %x", got, want)
	}
}

func TestCounterExhaustion(t *testing.T) {
	c, _ := New(make([]byte, KeySize), make([]byte, NonceSize))
	c.SetCounter(0xFFFFFFFF)
	buf := make([]byte, BlockSize)
	c.XORKeyStream(buf, buf) // last valid block
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic after counter wrap")
		}
	}()
	c.XORKeyStream(buf[:1], buf[:1])
}

func TestBadSizes(t *testing.T) {
	for _, n := range []int{0, 16, KeySize - 1, KeySize + 1, 2 * KeySize} {
		if _, err := New(make([]byte, n), make([]byte, NonceSize)); err == nil {
			t.Errorf("%d-byte key accepted", n)
		}
	}
	// A longer nonce is refused too, not cut: two that differ only in the
	// part left out would give the same keystream.
	for _, n := range []int{0, 8, NonceSize - 1, NonceSize + 1, HNonceSize, 24} {
		if _, err := New(make([]byte, KeySize), make([]byte, n)); err == nil {
			t.Errorf("%d-byte nonce accepted", n)
		}
	}
}
