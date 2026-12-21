// SPDX-License-Identifier: BSD-2-Clause

package blake2s

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"hash"
	"os"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 7693 Appendix B.
func TestRFC7693(t *testing.T) {
	got := Sum256([]byte("abc"))
	want := unhex(t, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
	if !bytes.Equal(got[:], want) {
		t.Fatalf("got %x want %x", got, want)
	}
}

// Official keyed BLAKE2s-256 known-answer tests (256 vectors), also fed in
// uneven chunks and checked across Reset.
func TestKAT(t *testing.T) {
	f, err := os.Open("../testdata/blake2s-kat.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var in, key []byte
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "in":
			in = unhex(t, v)
		case "key":
			key = unhex(t, v)
		case "hash":
			want := unhex(t, v)
			d, err := New256(key)
			if err != nil {
				t.Fatal(err)
			}
			for _, chunk := range []int{len(in) + 1, 1, 63, 64, 65} {
				d.Reset()
				for i := 0; i < len(in); i += chunk {
					d.Write(in[i:min(i+chunk, len(in))])
				}
				if got := d.Sum(nil); !bytes.Equal(got, want) {
					t.Fatalf("vector %d chunk %d: got %x want %x", n, chunk, got, want)
				}
			}
			n++
		}
	}
	if n != 256 {
		t.Fatalf("ran %d vectors, want 256", n)
	}
}

// Sum must not disturb the running state.
func TestSumIsNonDestructive(t *testing.T) {
	d, _ := New256(nil)
	d.Write([]byte("ab"))
	_ = d.Sum(nil)
	d.Write([]byte("c"))
	want := Sum256([]byte("abc"))
	if got := d.Sum(nil); !bytes.Equal(got, want[:]) {
		t.Fatal("Sum changed state")
	}
}

// BLAKE2s must plug into crypto/hmac, as WireGuard's KDF does.
func TestHMAC(t *testing.T) {
	h := hmac.New(func() hash.Hash { d, _ := New256(nil); return d }, []byte("key"))
	h.Write([]byte("msg"))
	if len(h.Sum(nil)) != Size {
		t.Fatal("bad HMAC size")
	}
}

// The two uses in WireGuard: HASH of one block, and mac1 over a handshake
// initiation, which is what a forged one costs its receiver.
func BenchmarkWireGuard(b *testing.B) {
	msg, key := make([]byte, 116), make([]byte, MaxKeySize)
	b.Run("HASH/64", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			Sum256(msg[:64])
		}
	})
	b.Run("mac1/116", func(b *testing.B) {
		b.ReportAllocs()
		var out [Size]byte
		for b.Loop() {
			var d Digest
			d.Init(Size128, key)
			d.Write(msg)
			d.Sum(out[:0])
		}
	})
}

func TestParams(t *testing.T) {
	if _, err := New(0, nil); err == nil {
		t.Error("size 0 accepted")
	}
	if _, err := New(33, nil); err == nil {
		t.Error("size 33 accepted")
	}
	if _, err := New256(make([]byte, 33)); err == nil {
		t.Error("33-byte key accepted")
	}
	d, _ := New128([]byte("k"))
	if d.Size() != Size128 || len(d.Sum(nil)) != Size128 {
		t.Error("BLAKE2s-128 size wrong")
	}
}
