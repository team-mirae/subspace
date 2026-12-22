// SPDX-License-Identifier: BSD-2-Clause

package blake2s

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"math/bits"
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

// RFC 7693 Appendix E: digests of 16, 20, 28 and 32 bytes, unkeyed and with
// a key as long as the digest, of inputs around the block size, all hashed
// into one. Nothing else here has known answers for BLAKE2s-128, which mac1,
// mac2 and cookies are.
func TestRFC7693SelfTest(t *testing.T) {
	seq := func(n int) []byte {
		out := make([]byte, n)
		a, b := 0xDEAD4BAD*uint32(n), uint32(1)
		for i := range out {
			a, b = b, a+b
			out[i] = byte(b >> 24)
		}
		return out
	}
	all, _ := New256(nil)
	for _, size := range []int{16, 20, 28, 32} {
		for _, n := range []int{0, 3, 64, 65, 255, 1024} {
			for _, key := range [][]byte{nil, seq(size)} {
				d, err := New(size, key)
				if err != nil {
					t.Fatal(err)
				}
				d.Write(seq(n))
				all.Write(d.Sum(nil))
			}
		}
	}
	want := unhex(t, "6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe")
	if got := all.Sum(nil); !bytes.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
}

// refCompress is the function F as RFC 7693 §3.2 writes it. t is the number
// of bytes hashed up to the end of block.
func refCompress(h *[8]uint32, block []byte, t uint64, final bool) {
	var v, m [16]uint32
	for i := range m {
		m[i] = binary.LittleEndian.Uint32(block[4*i:])
	}
	copy(v[:8], h[:])
	copy(v[8:], iv[:])
	v[12] ^= uint32(t % (1 << 32))
	v[13] ^= uint32(t / (1 << 32))
	if final {
		v[14] ^= 0xffffffff
	}
	mix := func(a, b, c, d int, x, y uint32) {
		v[a] += v[b] + x
		v[d] = bits.RotateLeft32(v[d]^v[a], 32-16)
		v[c] += v[d]
		v[b] = bits.RotateLeft32(v[b]^v[c], 32-12)
		v[a] += v[b] + y
		v[d] = bits.RotateLeft32(v[d]^v[a], 32-8)
		v[c] += v[d]
		v[b] = bits.RotateLeft32(v[b]^v[c], 32-7)
	}
	for _, s := range sigma {
		for i := range 4 {
			mix(i, 4+i, 8+i, 12+i, m[s[2*i]], m[s[2*i+1]])
		}
		for i := range 4 {
			mix(i, 4+(i+1)%4, 8+(i+2)%4, 12+(i+3)%4, m[s[8+2*i]], m[s[9+2*i]])
		}
	}
	for i := range h {
		h[i] ^= v[i] ^ v[8+i]
	}
}

// The number of bytes hashed has 64 bits, in two words. The vectors stay
// far below 2^32 bytes, so here hashes that are already that long go on.
func TestLongInput(t *testing.T) {
	msg := make([]byte, 3*BlockSize)
	for i := range msg {
		msg[i] = byte(3 * i)
	}
	for _, before := range []uint64{0, 1<<32 - 2*BlockSize, 1<<32 - BlockSize, 1 << 32, 5<<32 - BlockSize, 1<<63 - BlockSize} {
		for _, n := range []int{1, BlockSize - 1, BlockSize, BlockSize + 1, 2 * BlockSize, 3 * BlockSize} {
			d, _ := New256(nil)
			d.t = before
			d.Write(msg[:n])

			h, at := iv, uint64(0)
			h[0] ^= 0x01010000 ^ Size
			for ; at+BlockSize < uint64(n); at += BlockSize {
				refCompress(&h, msg[at:], before+at+BlockSize, false)
			}
			var last [BlockSize]byte
			copy(last[:], msg[at:n])
			refCompress(&h, last[:], before+uint64(n), true)
			var want []byte
			for _, w := range h {
				want = binary.LittleEndian.AppendUint32(want, w)
			}
			if got := d.Sum(nil); !bytes.Equal(got, want) {
				t.Errorf("%d bytes after %d: got %x want %x", n, before, got, want)
			}
		}
	}
}

// A copy of a Digest is a hash of its own from there on, keyed or not, and
// Reset starts a used one afresh with its key.
func TestCopyAndReset(t *testing.T) {
	for _, key := range [][]byte{nil, []byte("key")} {
		sum := func(msg string) []byte {
			d, _ := New128(key)
			d.Write([]byte(msg))
			return d.Sum(nil)
		}
		// 64 bytes: the block that waits in the buffer is a full one.
		start := strings.Repeat("s", BlockSize)
		a, _ := New128(key)
		a.Write([]byte(start))
		b := *a
		a.Write([]byte("a"))
		b.Write([]byte("bb"))
		if !bytes.Equal(a.Sum(nil), sum(start+"a")) || !bytes.Equal(b.Sum(nil), sum(start+"bb")) {
			t.Errorf("key %q: a copy and its original disturb each other", key)
		}
		b.Reset()
		if !bytes.Equal(b.Sum(nil), sum("")) || !bytes.Equal(a.Sum(nil), sum(start+"a")) {
			t.Errorf("key %q: wrong after Reset", key)
		}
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
