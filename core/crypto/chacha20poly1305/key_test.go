// SPDX-License-Identifier: BSD-2-Clause

package chacha20poly1305

import (
	"bytes"
	"crypto/cipher"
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

func testKey() (k Key, raw [KeySize]byte) {
	for i := range raw {
		raw[i] = byte(0x80 + i)
	}
	k.SetKey(&raw)
	return k, raw
}

// A Key seals and opens exactly as the cipher.AEAD for the same key does.
func TestKeyMatchesAEAD(t *testing.T) {
	k, raw := testKey()
	a, _ := New(raw[:])
	var nonce [NonceSize]byte
	for n := 0; n < 300; n += 7 {
		nonce[0] = byte(n)
		msg, ad := bytes.Repeat([]byte{byte(n)}, n), bytes.Repeat([]byte{1}, n%19)
		want := a.Seal(nil, nonce[:], msg, ad)
		got := k.Seal(nil, &nonce, msg, ad)
		if !bytes.Equal(got, want) {
			t.Fatalf("len %d: Key.Seal differs from the AEAD", n)
		}
		pt, err := k.Open(nil, &nonce, want, ad)
		if err != nil || !bytes.Equal(pt, msg) {
			t.Fatalf("len %d: Key.Open: %v", n, err)
		}
		want[len(want)-1] ^= 1
		if _, err := k.Open(nil, &nonce, want, ad); err == nil {
			t.Fatalf("len %d: Key.Open accepted a bad tag", n)
		}
	}
}

// Findings #48 and P6: sealing and opening a packet into a buffer the
// caller keeps allocates nothing. The cipher state (the expanded key) and
// the nonce stay on the stack; before, each call left a copy of the state
// on the heap.
func TestKeyDoesNotAllocate(t *testing.T) {
	k, _ := testKey()
	var nonce [NonceSize]byte
	pkt := make([]byte, 1280)
	buf := make([]byte, 0, len(pkt)+Overhead)
	if n := testing.AllocsPerRun(200, func() {
		nonce[4]++
		sealed := k.Seal(buf[:0], &nonce, pkt, nil)
		if _, err := k.Open(sealed[:0], &nonce, sealed, nil); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Fatalf("seal and open allocate %v times per packet", n)
	}
}

// A wiped Key, or one never set, must not seal under the all-zero key.
func TestKeyWipe(t *testing.T) {
	k, raw := testKey()
	var nonce [NonceSize]byte
	sealed := k.Seal(nil, &nonce, []byte("secret"), nil)
	k.Wipe()
	if k.k != ([KeySize]byte{}) {
		t.Fatal("Wipe left key bytes behind")
	}
	mustPanic(t, "Seal after Wipe", func() { k.Seal(nil, &nonce, []byte("x"), nil) })
	mustPanic(t, "Open after Wipe", func() { k.Open(nil, &nonce, sealed, nil) })
	var zero Key
	mustPanic(t, "Seal on the zero value", func() { zero.Seal(nil, &nonce, []byte("x"), nil) })

	for _, newAEAD := range []func([]byte) (cipher.AEAD, error){New, NewX} {
		a, _ := newAEAD(raw[:])
		n := make([]byte, a.NonceSize())
		a.Seal(nil, n, []byte("x"), nil)
		a.(interface{ Wipe() }).Wipe()
		mustPanic(t, "AEAD Seal after Wipe", func() { a.Seal(nil, n, []byte("x"), nil) })
		mustPanic(t, "AEAD Open after Wipe", func() { a.Open(nil, n, make([]byte, Overhead), nil) })
	}
}

// Findings #81: output that overlaps an input anywhere but at its first
// byte gave wrong bytes with no error. It panics, as in golang.org/x/crypto.
func TestOverlapPanics(t *testing.T) {
	for _, newAEAD := range []func([]byte) (cipher.AEAD, error){New, NewX} {
		a, _ := newAEAD(bytes.Repeat([]byte{7}, KeySize))
		nonce := make([]byte, a.NonceSize())
		buf := make([]byte, 256)
		msg := buf[8:72]
		mustPanic(t, "Seal: output one byte ahead of the input", func() { a.Seal(buf[9:9], nonce, msg, nil) })
		mustPanic(t, "Seal: output behind the input", func() { a.Seal(buf[:0], nonce, msg, nil) })
		mustPanic(t, "Seal: output over the additional data", func() { a.Seal(buf[100:100], nonce, []byte("m"), buf[100:108]) })
		sealed := a.Seal(nil, nonce, msg, nil)
		copy(buf[8:], sealed)
		in := buf[8 : 8+len(sealed)]
		mustPanic(t, "Open: output one byte ahead of the input", func() { a.Open(buf[9:9], nonce, in, nil) })
		mustPanic(t, "Open: output behind the input", func() { a.Open(buf[:0], nonce, in, nil) })
		mustPanic(t, "Open: output over the additional data", func() { a.Open(buf[150:150], nonce, in, buf[160:170]) })
		// The overlap is refused whether or not the tag is right.
		in[len(in)-1] ^= 1
		mustPanic(t, "Open: bad overlap and a bad tag", func() { a.Open(buf[9:9], nonce, in, nil) })
		in[len(in)-1] ^= 1
		// In place, and into separate memory, still work.
		if pt, err := a.Open(in[:0], nonce, in, nil); err != nil || len(pt) != 64 {
			t.Fatalf("in-place open: %v", err)
		}
	}
}

func BenchmarkKey(b *testing.B) {
	k, _ := testKey()
	var nonce [NonceSize]byte
	for _, n := range []int{0, 64, 256, 1280} { // a keepalive, a TCP ack, a full packet
		pkt := make([]byte, n)
		buf := make([]byte, 0, n+Overhead)
		b.Run("Seal/"+strconv.Itoa(n), func(b *testing.B) {
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for b.Loop() {
				k.Seal(buf[:0], &nonce, pkt, nil)
			}
		})
		sealed := k.Seal(nil, &nonce, pkt, nil)
		b.Run("Open/"+strconv.Itoa(n), func(b *testing.B) {
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := k.Open(buf[:0], &nonce, sealed, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
