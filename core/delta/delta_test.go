// SPDX-License-Identifier: BSD-2-Clause

package delta

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"strings"
	"testing"
)

// doc is a text like a network map: entries that share most of their
// words, each with something of its own.
func doc(n int, edit func(i int, s string) string) []byte {
	r := mrand.New(mrand.NewPCG(1, 2))
	var b strings.Builder
	b.WriteString(`{"version":1,"peers":[`)
	for i := range n {
		s := fmt.Sprintf(`{"node_id":"%016x%016x","name":"node%04d","endpoints":["192.168.1.%d:41820"],"caps":["punch2","pq-large-fragments"],"may_open":true},`, r.Uint64(), r.Uint64(), i, i)
		if edit != nil {
			s = edit(i, s)
		}
		b.WriteString(s)
	}
	b.WriteString("]}")
	return []byte(b.String())
}

func roundTrip(t *testing.T, old, new []byte) (patch []byte) {
	t.Helper()
	was := bytes.Clone(old)
	patch = Make(old, new)
	got, err := Apply(old, patch, len(new))
	if err != nil || !bytes.Equal(got, new) {
		t.Fatalf("%d bytes from %d, by a patch of %d: %d bytes, %v", len(new), len(old), len(patch), len(got), err)
	}
	if !bytes.Equal(old, was) {
		t.Fatal("the old string was changed")
	}
	if len(new) > 0 {
		if _, err := Apply(old, patch, len(new)-1); !errors.Is(err, ErrTooLong) {
			t.Fatalf("a patch that makes one byte more than it may: %v", err)
		}
	}
	return patch
}

func TestRoundTrip(t *testing.T) {
	old := doc(100, nil)
	same := func(i int, s string) string { return s }
	for _, c := range []struct {
		what     string
		old, new []byte
		most     int // bytes of patch
	}{
		{"nothing from nothing", nil, nil, 0},
		{"something from nothing", nil, old, len(old) + 3},
		{"nothing from something", old, nil, 0},
		{"the same", old, old, 8},
		{"one entry changed, same length", old, doc(100, func(i int, s string) string {
			if i == 50 {
				return strings.Replace(s, "192.168.1.50", "203.0.113.50", 1)
			}
			return s
		}), 60},
		{"one entry changed, longer", old, doc(100, func(i int, s string) string {
			if i == 50 {
				return strings.Replace(s, ":41820", `:41820","198.51.100.7:12345`, 1)
			}
			return s
		}), 80},
		{"every tenth entry changed", old, doc(100, func(i int, s string) string {
			if i%10 == 0 {
				return strings.Replace(s, "192.168", "10.20", 1)
			}
			return s
		}), 400},
		{"an entry gone", old, doc(100, func(i int, s string) string {
			if i == 7 {
				return ""
			}
			return s
		}), 80},
		{"an entry more", doc(99, same), old, 260},
		{"the halves swapped", old, append(bytes.Clone(old[len(old)/2:]), old[:len(old)/2]...), 60},
		{"short strings", []byte("abc"), []byte("abd"), 4},
		{"another string", old, bytes.Repeat([]byte{0, 1, 2, 3, 5, 8, 13}, 100), 703},
	} {
		if patch := roundTrip(t, c.old, c.new); len(patch) > c.most {
			t.Errorf("%s: a patch of %d bytes for %d, want at most %d", c.what, len(patch), len(c.new), c.most)
		}
	}
}

// Random edits of random strings, over few letters so that much repeats.
func TestRoundTripRandom(t *testing.T) {
	r := mrand.New(mrand.NewPCG(3, 4))
	for range 2000 {
		letters := 1 + r.IntN(255)
		word := func(n int) []byte {
			b := make([]byte, n)
			for i := range b {
				b[i] = byte(r.IntN(letters))
			}
			return b
		}
		old := word(r.IntN(3000))
		new := bytes.Clone(old)
		for range r.IntN(6) {
			i := r.IntN(len(new) + 1)
			j := i + r.IntN(len(new)-i+1)
			new = append(append(bytes.Clone(new[:i]), word(r.IntN(60))...), new[j:]...)
		}
		roundTrip(t, old, new)
	}
}

// Zero bytes after a patch change nothing, however many there are and
// however the patch ends.
func TestZerosAfterPatch(t *testing.T) {
	old := doc(20, nil)
	for what, new := range map[string][]byte{
		"a patch that ends with a copy":    append([]byte("new"), old...),
		"a patch that ends with new bytes": append(bytes.Clone(old), "new"...),
		"a patch that makes nothing":       nil,
	} {
		patch := roundTrip(t, old, new)
		for n := range 300 {
			got, err := Apply(old, append(bytes.Clone(patch), make([]byte, n)...), len(new))
			if err != nil || !bytes.Equal(got, new) {
				t.Fatalf("%s, and %d zero bytes: %d bytes, want %d; %v", what, n, len(got), len(new), err)
			}
		}
	}
}

func TestApplyRefuses(t *testing.T) {
	old := []byte("0123456789")
	step := func(n ...uint64) (b []byte) {
		for _, v := range n {
			b = binary.AppendUvarint(b, v)
		}
		return b
	}
	for _, c := range []struct {
		what  string
		patch []byte
		want  error
	}{
		{"new bytes that aren't there", append(step(5), "abc"...), ErrMalformed},
		{"a length that doesn't end", []byte{0x80, 0x80}, ErrMalformed},
		{"a length of 2^64-1", step(1<<64 - 1), ErrMalformed},
		{"no copy length after new bytes that aren't the last", append(append(step(1), 'a'), 0x80), ErrMalformed},
		{"a copy without an offset", step(0, 4), ErrMalformed},
		{"a copy from past the end", step(0, 1, 11), ErrMalformed},
		{"a copy over the end", step(0, 4, 7), ErrMalformed},
		{"a copy whose end overflows", step(0, 1<<31-1, 1<<31-1), ErrMalformed},
		{"more than it may make, new", append(step(21), bytes.Repeat([]byte{'x'}, 21)...), ErrTooLong},
		{"more than it may make, by copies", step(0, 10, 0, 0, 10, 0, 0, 10, 0), ErrTooLong},
	} {
		if got, err := Apply(old, c.patch, 20); !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s: %q, %v; want %v", c.what, got, err, c.want)
		}
	}
	// Whole copies, up to the bound.
	if got, err := Apply(old, step(0, 10, 0, 0, 10, 0), 20); err != nil || string(got) != "01234567890123456789" {
		t.Errorf("two copies: %q, %v", got, err)
	}
	// Steps that make nothing are steps all the same.
	if got, err := Apply(old, step(0, 0, 0, 0), 20); err != nil || len(got) != 0 {
		t.Errorf("empty steps: %q, %v", got, err)
	}
}

func FuzzDelta(f *testing.F) {
	f.Add([]byte("0123456789abcdefghijklmnop"), []byte("0123456789abcdefXghijklmnop"))
	f.Add(doc(3, nil), doc(4, nil))
	f.Add([]byte("0123456789"), []byte{0, 10, 0, 0, 10, 0})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		patch := append(Make(a, b), make([]byte, len(a)%256)...)
		got, err := Apply(a, patch, len(b))
		if err != nil || !bytes.Equal(got, b) {
			t.Fatalf("round trip: %v", err)
		}
		// b as a patch from who knows where.
		if got, err := Apply(a, b, 1<<16); err == nil && len(got) > 1<<16 {
			t.Fatalf("a patch made %d bytes", len(got))
		}
	})
}

// BenchmarkMap makes and applies the patch for one changed entry of a
// hundred.
func BenchmarkMap(b *testing.B) {
	old := doc(500, nil)
	new := doc(500, func(i int, s string) string {
		if i == 250 {
			return strings.Replace(s, "192.168", "10.20", 1)
		}
		return s
	})
	patch := Make(old, new)
	b.Run("make", func(b *testing.B) {
		b.SetBytes(int64(len(new)))
		b.ReportAllocs()
		for b.Loop() {
			Make(old, new)
		}
	})
	b.Run("apply", func(b *testing.B) {
		b.SetBytes(int64(len(new)))
		b.ReportAllocs()
		for b.Loop() {
			Apply(old, patch, len(new))
		}
	})
}
