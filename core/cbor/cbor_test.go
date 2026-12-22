// SPDX-License-Identifier: BSD-2-Clause

package cbor

import (
	"encoding/hex"
	"math"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// Examples from RFC 8949 Appendix A.
func TestRFC8949Examples(t *testing.T) {
	cases := []struct {
		hex  string
		want any
	}{
		{"00", int64(0)}, {"17", int64(23)}, {"1818", int64(24)}, {"1903e8", int64(1000)},
		{"1a000f4240", int64(1000000)}, {"1b000000e8d4a51000", int64(1000000000000)},
		{"20", int64(-1)}, {"3863", int64(-100)}, {"3903e7", int64(-1000)},
		{"40", []byte{}}, {"4401020304", []byte{1, 2, 3, 4}},
		{"60", ""}, {"6161", "a"}, {"6449455446", "IETF"}, {"62c3bc", "ü"},
		{"80", []any{}}, {"83010203", []any{int64(1), int64(2), int64(3)}},
		{"8301820203820405", []any{int64(1), []any{int64(2), int64(3)}, []any{int64(4), int64(5)}}},
		{"a0", map[any]any{}}, {"a201020304", map[any]any{int64(1): int64(2), int64(3): int64(4)}},
		{"a26161016162820203", map[any]any{"a": int64(1), "b": []any{int64(2), int64(3)}}},
		{"f4", false}, {"f5", true}, {"f6", nil},
		{"f93c00", 1.0}, {"f97bff", 65504.0}, {"f90001", 5.960464477539063e-08}, {"fa47c35000", 100000.0},
		{"fb3ff199999999999a", 1.1}, {"f9c400", -4.0},
		{"c11a514b67b0", Tag{Number: 1, Value: int64(1363896240)}},
	}
	for _, c := range cases {
		b, _ := hex.DecodeString(c.hex)
		got, err := Decode(b)
		if err != nil {
			t.Errorf("%s: %v", c.hex, err)
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %#v want %#v", c.hex, got, c.want)
		}
	}
	b, _ := hex.DecodeString("f97c00")
	if v, _ := Decode(b); !math.IsInf(v.(float64), 1) {
		t.Error("f97c00 should be +Inf")
	}
}

func TestRejects(t *testing.T) {
	for name, h := range map[string]string{
		"indefinite bytes":   "5f42010243030405ff",
		"indefinite array":   "9f018202039f0405ffff",
		"indefinite map":     "bf61610161629f0203ffff",
		"duplicate key":      "a201020103",
		"array map key":      "a1800102",
		"truncated":          "1903",
		"short bytes":        "4401",
		"trailing":           "0000",
		"huge array":         "9bffffffffffffffff",
		"uint out of range":  "1bffffffffffffffff",
		"invalid utf8":       "62c328",
		"reserved info":      "1c",
		"undefined simple":   "f7",
		"break outside item": "ff",
		"empty":              "",
	} {
		b, _ := hex.DecodeString(h)
		if _, err := Decode(b); err == nil {
			t.Errorf("%s (%s): accepted", name, h)
		}
	}
	// Deep nesting, of everything that holds another item: MaxDepth levels
	// decode, one more does not, nor does as long a run as a request holds.
	for name, level := range map[string]string{"arrays": "\x81", "map values": "\xa1\x00", "tags": "\xc1", "tags in arrays": "\x81\xc1"} {
		per := strings.Count(level, "\x81") + strings.Count(level, "\xc1") + strings.Count(level, "\xa1")
		if _, err := Decode([]byte(strings.Repeat(level, MaxDepth/per) + "\x00")); err != nil {
			t.Errorf("%s nested %d deep: %v", name, MaxDepth, err)
		}
		for _, n := range []int{MaxDepth/per + 1, 48 << 10 / len(level)} {
			if _, err := Decode([]byte(strings.Repeat(level, n) + "\x00")); err == nil {
				t.Errorf("%s nested %d deep: accepted", name, n*per)
			}
		}
	}
}

// Finding #68: every array and map reserved room for the count it declared
// before reading an item, so nested containers that each claimed all that
// was left made a 48 KiB input cost about 270 times its size (13.4 MB), in
// a request anyone can send (the extensions of a sign-in assertion).
func TestDeclaredCountsDontPreallocate(t *testing.T) {
	const size = 48 << 10
	nested := func(major byte) []byte {
		var in []byte
		for range MaxDepth + 1 { // the deepest nesting the decoder follows
			n := min(size-len(in)-3, MaxItems-1)
			if major == 0xa0 {
				n /= 2
				in = append(in, 0xb9, byte(n>>8), byte(n), 0x00) // a map of n pairs; its first key is 0
				continue
			}
			in = append(in, 0x99, byte(n>>8), byte(n)) // an array of n items
		}
		return in // and nothing for the innermost to hold
	}
	for name, in := range map[string][]byte{"arrays": nested(0x80), "maps": nested(0xa0)} {
		in = append(in, make([]byte, size-len(in))...)[:size]
		// Each container declares more than its input can hold once the
		// ones inside it took theirs, so decoding fails; what matters is
		// what it allocated on the way.
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := Decode(in)
		runtime.ReadMemStats(&after)
		if err == nil {
			t.Errorf("%s: an input whose containers overrun it was accepted", name)
		}
		if got := after.TotalAlloc - before.TotalAlloc; got > 4*size {
			t.Errorf("%s: decoding %d bytes allocated %d (%dx): declared counts must not be reserved up front", name, size, got, got/size)
		}
	}
	// Large containers still decode: they grow as their items arrive.
	big := append([]byte{0x99, 0x27, 0x10}, make([]byte, 10000)...) // 10,000 zeros
	v, err := Decode(big)
	if a, ok := v.([]any); err != nil || !ok || len(a) != 10000 {
		t.Fatalf("an array of 10,000 items: %T %v", v, err)
	}
}

func TestDecodeFirst(t *testing.T) {
	b, _ := hex.DecodeString("a10102ff00")
	v, rest, err := DecodeFirst(b)
	if err != nil || len(rest) != 2 || rest[0] != 0xff {
		t.Fatalf("%v %x %v", v, rest, err)
	}
	m, _ := Map(v)
	if i, err := Int(m, 1); err != nil || i != 2 {
		t.Fatalf("Int helper: %v %v", i, err)
	}
}

func FuzzDecode(f *testing.F) {
	for _, h := range []string{"a201020304", "8301820203820405", "c11a514b67b0", "f93c00", "a26161016162820203"} {
		b, _ := hex.DecodeString(h)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		v, rest, err := DecodeFirst(b)
		if err != nil {
			return
		}
		if len(rest) > len(b) {
			t.Fatal("rest longer than input")
		}
		_ = v
	})
}
