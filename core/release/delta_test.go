// SPDX-License-Identifier: BSD-2-Clause

package release

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"runtime"
	"testing"
)

// program makes something like a compiled program out of functions, each a
// seed: code that is the same wherever the function ends up, with a relative
// call to another function every few instructions, which is not.
func program(functions []uint64) []byte {
	starts := make([]int, len(functions)+1)
	for i, f := range functions {
		starts[i+1] = starts[i] + 4*(20+int(f%200))
	}
	out := make([]byte, 0, starts[len(functions)])
	for i, f := range functions {
		rng := rand.New(rand.NewPCG(f, 0))
		for len(out) < starts[i+1] {
			word := rng.Uint32() & 0x00ffffff
			if rng.IntN(8) == 0 {
				// Which function is called depends on the caller alone, as
				// long as the calls stay within the functions both have.
				word = 0x94000000 | uint32(starts[rng.IntN(100)]-len(out))>>2&0x00ffffff
			}
			out = binary.LittleEndian.AppendUint32(out, word)
		}
	}
	return out
}

func deflated(b []byte) int {
	var z bytes.Buffer
	zw, _ := flate.NewWriter(&z, flate.BestCompression)
	zw.Write(b)
	zw.Close()
	return z.Len()
}

func apply(old, delta []byte, size int) ([]byte, error) {
	var out bytes.Buffer
	err := ApplyDelta(&out, bytes.NewReader(old), int64(len(old)), delta, int64(size))
	return out.Bytes(), err
}

// Two versions of a program, with functions added, removed and changed at a
// few places: the delta gives the new one, checks out against its manifest
// entry, and is a small part of what sending the new one takes.
func TestDeltaOfAProgram(t *testing.T) {
	functions := make([]uint64, 2000)
	for i := range functions {
		functions[i] = uint64(i) * 7919
	}
	old := program(functions)
	changed := append([]uint64{}, functions...)
	changed = append(changed[:1500], changed[1510:]...)                         // removed
	changed = append(changed[:900], append([]uint64{1e6}, changed[900:]...)...) // added
	changed[300]++                                                              // another size, other code
	new := program(changed)

	delta := MakeDelta(old, new)
	got, err := apply(old, delta, len(new))
	if err != nil || !bytes.Equal(got, new) {
		t.Fatalf("the delta doesn't give the new file: %v", err)
	}
	sum := sha256.Sum256(new)
	if err := (File{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(new))}).Check(bytes.NewReader(got)); err != nil {
		t.Fatal(err)
	}
	if full := deflated(new); len(delta) > full/5 {
		t.Errorf("the delta is %d bytes, the compressed file %d", len(delta), full)
	}
	// Applied to another file it gives an error or a file that isn't the
	// new one, which is for File.Check to find.
	if got, err := apply(new, delta, len(new)); err == nil && bytes.Equal(got, new) {
		t.Error("the delta gave the new file from another one")
	}
}

func TestDeltaEdges(t *testing.T) {
	text := bytes.Repeat([]byte("0123456789abcdef-"), 50)
	far := append(append([]byte("something else in front "), text...), "and behind"...)
	for name, c := range map[string][2][]byte{
		"both empty":         {nil, nil},
		"from nothing":       {nil, text},
		"to nothing":         {text, nil},
		"the same":           {text, text},
		"shorter than seeds": {[]byte("abc"), []byte("abd")},
		"nothing in common":  {bytes.Repeat([]byte{1}, 500), bytes.Repeat([]byte{2}, 300)},
		"the middle":         {far, text},
		"around it":          {text, far},
		"the end only":       {text, text[len(text)-20:]},
		"halves swapped":     {text, append(append([]byte{}, far[400:]...), far[:400]...)},
		"larger than a copy": {bytes.Repeat(text, 200), append([]byte{'x'}, bytes.Repeat(text, 201)...)},
	} {
		delta := MakeDelta(c[0], c[1])
		if got, err := apply(c[0], delta, len(c[1])); err != nil || !bytes.Equal(got, c[1]) {
			t.Errorf("%s: %d bytes, want %d: %v", name, len(got), len(c[1]), err)
		}
	}
}

// deltaOf writes a delta with these steps, gaps, diffs and fresh bytes.
func deltaOf(size uint64, steps []int64, gaps []uint64, diffs, fresh []byte) []byte {
	var s, g []byte
	for i, v := range steps {
		if i%3 == 0 {
			s = binary.AppendVarint(s, v)
		} else {
			s = binary.AppendUvarint(s, uint64(v))
		}
	}
	for _, v := range gaps {
		g = binary.AppendUvarint(g, v)
	}
	out := binary.AppendUvarint([]byte(deltaMagic), size)
	var body bytes.Buffer
	for _, b := range [][]byte{s, g, diffs, fresh} {
		was := body.Len()
		zw, _ := flate.NewWriter(&body, flate.BestSpeed)
		zw.Write(b)
		zw.Close()
		out = binary.AppendUvarint(out, uint64(body.Len()-was))
	}
	return append(out, body.Bytes()...)
}

// The format as it is documented, and what is refused: a delta comes from
// the network and is read before anything vouches for it.
func TestApplyDelta(t *testing.T) {
	old := []byte("the old file")
	good := deltaOf(12, []int64{4, 3, 2, -7, 4, 3}, []uint64{1, 1}, []byte{'x' - 'l', 256 + 'T' - 't'}, []byte("+++++"))
	// "old" with its l changed, two inserted, "the " with its t changed, three inserted.
	if got, err := apply(old, good, 12); err != nil || string(got) != "oxd++The +++" {
		t.Fatalf("got %q, %v", got, err)
	}
	bad := map[string][]byte{
		"empty":                    nil,
		"another format":           append([]byte("SSDELTA2"), good[8:]...),
		"no more than the magic":   []byte(deltaMagic),
		"a section past the end":   good[:len(good)-1],
		"another size":             deltaOf(13, []int64{0, 0, 12}, nil, nil, make([]byte, 20)),
		"steps that end early":     deltaOf(12, []int64{0, 5, 0}, nil, nil, nil),
		"a step cut short":         deltaOf(12, []int64{0, 12}, nil, nil, nil),
		"a step of nothing":        deltaOf(12, []int64{0, 0, 0, 0, 12, 0}, nil, nil, nil),
		"more copied than asked":   deltaOf(12, []int64{0, 5, 0, -5, 8, 0}, nil, nil, nil),
		"more inserted than asked": deltaOf(12, []int64{0, 5, 8}, nil, nil, make([]byte, 8)),
		"a length that wraps":      deltaOf(12, []int64{0, 4, -4, 0, 12, 0}, nil, nil, nil),
		"a copy past the end":      deltaOf(12, []int64{1, 12, 0}, nil, nil, nil),
		"a seek before the start":  deltaOf(12, []int64{-1, 12, 0}, nil, nil, nil),
		"a seek past the end":      deltaOf(12, []int64{13, 0, 12}, nil, nil, make([]byte, 12)),
		"a seek that wraps":        deltaOf(12, []int64{1, 1, 0, 1<<63 - 1, 11, 0}, nil, nil, nil),
		"too few diffs":            deltaOf(12, []int64{0, 12, 0}, []uint64{3, 3}, []byte{1}, nil),
		"too few fresh bytes":      deltaOf(12, []int64{0, 4, 8}, nil, nil, make([]byte, 7)),
	}
	for name, delta := range bad {
		if got, err := apply(old, delta, 12); !errors.Is(err, ErrDelta) || len(got) > 12 {
			t.Errorf("%s: wrote %d bytes, %v; want ErrDelta", name, len(got), err)
		}
	}
	// A file that is shorter than it was said to be.
	var out bytes.Buffer
	if err := ApplyDelta(&out, bytes.NewReader(old[:5]), 12, deltaOf(12, []int64{0, 12, 0}, nil, nil, nil), 12); err == nil {
		t.Error("no error for a file cut short under it")
	}
	// What can't be written is an error too.
	if err := ApplyDelta(failing{}, bytes.NewReader(old), 12, good, 12); !errors.Is(err, io.ErrShortWrite) {
		t.Errorf("a failing writer: %v", err)
	}
}

// What a delta unpacks to is bounded by the file it is asked for, and not by
// what its sections hold: only as much of them is unpacked as the file takes.
func TestApplyDeltaUnpacksNoMoreThanItNeeds(t *testing.T) {
	const huge = 64 << 20
	old := []byte("the old file")
	bomb := deltaOf(12, []int64{0, 4, 8}, nil, nil, make([]byte, huge))
	if len(bomb) > huge/100 {
		t.Fatalf("the delta is %d bytes", len(bomb))
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := apply(old, bomb, 12)
	runtime.ReadMemStats(&after)
	if err != nil || !bytes.Equal(got, append([]byte("the "), make([]byte, 8)...)) {
		t.Fatalf("got %q, %v", got, err)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 4<<20 {
		t.Errorf("%d bytes allocated for a file of 12", n)
	}
}

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, io.ErrShortWrite }

// Whatever a delta says, applying it ends, within the size asked for.
func FuzzApplyDelta(f *testing.F) {
	old := bytes.Repeat([]byte("the old file "), 40)
	f.Add(MakeDelta(old, append([]byte("the new one: "), old[100:]...)), uint16(433))
	f.Add(deltaOf(12, []int64{4, 3, 2, -7, 4, 3}, []uint64{1, 2}, []byte{1, 2}, []byte("+++++")), uint16(12))
	f.Fuzz(func(t *testing.T, delta []byte, size uint16) {
		got, err := apply(old, delta, int(size))
		if len(got) > int(size) || err == nil && len(got) != int(size) {
			t.Fatalf("%d bytes for %d: %v", len(got), size, err)
		}
	})
}

// Every two files have a delta.
func FuzzDelta(f *testing.F) {
	f.Add([]byte("some old text to take from, long enough"), []byte("to take from some old text, long enough"))
	f.Add(bytes.Repeat([]byte{0}, 100), bytes.Repeat([]byte{0}, 101))
	f.Fuzz(func(t *testing.T, old, new []byte) {
		if got, err := apply(old, MakeDelta(old, new), len(new)); err != nil || !bytes.Equal(got, new) {
			t.Fatalf("%q from %q: got %q, %v", new, old, got, err)
		}
	})
}
