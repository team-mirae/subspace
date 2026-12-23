// SPDX-License-Identifier: BSD-2-Clause

// Command reldelta prints a release delta (10 §4.4, "SSDELTA1") written by
// hand with every kind of step, one made by upstream, and deltas that must be
// refused. They are applied by an independent implementation of the text and
// by upstream core/release at commit 70205de (tag v0.5.21).
//
//	go run .     print the vectors (compare with expected-output.txt)
package main

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/team-mirae/subspace/core/release"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func check(ok bool, what string) {
	if !ok {
		panic(what)
	}
}

func hx(b []byte) string     { return hex.EncodeToString(b) }
func sha(b []byte) string    { h := sha256.Sum256(b); return hx(h[:]) }
func uv(x uint64) []byte     { return binary.AppendUvarint(nil, x) }
func cat(p ...[]byte) []byte { return bytes.Join(p, nil) }

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	must(err)
	return b
}

// zz is a varint: the uvarint of the zigzag form.
func zz(x int64) []byte {
	if x < 0 {
		return uv(uint64(-x)*2 - 1)
	}
	return uv(uint64(x) * 2)
}

// stored is a raw DEFLATE stream of one stored block (RFC 1951 §3.2.4): the
// header 01, the length and its complement (2 bytes each, little-endian),
// the bytes. Any DEFLATE stream of the same bytes is as good.
func stored(b []byte) []byte {
	n := uint16(len(b))
	return cat([]byte{1, byte(n), byte(n >> 8), byte(^n), byte(^n >> 8)}, b)
}

func file(size uint64, sections ...[]byte) []byte {
	out := cat([]byte("SSDELTA1"), uv(size))
	for _, s := range sections {
		out = append(out, uv(uint64(len(s)))...)
	}
	return cat(out, cat(sections...))
}

// apply is 10 §4.4.2.
func apply(old, delta []byte, size uint64) ([]byte, error) {
	if !bytes.HasPrefix(delta, []byte("SSDELTA1")) {
		return nil, errors.New("another magic")
	}
	rest := delta[8:]
	number := func() (uint64, bool) {
		v, n := binary.Uvarint(rest)
		if n <= 0 {
			return 0, false
		}
		rest = rest[n:]
		return v, true
	}
	if n, ok := number(); !ok || n != size {
		return nil, errors.New("another size than the manifest's")
	}
	var lens [4]uint64
	for i := range lens {
		var ok bool
		if lens[i], ok = number(); !ok {
			return nil, errors.New("a number cut short")
		}
	}
	var s [4]*bytes.Reader // the sections, decompressed as far as they go
	var broken [4]bool
	for i, n := range lens {
		if n > uint64(len(rest)) {
			return nil, errors.New("a section longer than what is left")
		}
		b, err := io.ReadAll(flate.NewReader(bytes.NewReader(rest[:n])))
		s[i], broken[i], rest = bytes.NewReader(b), err != nil, rest[n:]
	}
	const steps, gaps, diffs, fresh = 0, 1, 2, 3
	var gap uint64
	noMore := false // gaps has ended
	nextGap := func() bool {
		if s[gaps].Len() == 0 && !broken[gaps] {
			noMore = true
			return true
		}
		v, err := binary.ReadUvarint(s[gaps])
		gap = v
		return err == nil
	}
	if !nextGap() {
		return nil, errors.New("gaps cut short")
	}
	var out []byte
	pos, left := int64(0), size
	for left > 0 {
		seek, err1 := binary.ReadVarint(s[steps])
		cp, err2 := binary.ReadUvarint(s[steps])
		ins, err3 := binary.ReadUvarint(s[steps])
		if err1 != nil || err2 != nil || err3 != nil {
			return nil, errors.New("steps cut short")
		}
		if seek < -pos || seek > int64(len(old))-pos {
			return nil, errors.New("a position outside the old file")
		}
		pos += seek
		if cp == 0 && ins == 0 {
			return nil, errors.New("a step that does nothing")
		}
		if cp > left || ins > left-cp {
			return nil, errors.New("more than size")
		}
		if cp > uint64(int64(len(old))-pos) {
			return nil, errors.New("a copy past the end of the old file")
		}
		for i := range int64(cp) {
			b := old[pos+i]
			if !noMore {
				if gap > 0 {
					gap--
				} else {
					d, err := s[diffs].ReadByte()
					if err != nil {
						return nil, errors.New("diffs cut short")
					}
					b += d
					if !nextGap() {
						return nil, errors.New("gaps cut short")
					}
				}
			}
			out = append(out, b)
		}
		pos += int64(cp)
		b := make([]byte, ins)
		if _, err := io.ReadFull(s[fresh], b); err != nil {
			return nil, errors.New("fresh cut short")
		}
		out = append(out, b...)
		left -= cp + ins
	}
	return out, nil
}

func upstream(old, delta []byte, size int64) ([]byte, error) {
	var w bytes.Buffer
	err := release.ApplyDelta(&w, bytes.NewReader(old), int64(len(old)), delta, size)
	return w.Bytes(), err
}

func main() {
	old := []byte("subspace 1: the quick brown fox jumps over the lazy dog; ABCDEFGHIJKLMNOP; end")
	want := []byte("subspace 2: ABCDEFGHijKLMNOP; over the lazy cat; new text at last; the quick brown fox")
	fmt.Println("=== the files (ASCII)")
	fmt.Printf("old (%d) %q\n", len(old), old)
	fmt.Println("old_hex", hx(old))
	fmt.Println("Subspace-Delta-From:", sha(old))
	fmt.Printf("new (%d) %q\n", len(want), want)
	fmt.Println("new_hex", hx(want))
	fmt.Println("new_sha256 (what the signed manifest would say)", sha(want))

	// ---- by hand
	type step struct {
		seek      int64
		copy, ins uint64
		fresh     string
		what      string
	}
	steps := []step{
		{0, 12, 0, "", "from the start; one byte differs: '1' + 1 = '2'"},
		{45, 18, 0, "", "forward; two bytes differ: 'I', 'J' + 0x20"},
		{-37, 14, 4, "cat;", "back; then new bytes"},
		{0, 0, 19, " new text at last; ", "new bytes only"},
		{-40, 19, 0, "", "back, over a part that was used already"},
	}
	fmt.Println("=== a delta written by hand")
	var s1, fresh []byte
	pos := int64(0)
	var copied []byte
	for i, s := range steps {
		b := cat(zz(s.seek), uv(s.copy), uv(s.ins))
		pos += s.seek
		fmt.Printf("step %d  seek %-4d copy %-3d insert %-3d %-10s old[%d:%d] = %q  fresh %q   # %s\n", i+1, s.seek, s.copy, s.ins, hx(b), pos, pos+int64(s.copy), old[pos:pos+int64(s.copy)], s.fresh, s.what)
		copied = append(copied, old[pos:pos+int64(s.copy)]...)
		pos += int64(s.copy)
		s1, fresh = append(s1, b...), append(fresh, s.fresh...)
	}
	fmt.Printf("all copied bytes end to end (%d) %q\n", len(copied), copied)
	fmt.Println("of them these differ, counted from 0: number 9 (after 9 equal ones), number 20 (after 10 more), number 21 (after 0 more)")
	s2, s3 := cat(uv(9), uv(10), uv(0)), []byte{1, 0x20, 0x20}
	fmt.Println("steps", hx(s1))
	fmt.Println("gaps ", hx(s2))
	fmt.Println("diffs", hx(s3))
	fmt.Printf("fresh %s %q\n", hx(fresh), fresh)
	fmt.Println("each section here is one stored DEFLATE block: 01 | length (2, little-endian) | its complement (2) | the bytes")
	size := uint64(len(want))
	byHand := file(size, stored(s1), stored(s2), stored(s3), stored(fresh))
	good := func(name string, d []byte) {
		got, err := apply(old, d, size)
		must(err)
		check(bytes.Equal(got, want), name+": "+string(got))
		got, err = upstream(old, d, int64(size))
		must(err)
		check(bytes.Equal(got, want), name+": upstream")
	}
	good("by hand", byHand)
	fmt.Printf("delta (%d) %s\n", len(byHand), hx(byHand))
	fmt.Println("applied: the new file; SHA-256", sha(want))
	good("bytes after the sections", append(bytes.Clone(byHand), "ignored"...))
	fmt.Println("with bytes after the fourth section: the same file")
	long := cat([]byte("SSDELTA1"), []byte{byHand[8] | 0x80, 0}, byHand[9:])
	good("a number longer than needed", long)
	fmt.Println("with the size written as", hx(long[8:10]), "(longer than needed): the same file")

	// ---- made by upstream
	fmt.Println("=== a delta made by upstream (release.MakeDelta; compressed sections. The bytes depend on the compressor's version, what they make doesn't)")
	bigOld, bigNew := program(1), program(2)
	good2 := func(d []byte) {
		got, err := apply(bigOld, d, uint64(len(bigNew)))
		must(err)
		check(bytes.Equal(got, bigNew), "upstream's delta, applied here")
		got, err = upstream(bigOld, d, int64(len(bigNew)))
		must(err)
		check(bytes.Equal(got, bigNew), "upstream's delta")
	}
	good2(release.MakeDelta(bigOld, bigNew))
	d := unhex(madeByUpstream)
	good2(d)
	fmt.Println("the files: program(1) and program(2); program(v) is, for i = 0, 1, ... 59 in order, the 32 bytes SHA-256(\"block <i in decimal>\")")
	fmt.Println("  followed by the 4-byte little-endian number 0x1000*v + 64*i; for v = 2, before block 20 also the 13 bytes \"inserted here\"")
	fmt.Println("old", len(bigOld), "bytes, SHA-256", sha(bigOld))
	fmt.Println("new", len(bigNew), "bytes, SHA-256", sha(bigNew))
	fmt.Printf("delta (%d) %s\n", len(d), hx(d))
	rest := d[8:]
	n, l := binary.Uvarint(rest)
	rest = rest[l:]
	fmt.Print("size ", n, "; sections compressed")
	var lens [4]uint64
	for i := range lens {
		lens[i], l = binary.Uvarint(rest)
		rest = rest[l:]
		fmt.Print(" ", lens[i])
	}
	fmt.Println()
	for i, name := range []string{"steps", "gaps ", "diffs", "fresh"} {
		b, err := io.ReadAll(flate.NewReader(bytes.NewReader(rest[:lens[i]])))
		must(err)
		rest = rest[lens[i]:]
		fmt.Printf("%s decompressed (%d) %s\n", name, len(b), hx(b))
	}

	// ---- refused
	fmt.Println("=== refused (old as in the delta by hand; size is what the manifest says)")
	bad := func(name string, d []byte, size uint64) {
		_, err := apply(old, d, size)
		_, uerr := upstream(old, d, int64(size))
		check(err != nil && uerr != nil, name)
		fmt.Printf("%-48s size %-3d %-36s %s\n", name, size, err, hx(d))
	}
	e := func(b []byte) []byte { return stored(b) }
	bad("another magic", cat([]byte("SSDELTA2"), byHand[8:]), size)
	bad("cut short in the header", byHand[:10], size)
	bad("cut short in the last section", byHand[:len(byHand)-1], size)
	bad("the manifest says one byte more", byHand, size+1)
	bad("a position before the start", file(3, e(cat(zz(-1), uv(3), uv(0))), e(nil), e(nil), e(nil)), 3)
	bad("a position past the end", file(3, e(cat(zz(int64(len(old))+1), uv(0), uv(3))), e(nil), e(nil), e([]byte("abc"))), 3)
	bad("a copy past the end", file(3, e(cat(zz(int64(len(old))-2), uv(3), uv(0))), e(nil), e(nil), e(nil)), 3)
	bad("a step that does nothing", file(3, e(cat(zz(0), uv(0), uv(0), zz(0), uv(3), uv(0))), e(nil), e(nil), e(nil)), 3)
	bad("a copy of more than size", file(3, e(cat(zz(0), uv(4), uv(0))), e(nil), e(nil), e(nil)), 3)
	bad("copy and insert together more than size", file(3, e(cat(zz(0), uv(2), uv(2))), e(nil), e(nil), e([]byte("ab"))), 3)
	bad("steps end too early", file(4, e(cat(zz(0), uv(3), uv(0))), e(nil), e(nil), e(nil)), 4)
	bad("a gap and no diff for it", file(3, e(cat(zz(0), uv(3), uv(0))), e(uv(1)), e(nil), e(nil)), 3)
	bad("a gap cut short", file(3, e(cat(zz(0), uv(3), uv(0))), e([]byte{0x80}), e([]byte{1}), e(nil)), 3)
	bad("gaps break off after the last byte that differs", file(3, e(cat(zz(0), uv(3), uv(0))), e([]byte{2, 0x80}), e([]byte{1}), e(nil)), 3)
	bad("gaps of zero bytes: no DEFLATE stream", file(3, e(cat(zz(0), uv(3), uv(0))), nil, e(nil), e(nil)), 3)
	bad("fresh ends too early", file(3, e(cat(zz(0), uv(0), uv(3))), e(nil), e(nil), e([]byte("ab"))), 3)
	bad("a section that is no DEFLATE stream", file(3, []byte{0xff}, e(nil), e(nil), e(nil)), 3)
	{ // well-formed, and makes another file: only the manifest's hash says so
		d := file(size, stored(s1), stored(s2), stored([]byte{2, 0x20, 0x20}), stored(fresh))
		got, err := apply(old, d, size)
		must(err)
		up, err := upstream(old, d, int64(size))
		must(err)
		check(bytes.Equal(got, up) && !bytes.Equal(got, want), "wrong result")
		fmt.Println("a well-formed delta that makes another file: SHA-256", sha(got), "is not the manifest's; discard it and download the whole file")
		fmt.Println("  ", hx(d))
	}
	fmt.Println("ALL CROSS-CHECKS PASSED")
}

func program(v uint32) []byte {
	var out []byte
	for i := range uint32(60) {
		if v == 2 && i == 20 {
			out = append(out, "inserted here"...)
		}
		h := sha256.Sum256(fmt.Appendf(nil, "block %d", i))
		out = binary.LittleEndian.AppendUint32(append(out, h[:]...), 0x1000*v+64*i)
	}
	return out
}

// madeByUpstream is release.MakeDelta(program(1), program(2)) with go1.27.5.
const madeByUpstream = "535344454c544131fd100b07061062b8c0cacbb0809b0130005254261f00060012a000000600cacc2b4e2d2a494d51c8482d4a050c00"
