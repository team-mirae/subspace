// SPDX-License-Identifier: BSD-2-Clause

package release

import (
	"bufio"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"slices"
)

// A delta makes one release binary from another. Two releases a few commits
// apart are mostly the same program, moved: the same bytes at another
// offset, but for the addresses and relative jumps in them, which differ by
// a little. So a delta says which stretches of the old file to take, what
// to add to the few bytes of them that differ, and what is new. It is about
// a seventh of the gzip-compressed binary, and less after a small change
// (docs/spec.md §8).
//
// A delta is not signed and needs no signature: what it makes is checked
// against the signed manifest, as a full download is (File.Check).
//
// The format, with the variable-length integers of encoding/binary:
//
//	"SSDELTA1"
//	uvarint      size of the new file
//	4 × uvarint  length of each of the sections, which follow:
//
// four raw DEFLATE streams (RFC 1951), read side by side.
//
//	steps  (varint seek, uvarint copy, uvarint insert), until the new file
//	       is complete: move the position in the old file, 0 at first, by
//	       seek; take copy bytes from there and move past them; then insert
//	       bytes from fresh. copy and insert are never both 0.
//	gaps   for each copied byte that differs from the old one (all copies
//	       end to end), how many before it don't: uvarint
//	diffs  for each of them, what to add to the old byte, modulo 256
//	fresh  the inserted bytes
const deltaMagic = "SSDELTA1"

// The sections of a delta.
const (
	deltaSteps = iota
	deltaGaps
	deltaDiffs
	deltaFresh
	deltaSections
)

// ErrDelta is a delta that can't be applied: it is malformed, or not one for
// this file.
var ErrDelta = errors.New("release: malformed delta")

// ApplyDelta writes to w what delta makes of old, a file of oldSize bytes.
// Without an error it has written exactly size bytes; whether they are the
// right ones is for the caller to check (File.Check). It never writes more,
// whatever the delta says, never reads outside of old, and does at most size
// steps.
func ApplyDelta(w io.Writer, old io.ReaderAt, oldSize int64, delta []byte, size int64) error {
	rest, ok := bytes.CutPrefix(delta, []byte(deltaMagic))
	if !ok {
		return ErrDelta
	}
	number := func() (uint64, bool) {
		v, n := binary.Uvarint(rest)
		if n <= 0 {
			return 0, false
		}
		rest = rest[n:]
		return v, true
	}
	if n, ok := number(); !ok || size < 0 || n != uint64(size) {
		return ErrDelta
	}
	var lens [deltaSections]uint64
	for i := range lens {
		if lens[i], ok = number(); !ok {
			return ErrDelta
		}
	}
	var in [deltaSections]*bufio.Reader
	for i, n := range lens {
		if n > uint64(len(rest)) {
			return ErrDelta
		}
		in[i] = bufio.NewReader(flate.NewReader(bytes.NewReader(rest[:n])))
		rest = rest[n:]
	}

	// gap is how many copied bytes come before the next one that differs.
	// After the last of those there is none: the gaps have ended.
	var gap uint64
	nextGap := func() bool {
		v, err := binary.ReadUvarint(in[deltaGaps])
		if err == io.EOF {
			v, err = math.MaxUint64, nil
		}
		gap = v
		return err == nil
	}
	if !nextGap() {
		return ErrDelta
	}
	out := bufio.NewWriterSize(w, 64<<10)
	buf := make([]byte, 64<<10)
	pos := int64(0) // in old
	for left := uint64(size); left > 0; {
		seek, err1 := binary.ReadVarint(in[deltaSteps])
		copied, err2 := binary.ReadUvarint(in[deltaSteps])
		inserted, err3 := binary.ReadUvarint(in[deltaSteps])
		if err1 != nil || err2 != nil || err3 != nil || seek < -pos || seek > oldSize-pos {
			return ErrDelta
		}
		pos += seek
		if copied > left || inserted > left-copied || copied+inserted == 0 || copied > uint64(oldSize-pos) {
			return ErrDelta
		}
		left -= copied + inserted
		for copied > 0 {
			b := buf[:min(copied, uint64(len(buf)))]
			if n, err := old.ReadAt(b, pos); n < len(b) {
				return fmt.Errorf("release: reading the file a delta is for: %w", err)
			}
			pos += int64(len(b))
			copied -= uint64(len(b))
			at := uint64(0)
			for n := uint64(len(b)); gap < n-at; at++ {
				at += gap
				add, err := in[deltaDiffs].ReadByte()
				if err != nil || !nextGap() {
					return ErrDelta
				}
				b[at] += add
			}
			if gap != math.MaxUint64 {
				gap -= uint64(len(b)) - at
			}
			if _, err := out.Write(b); err != nil {
				return err
			}
		}
		for inserted > 0 {
			b := buf[:min(inserted, uint64(len(buf)))]
			if _, err := io.ReadFull(in[deltaFresh], b); err != nil {
				return ErrDelta
			}
			inserted -= uint64(len(b))
			if _, err := out.Write(b); err != nil {
				return err
			}
		}
	}
	return out.Flush()
}

// Making a delta, in three steps: find the stretches of new that are in old
// byte for byte (findRuns); of those, keep the ones worth it (chainRuns); and
// let the ones kept grow over the bytes between them (growRuns), which either
// differ a little from old at the same distance or are new.
const (
	// seedLen is the shortest stretch looked for.
	seedLen = 8
	// seedTries is how many places in old with the same seed are compared,
	// the last ones first.
	seedTries = 16
	seedBits  = 21 // of the table of seeds
	// stepCost is what a step costs, in bytes copied right that it takes to
	// make up for it.
	stepCost = 16
	// maxBridge is the widest gap between two runs at the same distance that
	// is looked at for joining them.
	maxBridge = 16 << 10
)

// run is a stretch of new and where it comes from: new[at:end] is
// old[at+shift:end+shift], but for the bytes that differ.
type run struct{ at, end, shift int }

// MakeDelta returns a delta that makes new from old (see ApplyDelta).
func MakeDelta(old, new []byte) []byte {
	runs := growRuns(old, new, chainRuns(old, new, findRuns(old, new)))
	if len(runs) == 0 || runs[0].at > 0 { // what comes before the first run
		runs = append([]run{{}}, runs...)
	}
	var steps, gaps, diffs, fresh []byte
	gap, pos := 0, 0
	for i, r := range runs {
		next := len(new)
		if i+1 < len(runs) {
			next = runs[i+1].at
		}
		steps = binary.AppendVarint(steps, int64(r.at+r.shift-pos))
		steps = binary.AppendUvarint(steps, uint64(r.end-r.at))
		steps = binary.AppendUvarint(steps, uint64(next-r.end))
		pos = r.end + r.shift
		for n := r.at; n < r.end; n++ {
			d := new[n] - old[n+r.shift]
			if d == 0 {
				gap++
				continue
			}
			gaps, diffs = binary.AppendUvarint(gaps, uint64(gap)), append(diffs, d)
			gap = 0
		}
		fresh = append(fresh, new[r.end:next]...)
	}

	out := binary.AppendUvarint([]byte(deltaMagic), uint64(len(new)))
	var body bytes.Buffer
	for _, s := range [deltaSections][]byte{steps, gaps, diffs, fresh} {
		was := body.Len()
		zw, _ := flate.NewWriter(&body, flate.BestCompression)
		zw.Write(s)
		zw.Close()
		out = binary.AppendUvarint(out, uint64(body.Len()-was))
	}
	return append(out, body.Bytes()...)
}

// findRuns returns stretches of new, in order and apart from each other,
// that are somewhere in old byte for byte.
func findRuns(old, new []byte) []run {
	if len(old) < seedLen {
		return nil
	}
	seed := func(b []byte) uint64 {
		return binary.LittleEndian.Uint64(b) * 0x9e3779b97f4a7c15 >> (64 - seedBits)
	}
	// The places with the same seed: the last one, and from each the one
	// before it. Both hold a place + 1; 0 is none.
	last, before := make([]int32, 1<<seedBits), make([]int32, len(old))
	for p := 0; p+seedLen <= len(old); p++ {
		s := seed(old[p:])
		before[p], last[s] = last[s], int32(p+1)
	}
	var runs []run
	shift, done := 0, 0
	for at := 0; at+seedLen <= len(new); {
		var best run
		length := 0
		// The distance of the run before is preferred: it takes no step.
		if p := at + shift; p >= 0 && p < len(old) {
			if n := common(new[at:], old[p:]); n >= seedLen {
				best, length = run{at, at + n, shift}, n+stepCost
			}
		}
		for p, try := last[seed(new[at:])], 0; p > 0 && try < seedTries; p, try = before[p-1], try+1 {
			if n := common(new[at:], old[p-1:]); n >= seedLen && n > length {
				best, length = run{at, at + n, int(p) - 1 - at}, n
			}
		}
		if length == 0 {
			at++
			continue
		}
		for best.at > done && best.at+best.shift > 0 && new[best.at-1] == old[best.at+best.shift-1] {
			best.at--
		}
		runs = append(runs, best)
		at, done, shift = best.end, best.end, best.shift
	}
	return runs
}

// common is how many bytes a and b have in common at their start.
func common(a, b []byte) int {
	n, i := min(len(a), len(b)), 0
	for ; i+8 <= n; i += 8 {
		if x := binary.LittleEndian.Uint64(a[i:]) ^ binary.LittleEndian.Uint64(b[i:]); x != 0 {
			return i + bits.TrailingZeros64(x)/8
		}
	}
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

// chainRuns picks the runs a delta is best made of. Many short ones are
// there by chance: taking them costs a step there and a step back, where
// staying at the distance of the runs around them costs the bytes that
// differ. The best choice ending in each run comes from the best one ending
// in a run before it, which is either the last one at the same distance (the
// bytes between count for what they are) or any other (a step).
func chainRuns(old, new []byte, runs []run) []run {
	type link struct {
		score  int64
		prev   int
		joined bool // to prev, over the bytes between
	}
	links := make([]link, len(runs))
	top, best := -1, int64(0) // the best choice so far: the run it ends in (none) and its score
	same := map[int]int{}     // the last run at each distance
	for i, r := range runs {
		l := link{score: best - stepCost, prev: top}
		if j, ok := same[r.shift]; ok && r.at-runs[j].end <= maxBridge {
			score := links[j].score
			for n := runs[j].end; n < r.at; n++ {
				score += worth(old, new, n, r.shift)
			}
			if score >= l.score {
				l = link{score, j, true}
			}
		}
		l.score += int64(r.end - r.at)
		links[i] = l
		same[r.shift] = i
		if l.score > best {
			top, best = i, l.score
		}
	}
	var picked []run
	for i := top; i >= 0; i = links[i].prev {
		r := runs[i]
		for links[i].joined {
			i = links[i].prev
			r.at = runs[i].at
		}
		picked = append(picked, r)
	}
	slices.Reverse(picked)
	return picked
}

// worth is what copying new[n] from old at a distance is worth against
// sending it: 1 when the bytes are the same, -1 when they differ. Where old
// has no such byte it is so much less that no copy reaches there.
func worth(old, new []byte, n, shift int) int64 {
	switch p := n + shift; {
	case p < 0 || p >= len(old):
		return -1 << 32
	case old[p] == new[n]:
		return 1
	}
	return -1
}

// growRuns gives the bytes between each two runs to the one before, to the
// one after, or to neither (they are sent), whichever is worth most.
func growRuns(old, new []byte, runs []run) []run {
	for i := 0; i <= len(runs); i++ {
		from, to := 0, len(new)
		if i > 0 {
			from = runs[i-1].end
		}
		if i < len(runs) {
			to = runs[i].at
		}
		// The run before grows up to a, the one after down to b: a <= b.
		// before is what the first is worth, and after what the second is.
		after := int64(0)
		for n := from; n < to && i < len(runs); n++ {
			after += worth(old, new, n, runs[i].shift)
		}
		a, b, best := from, from, after
		grown, before, score := from, int64(0), int64(0) // the best end of the run before, up to n
		for n := from; n < to; n++ {
			if i > 0 {
				if score += worth(old, new, n, runs[i-1].shift); score > before {
					grown, before = n+1, score
				}
			}
			if i < len(runs) {
				after -= worth(old, new, n, runs[i].shift)
			}
			if before+after > best {
				a, b, best = grown, n+1, before+after
			}
		}
		if i > 0 {
			runs[i-1].end = a
		}
		if i < len(runs) {
			runs[i].at = b
		}
	}
	return runs
}
