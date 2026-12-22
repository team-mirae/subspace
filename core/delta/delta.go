// SPDX-License-Identifier: BSD-2-Clause

// Package delta says how to make one byte string from another that is much
// like it: which parts of the old one to copy, and what is new. The master
// sends a node its next network map this way (docs/spec.md §10 "Network maps
// and sync"): most of a map is the one before it.
//
// A patch is a sequence of steps, each of
//
//	uvarint n, n bytes              new bytes, taken as they are
//	uvarint m, uvarint offset       m bytes of the old string, from offset
//
// with the uvarints of encoding/binary. The last step may end after its new
// bytes; a step with m = 0 has no offset. So zero bytes after a patch, any
// number of them, are steps that do nothing: a patch may be made longer that
// way, and whoever applies one must take it.
//
// A patch carries no check of its own: it makes whatever it says of whatever
// it is applied to. Who applies one checks what came out (a map's hash, and
// its signature).
package delta

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

const (
	// window is how many bytes are looked up at once: a repeated part is
	// found if it is at least window+step-1 long. Shorter ones are not worth
	// a step of their own.
	window = 16
	// step is how far apart the positions of the old string are that are
	// indexed. (Every position of the new one is looked up.)
	step = 4
	// maxTable bounds the index: 1<<18 positions, 1 MiB. Past it, positions
	// of a very long old string displace each other, and the patch gets
	// longer, not wrong.
	maxTable = 18
)

// Make returns a patch that makes new from old.
func Make(old, new []byte) []byte {
	idx := newIndex(old)
	out := make([]byte, 0, 1024)
	lit := 0  // new[lit:] is not in the patch yet
	skew := 0 // where the last copy came from, less where it went
	for i := 0; i+window <= len(new); {
		// Where the last copy would go on comes first: after a changed part
		// of the same length, that is the place, and the index knows only
		// one of the places a repeated text is at.
		from, n := i+skew, 0
		if from >= 0 && from < len(old) {
			n = common(old[from:], new[i:])
		}
		if n < window {
			if p := idx.find(new[i:]); p >= 0 {
				from, n = p, common(old[p:], new[i:])
			}
		}
		if n < window {
			i++
			continue
		}
		// The part may have begun before the position it was found at.
		for i > lit && from > 0 && old[from-1] == new[i-1] {
			i, from, n = i-1, from-1, n+1
		}
		out = appendLiteral(out, new[lit:i])
		out = binary.AppendUvarint(out, uint64(n))
		out = binary.AppendUvarint(out, uint64(from))
		skew = from - i
		i += n
		lit = i
	}
	if lit < len(new) {
		out = appendLiteral(out, new[lit:])
	}
	return out
}

func appendLiteral(out, b []byte) []byte {
	return append(binary.AppendUvarint(out, uint64(len(b))), b...)
}

// common is how many bytes a and b have in common at their start.
func common(a, b []byte) int {
	n := min(len(a), len(b))
	i := 0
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

// index finds places in a string by the window bytes at them.
type index struct {
	shift uint
	pos   []int32 // by hash: a position + 1 (0: none)
}

func newIndex(b []byte) *index {
	size := min(max(bits.Len(uint(len(b)/step)), 8), maxTable)
	x := &index{shift: uint(64 - size), pos: make([]int32, 1<<size)}
	if len(b) > 1<<31-1 {
		return x // no map is that long; nothing is found in one
	}
	for p := 0; p+window <= len(b); p += step {
		x.pos[x.slot(b[p:])] = int32(p + 1)
	}
	return x
}

// slot hashes the window bytes at the start of b.
func (x *index) slot(b []byte) uint64 {
	lo, hi := binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint64(b[8:])
	return ((lo * 0x9e3779b97f4a7c15) ^ bits.RotateLeft64(hi*0xc2b2ae3d27d4eb4f, 31)) * 0x9e3779b97f4a7c15 >> x.shift
}

// find returns a position whose window bytes may be those at the start of b,
// or -1.
func (x *index) find(b []byte) int { return int(x.pos[x.slot(b)]) - 1 }

// Errors of Apply.
var (
	ErrMalformed = errors.New("delta: malformed patch")
	ErrTooLong   = errors.New("delta: the patch makes more than it may")
)

// Apply returns what patch makes of old, at most max bytes. The patch may
// come from anywhere: it can't read outside old, and it can't make more than
// max bytes however short it is.
func Apply(old, patch []byte, max int) ([]byte, error) {
	var out []byte
	uvarint := func() (int, bool) {
		v, n := binary.Uvarint(patch)
		if n <= 0 || v > 1<<31-1 {
			return 0, false
		}
		patch = patch[n:]
		return int(v), true
	}
	for len(patch) > 0 {
		n, ok := uvarint()
		if !ok || n > len(patch) {
			return nil, ErrMalformed
		}
		if n > max-len(out) {
			return nil, ErrTooLong
		}
		out = append(out, patch[:n]...)
		patch = patch[n:]
		if len(patch) == 0 {
			break
		}
		if n, ok = uvarint(); !ok {
			return nil, ErrMalformed
		}
		if n == 0 {
			continue
		}
		from, ok := uvarint()
		if !ok || from > len(old) || n > len(old)-from {
			return nil, ErrMalformed
		}
		if n > max-len(out) {
			return nil, ErrTooLong
		}
		out = append(out, old[from:from+n]...)
	}
	return out, nil
}
