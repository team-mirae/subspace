// SPDX-License-Identifier: BSD-2-Clause

//go:build (arm64 || amd64) && !purego

package chacha20

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/team-mirae/subspace/core/crypto/internal/registers"
)

// xorWideResidue calls xorWide and looks at what it left.
//
//go:norace
//go:noinline
func xorWideResidue(r *registers.Residue, dst, src *[wideSize]byte, state *[16]uint32) {
	xorWide(dst, src, state)
	registers.Read(r)
}

// xorWide leaves every vector register zero, and in the memory of its frame
// no word of the keystream, or of the blocks before the input state was
// added: the difference of the two is the key.
//
// (On amd64 X15 is always zero here: Go keeps a zero in it, and the way
// back from assembly sets it.)
func TestXorWideLeavesNothingBehind(t *testing.T) {
	var found []string
	// The runtime may switch goroutines between xorWide and the look at
	// what it left, and then other code's values are seen. Something that
	// xorWide leaves is there every time.
	for seed := range uint64(10) {
		key, nonce, msg := testInput(100+seed, wideSize)
		var c Cipher
		c.Init(&key, &nonce)
		var r registers.Residue
		var out [wideSize]byte
		xorWideResidue(&r, &out, (*[wideSize]byte)(msg), &c.state)

		found = nil
		for i, v := range r.Vectors {
			if v != [16]byte{} {
				found = append(found, fmt.Sprintf("vector register %d is not zero", i))
			}
		}
		secret := map[uint32]string{}
		for i := range wideSize / 4 {
			block, word := i/16, i%16
			in := c.state[word]
			if word == 12 {
				in += uint32(block)
			}
			ks := binary.LittleEndian.Uint32(out[4*i:]) ^ binary.LittleEndian.Uint32(msg[4*i:])
			secret[ks] = fmt.Sprintf("word %d of keystream block %d", word, block)
			secret[ks-in] = fmt.Sprintf("word %d of block %d before the state was added", word, block)
			if word >= 4 && word < 12 {
				secret[in] = fmt.Sprintf("word %d of the key", word-4)
			}
		}
		for i := 0; i < len(r.Stack); i += 4 {
			if what, ok := secret[binary.LittleEndian.Uint32(r.Stack[i:])]; ok {
				found = append(found, fmt.Sprintf("on the stack: %s", what))
			}
		}
		if len(found) == 0 {
			return
		}
	}
	for _, f := range found {
		t.Error(f)
	}
}

// hChaCha20Residue calls HChaCha20 and looks at what it left.
//
//go:norace
//go:noinline
func hChaCha20Residue(r *registers.Residue, out, key *[KeySize]byte, nonce *[HNonceSize]byte) {
	*out = HChaCha20(key, nonce)
	registers.Read(r)
}

// afterRounds returns words 4 to 11 of state after the rounds, as they are in
// memory. It is called once the look at the stack is done.
func afterRounds(state *[16]uint32) (b []byte) {
	var x [16]uint32
	rounds(&x, state)
	for _, w := range x[4:12] {
		b = binary.NativeEndian.AppendUint32(b, w)
	}
	return b
}

// HChaCha20 doesn't leave its state after the rounds in the memory of its
// frame. The rounds can be undone, so that state is the key: words 4 to 11,
// which the output doesn't have, must be gone.
func TestHChaCha20LeavesNoState(t *testing.T) {
	for seed := range uint64(10) { // tries, as in TestXorWideLeavesNothingBehind
		key, _, in := testInput(200+seed, HNonceSize)
		nonce := [HNonceSize]byte(in)
		var r registers.Residue
		var out [KeySize]byte
		hChaCha20Residue(&r, &out, &key, &nonce)

		state := [16]uint32{c0, c1, c2, c3}
		for i := range 8 {
			state[4+i] = binary.LittleEndian.Uint32(key[4*i:])
		}
		for i := range 4 {
			state[12+i] = binary.LittleEndian.Uint32(nonce[4*i:])
		}
		if !bytes.Contains(r.Stack[:], afterRounds(&state)) {
			return
		}
	}
	t.Error("the state after the rounds is still on the stack")
}

// xorBlockResidue calls xorBlock and looks at what it left. Go copies arrays
// through vector registers, so the test's own copies of the key may still be
// there: xorWide, on another state, sets them all to zero first.
//
//go:norace
//go:noinline
func xorBlockResidue(r *registers.Residue, dst, src *[BlockSize]byte, state *[16]uint32, wide *[wideSize]byte, other *[16]uint32) {
	xorWide(wide, wide, other)
	xorBlock(dst, src, state)
	registers.Read(r)
}

// xorBlock leaves no word of the key in the vector registers: it takes the
// state's words one by one and makes no copy of the array. Nor does it leave
// the block before the input state was added in the memory of its frame.
func TestXorBlockLeavesNoKey(t *testing.T) {
	var found []string
	for seed := range uint64(10) { // tries, as in TestXorWideLeavesNothingBehind
		key, nonce, msg := testInput(300+seed, BlockSize)
		var c Cipher
		c.Init(&key, &nonce)
		var r registers.Residue
		var out [BlockSize]byte
		var wide [wideSize]byte
		var other [16]uint32
		xorBlockResidue(&r, &out, (*[BlockSize]byte)(msg), &c.state, &wide, &other)

		found = nil
		for i, v := range r.Vectors {
			for w := range 8 {
				if bytes.Contains(v[:], key[4*w:4*w+4]) {
					found = append(found, fmt.Sprintf("vector register %d holds word %d of the key", i, w))
				}
			}
		}
		if bytes.Contains(r.Stack[:], afterRounds(&c.state)) {
			found = append(found, "the block before the state was added is on the stack")
		}
		if len(found) == 0 {
			return
		}
	}
	for _, f := range found {
		t.Error(f)
	}
}
