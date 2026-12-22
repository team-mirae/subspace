// SPDX-License-Identifier: BSD-2-Clause

//go:build (arm64 || amd64) && !purego

package chacha20

import (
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
