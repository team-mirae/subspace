// SPDX-License-Identifier: BSD-2-Clause

package poly1305

import (
	"encoding/binary"
	"math/big"
	"testing"
)

// prime is 2^130 - 5.
var prime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))

func limbs(x ...uint64) *big.Int {
	n := new(big.Int)
	for i := len(x) - 1; i >= 0; i-- {
		n.Lsh(n, 64)
		n.Add(n, new(big.Int).SetUint64(x[i]))
	}
	return n
}

// bigSum is the tail of RFC 8439 §2.5.1 done with integers of any size:
// from accumulator h, absorb the blocks, reduce, add s.
func bigSum(h *big.Int, r, s [2]uint64, blocks ...[2]uint64) (tag [TagSize]byte) {
	h = new(big.Int).Set(h)
	for _, b := range blocks {
		h.Add(h, limbs(b[0], b[1], 1))
		h.Mul(h, limbs(r[0], r[1]))
		h.Mod(h, prime)
	}
	h.Mod(h, prime)
	h.Add(h, limbs(s[0], s[1]))
	be := h.FillBytes(make([]byte, 32))
	for i := range tag {
		tag[i] = be[31-i]
	}
	return tag
}

// The reference in core/crypto/internal computes with the same three limbs
// as this package, so a carry both forgot would not show between them. Here
// the accumulator is put at the edges of its limbs and of p, where the
// carries and the last subtraction matter, and the tag is compared with one
// computed with math/big.
func TestCarriesMatchBigIntegers(t *testing.T) {
	const max = 1<<64 - 1
	// (blocks leaves h2 at most 4: see TestAccumulatorBound.)
	low := []uint64{0, 1, 4, 5, 1 << 63, max - 5, max - 4, max - 1, max}
	mid := []uint64{0, 1, 1 << 63, max - 1, max}
	rs := [][2]uint64{{0, 0}, {1, 0}, {0, 4}, {rMask0, 0}, {0, rMask1}, {rMask0, rMask1}, {5, 0x0ffffffc00000000}}
	ss := [][2]uint64{{0, 0}, {1, 0}, {max, 0}, {max, max}}
	msg := [][2]uint64{{0, 0}, {1, 0}, {0, max}, {max, max}, {max - 4, max}}
	for _, h0 := range low {
		for _, h1 := range mid {
			for h2 := range uint64(5) {
				h := limbs(h0, h1, h2)
				for _, r := range rs {
					for _, s := range ss {
						check := func(blocks ...[2]uint64) {
							m := MAC{h0: h0, h1: h1, h2: h2, r0: r[0], r1: r[1], s0: s[0], s1: s[1], keyed: true}
							for _, b := range blocks {
								var p [blockSize]byte
								binary.LittleEndian.PutUint64(p[0:], b[0])
								binary.LittleEndian.PutUint64(p[8:], b[1])
								m.blocks(p[:], 1)
							}
							var got [TagSize]byte
							m.Sum(&got)
							if want := bigSum(h, r, s, blocks...); got != want {
								t.Fatalf("h %x:%x:%x r %x s %x blocks %x: tag %x, want %x", h2, h1, h0, r, s, blocks, got, want)
							}
						}
						// Sum takes h below 2p, which is what blocks leaves.
						if h.Cmp(new(big.Int).Lsh(prime, 1)) < 0 {
							check()
						}
						for _, a := range msg {
							check(a)
							check(a, msg[3])
						}
					}
				}
			}
		}
	}
}

// Sum subtracts p once, so the accumulator blocks leaves must be below 2p,
// whatever the block and r, from any accumulator it can itself have left.
func TestAccumulatorBound(t *testing.T) {
	const max = 1<<64 - 1
	twoP := new(big.Int).Lsh(prime, 1)
	for _, r := range [][2]uint64{{rMask0, rMask1}, {rMask0, 0}, {0, rMask1}, {rMask0 - 1, rMask1 - 4}} {
		for _, b0 := range []uint64{0, 1, max - 1, max} {
			for _, b1 := range []uint64{0, 1, max - 1, max} {
				var p [blockSize]byte
				binary.LittleEndian.PutUint64(p[0:], b0)
				binary.LittleEndian.PutUint64(p[8:], b1)
				m := MAC{h0: max, h1: max, h2: 4, r0: r[0], r1: r[1], keyed: true}
				for i := range 1000 {
					m.blocks(p[:], 1)
					if m.h2 > 4 || limbs(m.h0, m.h1, m.h2).Cmp(twoP) >= 0 {
						t.Fatalf("r %x block %x:%x after %d blocks: h %x:%x:%x is not below 2p", r, b1, b0, i+1, m.h2, m.h1, m.h0)
					}
				}
			}
		}
	}
}
