// SPDX-License-Identifier: BSD-2-Clause

//go:build !purego

package chacha20

const (
	wideBlocks = 8
	// wideMin is the length above which one call of xorWide is cheaper than
	// blocks computed one by one, even when part of its output goes unused:
	// it takes as long as three of them.
	wideMin = 3 * BlockSize
)

// xorWide XORs wideBlocks keystream blocks onto src into dst, which is src
// itself or does not overlap it. The first block is computed from state as
// it is, each next one with a counter (word 12) one higher: the caller makes
// sure that it doesn't wrap. It is in wide_arm64.s.
//
//go:noescape
func xorWide(dst, src *[wideSize]byte, state *[16]uint32)
