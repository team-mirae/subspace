// SPDX-License-Identifier: BSD-2-Clause

//go:build (!arm64 && !amd64) || purego

package chacha20

const (
	wideBlocks = 1
	wideMin    = 0
)

// xorWide is one block at a time where there is no code for more at once.
func xorWide(dst, src *[wideSize]byte, state *[16]uint32) { xorBlock(dst, src, state) }
