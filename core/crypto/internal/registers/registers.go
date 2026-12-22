// SPDX-License-Identifier: BSD-2-Clause

//go:build (arm64 || amd64) && !purego

// Package registers shows a test what an assembly function left behind
// when it returned: the vector registers and the memory of its frame. Go
// has no way to read either.
//
// Only tests import it (scripts/check.sh): no binary contains it.
package registers

// Residue is what Read found.
type Residue struct {
	// Vectors are V0 to V31 on arm64; on amd64 X0 to X15, and then zeros.
	Vectors [32][16]byte
	// Stack is the memory just below the stack pointer of Read's caller, or
	// a few words from it: where the frame of a function that the caller
	// called right before was.
	Stack [512]byte
}

// Read fills r in. Go code that runs between the function in question and
// Read may change what there is to see, and so may a switch to another
// goroutine: a caller calls the two one right after the other, with
// go:norace, and tries again before it believes a finding.
//
//go:noescape
func Read(r *Residue)
