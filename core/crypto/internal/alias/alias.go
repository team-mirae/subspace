// SPDX-License-Identifier: BSD-2-Clause

// Package alias tells whether two byte slices share memory, for the
// checks the ciphers make on their arguments (as the standard library's
// crypto/internal/alias does for its own).
//
// A cipher that writes its output over an input it has yet to read gives
// wrong output with no error. The primitives here work in place only when
// output and input start at the same byte; any other overlap is a caller
// bug, and they panic on it rather than return bytes nobody checked.
package alias

import "unsafe"

// AnyOverlap reports whether x and y share memory at any index (not
// necessarily the same index in both).
func AnyOverlap(x, y []byte) bool {
	return len(x) > 0 && len(y) > 0 &&
		uintptr(unsafe.Pointer(&x[0])) <= uintptr(unsafe.Pointer(&y[len(y)-1])) &&
		uintptr(unsafe.Pointer(&y[0])) <= uintptr(unsafe.Pointer(&x[len(x)-1]))
}

// InexactOverlap reports whether x and y share memory at a different index
// in each. Slices that start at the same byte overlap exactly: that is the
// in-place case the ciphers support.
func InexactOverlap(x, y []byte) bool {
	if len(x) == 0 || len(y) == 0 || &x[0] == &y[0] {
		return false
	}
	return AnyOverlap(x, y)
}
