// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"os"
	"syscall"
)

// dupOnStderr: dup3, which every Linux architecture has (dup2 is missing
// on arm64).
func dupOnStderr(f *os.File) error { return syscall.Dup3(int(f.Fd()), 2, 0) }
