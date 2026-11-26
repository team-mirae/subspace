// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"os"
	"syscall"
)

func dupOnStderr(f *os.File) error { return syscall.Dup2(int(f.Fd()), 2) }
