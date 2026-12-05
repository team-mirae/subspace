// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package sshd

import (
	"os"
	"syscall"
)

// systemSupported: SystemSync acts here (setup-host is for unix sshd).
const systemSupported = true

// noFollow makes an open fail on a symbolic link instead of following it.
const noFollow = syscall.O_NOFOLLOW

// fileOwner is the uid that owns fi (-1: unknown).
func fileOwner(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}
