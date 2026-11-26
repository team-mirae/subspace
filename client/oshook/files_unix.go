// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package oshook

import (
	"os"
	"syscall"
)

// noFollow makes an open fail on a symbolic link instead of following it.
const noFollow = syscall.O_NOFOLLOW

// fileID is the file's inode number: a file replaced by rename gets
// another, even if size and time happen to match.
func fileID(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}
