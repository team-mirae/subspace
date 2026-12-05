// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package oshook

import (
	"os"
	"syscall"
)

// noFollow makes an open fail on a symbolic link instead of following it.
const noFollow = syscall.O_NOFOLLOW

// rootOnlyDir reports whether only root may change the entries of dir: it
// is owned by root and no one else may write to it (a variable for tests).
var rootOnlyDir = func(dir string) bool {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && fi.Mode().Perm()&0o022 == 0
}

// fileID is the file's inode number: a file replaced by rename gets
// another, even if size and time happen to match.
func fileID(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}
