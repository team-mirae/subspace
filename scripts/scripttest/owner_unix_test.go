// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package scripttest

import (
	"os"
	"syscall"
)

func ownedByRoot(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}
