// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package hostenv

import (
	"io/fs"
	"syscall"
)

func fileUID(st fs.FileInfo) (int, bool) {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid), true
	}
	return 0, false
}
