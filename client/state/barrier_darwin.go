// SPDX-License-Identifier: BSD-2-Clause

package state

import (
	"os"
	"syscall"
)

// writeBarrier writes f out and has the drive keep it ahead of whatever is
// written later (F_BARRIERFSYNC, fcntl(2)). It doesn't wait for the drive
// to empty its cache as File.Sync does (F_FULLFSYNC), which takes several
// milliseconds each time: the one at the end of Save empties it of both. A
// file system without barriers gets the full sync.
func writeBarrier(f *os.File) error {
	const barrierFsync = 85 // F_BARRIERFSYNC, sys/fcntl.h
	if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), barrierFsync, 0); e != 0 {
		return f.Sync()
	}
	return nil
}
