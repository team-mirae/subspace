// SPDX-License-Identifier: BSD-2-Clause

package core

import "syscall"

// Undumpable keeps other processes of the same user out of this one's
// memory: no ptrace attach, no reading /proc/<pid>/mem or environ, no core
// file. Long-running daemons call it first thing, as they hold keys. Root
// (CAP_SYS_PTRACE) still gets in; a program the process starts is dumpable
// again once it execs.
func Undumpable() error {
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0); e != 0 {
		return e
	}
	return nil
}
