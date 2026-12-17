// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"syscall"
	"time"
	"unsafe"
)

// readSleepTotal is CLOCK_BOOTTIME less CLOCK_MONOTONIC: how long the
// system has been suspended since boot. Neither clock can be set.
func readSleepTotal() (time.Duration, bool) {
	mono, ok := clockRead(1) // CLOCK_MONOTONIC
	if !ok {
		return 0, false
	}
	boot, ok := clockRead(7) // CLOCK_BOOTTIME
	if !ok {
		return 0, false
	}
	return boot - mono, true
}

func clockRead(id uintptr) (time.Duration, bool) {
	var ts syscall.Timespec
	if _, _, e := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, id, uintptr(unsafe.Pointer(&ts)), 0); e != 0 {
		return 0, false
	}
	return time.Duration(ts.Nano()), true
}
