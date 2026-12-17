// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"encoding/binary"
	"syscall"
	"time"
)

// monoBase is where the monotonic time readSleepTotal subtracts starts.
var monoBase = time.Now()

// readSleepTotal is the time since boot, sleep included (the wall clock
// less kern.boottime, which the kernel moves along with the wall clock when
// it is set), less the monotonic time since monoBase, which leaves the
// sleep out: what remains is the sleep since then, plus a constant. Go's
// monotonic clock here is mach_absolute_time, which stops in sleep; the
// clock that doesn't, mach_continuous_time, can't be read without cgo.
func readSleepTotal() (time.Duration, bool) {
	raw, err := syscall.Sysctl("kern.boottime")
	now := time.Now()
	// struct timeval: tv_sec int64, tv_usec int32 and padding; Sysctl
	// drops a trailing zero byte.
	if err != nil || len(raw) < 12 {
		return 0, false
	}
	b := []byte(raw)
	boot := time.Unix(int64(binary.LittleEndian.Uint64(b)), int64(binary.LittleEndian.Uint32(b[8:]))*1000)
	return now.Round(0).Sub(boot) - now.Sub(monoBase), true
}
