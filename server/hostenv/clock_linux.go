// SPDX-License-Identifier: BSD-2-Clause

package hostenv

import "syscall"

// ClockSynchronized reports what the kernel knows about the system clock:
// whether a time daemon (chronyd, systemd-timesyncd, ntpd) currently
// disciplines it. known is false if the kernel can't be asked.
//
// The classical-auth cutoff, session and certificate lifetimes and every
// lease are judged by this clock (spec §3b), so hyperspace serve warns at
// startup when it isn't synchronized.
func ClockSynchronized() (synced, known bool) {
	const (
		timeError = 5      // TIME_ERROR: the clock is not synchronized
		staUnsync = 0x0040 // STA_UNSYNC
	)
	var tx syscall.Timex // Modes 0: read only, needs no privilege
	state, err := syscall.Adjtimex(&tx)
	if err != nil {
		return false, false
	}
	return state != timeError && tx.Status&staUnsync == 0, true
}
