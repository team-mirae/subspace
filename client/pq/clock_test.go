// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"testing"
	"time"
	"unsafe"
)

// afterSleep returns t as the two clocks would read had the system slept
// for d (whole seconds) before it: the wall clock d further on, the
// monotonic clock where it was. Only the OS sets the two apart; time.Time
// has no call for it, so the wall reading is changed in place. A time.Time
// from time.Now keeps it in its first word, seconds above bit 30.
// needSleepClock checks that this still holds.
func afterSleep(t time.Time, d time.Duration) time.Time {
	(*struct {
		wall uint64
		ext  int64
		loc  *time.Location
	})(unsafe.Pointer(&t)).wall += uint64(d/time.Second) << 30
	return t
}

// needSleepClock skips a test that simulates a sleep if afterSleep doesn't
// do what it says with this Go's time.Time.
func needSleepClock(t *testing.T) {
	t.Helper()
	now := time.Now()
	for _, d := range []time.Duration{time.Second, 11 * time.Minute, 8 * time.Hour} {
		s := afterSleep(now, d)
		if s.Sub(now) != 0 || s.Round(0).Sub(now.Round(0)) != d || s.UnixNano()-now.UnixNano() != int64(d) {
			t.Skip("time.Time is not laid out as afterSleep assumes: no way to simulate a sleep")
		}
	}
}
