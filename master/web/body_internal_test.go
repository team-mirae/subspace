// SPDX-License-Identifier: BSD-2-Clause

package web

import (
	"testing"
	"time"
)

// The longest body has time to arrive at the slowest pace the listener reads
// a connection at, 2 KiB every half second (ratelimit.Limits.ReadWait).
func TestLongestBodyHasTime(t *testing.T) {
	if slowest := maxBody / (2 << 10) * (500 * time.Millisecond); bodyWithin < slowest+2*time.Second {
		t.Errorf("a body of %d bytes takes %v at the slowest pace and has %v", maxBody, slowest, bodyWithin)
	}
}
