// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"math"
	"testing"
	"time"
)

func TestPollEvery(t *testing.T) {
	for in, want := range map[int]time.Duration{
		3: 3 * time.Second, 1: time.Second, 60: time.Minute,
		0: time.Second, -5: time.Second, math.MinInt: time.Second,
		61: time.Minute, math.MaxInt64/int(time.Second) + 1: time.Minute, math.MaxInt: time.Minute,
	} {
		if got := (&EnrollStartResponse{Interval: in}).PollEvery(); got != want {
			t.Errorf("an interval of %d: %v, want %v", in, got, want)
		}
	}
}
