// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

func TestNewerMap(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *api.NetMap { return &api.NetMap{Issued: now.Add(d)} }
	for _, c := range []struct {
		name      string
		held, got *api.NetMap
		want      bool
	}{
		{"first map", nil, at(0), true},
		{"newer", at(-time.Minute), at(0), true},
		{"same time", at(0), at(0), true},
		{"after lease expiry (empty held map)", &api.NetMap{}, at(-time.Hour), true},
		{"replay of an older map", at(0), at(-time.Hour), false},
		{"older and stale, held in the future", at(time.Hour), at(-time.Hour), false},
		{"coordinator clock corrected", at(3 * time.Hour), at(-time.Minute), true},
		{"held only slightly ahead", at(2 * time.Minute), at(-time.Minute), false},
		{"both in the future", at(3 * time.Hour), at(2 * time.Hour), false},
	} {
		if got := newerMap(c.held, c.got, now); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
