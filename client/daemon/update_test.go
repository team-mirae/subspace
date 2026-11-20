// SPDX-License-Identifier: BSD-2-Clause

package daemon

import "testing"

func TestCheckUpgrade(t *testing.T) {
	cases := []struct {
		running, candidate string
		allowSame, ok      bool
	}{
		{"v0.2.0", "v0.2.1", false, true},
		{"v0.2.0", "v1.0.0", false, true},
		{"v0.2.0", "v0.2.0", false, false},
		{"v0.2.0", "v0.2.0", true, true},
		{"v0.2.1", "v0.2.0", false, false},
		{"v0.2.1", "v0.2.0", true, false}, // --force never downgrades
		{"v0.10.0", "v0.9.9", true, false},
		{"dev", "v0.1.0", false, true}, // a dev build sorts below every release
		{"v0.2.0", "garbage", true, false},
	}
	for _, c := range cases {
		err := CheckUpgrade(c.running, c.candidate, c.allowSame)
		if (err == nil) != c.ok {
			t.Errorf("CheckUpgrade(%s, %s, %v) = %v, want ok=%v", c.running, c.candidate, c.allowSame, err, c.ok)
		}
	}
}
