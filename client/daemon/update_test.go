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

func TestPQFlags(t *testing.T) {
	for _, c := range []struct {
		v                string
		legacy, authInit bool
	}{
		{"v0.1.4", true, false},  // before the v2 exchange
		{"v0.2.1", false, false}, // v2, before authenticated Inits
		{"v0.3.0", false, true},
		{"v0.5.3", false, true},
		{"dev", false, true},
		// Unknown or not a release: never the old forms.
		{"", false, true},
		{"v0.5.1-3-gabc123-dirty", false, true},
		{"0.1.0", false, true},
	} {
		if l, a := pqFlags(c.v); l != c.legacy || a != c.authInit {
			t.Errorf("pqFlags(%q) = legacy %v, authInit %v; want %v, %v", c.v, l, a, c.legacy, c.authInit)
		}
	}
}
