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

// What a release brought is used with a peer the map shows on that release
// or a later one, and with no other.
func TestPeerSince(t *testing.T) {
	for v, want := range map[string]bool{
		"v0.5.8":  true,
		"v0.5.10": true,
		"v0.6.0":  true,
		"v1.0.0":  true,
		"v0.5.7":  false,
		"v0.4.9":  false,
		// Unknown (a peer that hasn't reported, or one this node may not
		// open connections to) or not a release: the form every client
		// takes.
		"":                       false,
		"dev":                    false,
		"v0.5.8-3-gabc123-dirty": false,
		"0.5.8":                  false,
	} {
		if got := peerSince(v, "v0.5.8"); got != want {
			t.Errorf("peerSince(%q, v0.5.8) = %v, want %v", v, got, want)
		}
	}
}
