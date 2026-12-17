// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"errors"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/release"
)

func TestCheckUpgrade(t *testing.T) {
	cases := []struct {
		running, candidate string
		allowSame, dev, ok bool
	}{
		{"v0.2.0", "v0.2.1", false, false, true},
		{"v0.2.0", "v1.0.0", false, false, true},
		{"v0.2.0", "v0.2.0", false, false, false},
		{"v0.2.0", "v0.2.0", true, false, true},
		{"v0.2.1", "v0.2.0", false, false, false},
		{"v0.2.1", "v0.2.0", true, false, false}, // --force never downgrades
		{"v0.10.0", "v0.9.9", true, false, false},
		// A build made after a release is newer than it, and older than the
		// next one.
		{"v0.5.7-3-gabc1234", "v0.5.7", true, false, false},
		{"v0.5.7-3-gabc1234-dirty", "v0.5.8", false, false, true},
		// A version that can't be placed is not "older than everything"
		// (finding #71): refused, unless the daemon was started to allow it,
		// and then only for the running build.
		{"dev", "v0.1.0", false, false, false},
		{"dev", "v0.1.0", true, false, false},
		{"", "v0.1.0", false, false, false},
		{"abc1234", "v9.0.0", false, false, false},
		{"dev", "v0.1.0", false, true, true},
		{"abc1234", "v9.0.0", false, true, true},
		{"v0.2.0", "garbage", true, false, false},
		{"v0.2.0", "garbage", true, true, false},
		{"v0.2.0", "dev", true, true, false},
		{"dev", "dev", true, true, false},
		{"v0.2.0", "v0.2.1-3-gabc1234", false, true, false}, // what is offered is a release, nothing else
		// The opt-in changes nothing for versions that can be placed.
		{"v0.2.1", "v0.2.0", true, true, false},
		{"v0.2.0", "v0.2.0", false, true, false},
	}
	for _, c := range cases {
		err := CheckUpgrade(c.running, c.candidate, c.allowSame, c.dev)
		if (err == nil) != c.ok {
			t.Errorf("CheckUpgrade(%q, %q, same=%v, dev=%v) = %v, want ok=%v", c.running, c.candidate, c.allowSame, c.dev, err, c.ok)
		}
	}
}

func TestUpgradeOrder(t *testing.T) {
	for _, c := range []struct {
		running, offered string
		dev              bool
		want             int
	}{
		{"v0.5.7", "v0.5.8", false, 1},
		{"v0.5.8", "v0.5.8", false, 0},
		{"v0.5.9", "v0.5.8", false, -1},
		{"v0.5.7-12-gabc1234", "v0.5.8", false, 1},
		{"v0.5.8-1-gabc1234", "v0.5.8", false, -1},
		{"dev", "v0.5.8", true, 1},
	} {
		if got, err := UpgradeOrder(c.running, c.offered, c.dev); err != nil || got != c.want {
			t.Errorf("UpgradeOrder(%q, %q, dev=%v) = %d, %v; want %d", c.running, c.offered, c.dev, got, err, c.want)
		}
	}
	// What can't be placed is an error that says what to do, and is told
	// apart from the others.
	_, err := UpgradeOrder("dev", "v0.5.8", false)
	if err == nil || !errors.Is(err, release.ErrUnordered) || !strings.Contains(err.Error(), "-allow-dev-update") || !strings.Contains(err.Error(), `"dev"`) {
		t.Errorf("UpgradeOrder for a dev build without the opt-in: %v", err)
	}
	if _, err := UpgradeOrder("v0.5.8", "dev", true); err == nil {
		t.Error("an offered version that is no release was placed")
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
		"":       false,
		"dev":    false,
		"0.5.8":  false,
		"abc123": false,
		// A build after a release has what the release brought.
		"v0.5.8-3-gabc123-dirty": true,
		"v0.5.8-dirty":           true,
		"v0.5.16-1-g766e6c3":     true,
		"v0.5.7-12-gabc1234":     false,
		"v0.5.7-3-gabc123-dirty": false,
	} {
		if got := peerSince(v, "v0.5.8"); got != want {
			t.Errorf("peerSince(%q, v0.5.8) = %v, want %v", v, got, want)
		}
	}
}
