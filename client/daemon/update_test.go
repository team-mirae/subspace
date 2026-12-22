// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/client/control"
	"github.com/team-mirae/subspace/core/release"
)

// How a release binary gets into the state directory: with nothing
// downloaded, as a delta, or whole, and never anything but the file the
// manifest lists.
func TestStageBinary(t *testing.T) {
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	running := bytes.Repeat([]byte("the binary this daemon runs "), 3000)
	offered := slices.Concat(running[:30000], []byte("with a change"), running[30000:])
	f := release.File{OS: "linux", Arch: "arm64", Name: "subspace", SHA256: sum(offered), Size: int64(len(offered))}
	delta := release.MakeDelta(running, offered)
	refused := &control.HTTPError{Status: http.StatusTooManyRequests}
	cut := errors.New("connection reset")

	type reply struct { // to one download
		delta, whole []byte
		err          error
	}
	for name, c := range map[string]struct {
		have    []byte // the daemon's binary (nil: can't be read)
		staged  []byte // what an earlier update left (nil: nothing)
		replies []reply
		asked   []string // the binary each download says this node has
		delta   int64
		fails   bool
	}{
		"a delta":                        {have: running, replies: []reply{{delta: delta}}, asked: []string{sum(running)}, delta: int64(len(delta))},
		"no delta from this binary":      {have: running, replies: []reply{{whole: offered}}, asked: []string{sum(running)}},
		"its own binary can't be read":   {replies: []reply{{whole: offered}}, asked: []string{""}},
		"a delta that is cut off":        {have: running, replies: []reply{{delta: delta[:len(delta)/2]}, {whole: offered}}, asked: []string{sum(running), ""}},
		"an empty delta":                 {have: running, replies: []reply{{delta: []byte{}}, {whole: offered}}, asked: []string{sum(running), ""}},
		"a delta to something else":      {have: running, replies: []reply{{delta: release.MakeDelta(running, running[:len(offered)-len(running)])}, {whole: offered}}, asked: []string{sum(running), ""}},
		"a delta to a file of that size": {have: running, replies: []reply{{delta: release.MakeDelta(running, bytes.Repeat([]byte{7}, len(offered)))}, {whole: offered}}, asked: []string{sum(running), ""}},
		"a delta that breaks off":        {have: running, replies: []reply{{delta: delta[:len(delta)/2], err: cut}, {whole: offered}}, asked: []string{sum(running), ""}},
		"a delta, then broken off":       {have: running, replies: []reply{{delta: []byte{}}, {whole: offered[:100], err: cut}}, asked: []string{sum(running), ""}, fails: true},
		// The whole file is asked for once: what fails without a delta fails.
		"no answer":           {have: running, replies: []reply{{err: cut}}, asked: []string{sum(running)}, fails: true},
		"broken off":          {have: running, replies: []reply{{whole: offered[:100], err: cut}}, asked: []string{sum(running)}, fails: true},
		"another binary":      {have: running, replies: []reply{{whole: running}}, asked: []string{sum(running)}, fails: true},
		"refused":             {have: running, replies: []reply{{err: refused}}, asked: []string{sum(running)}, fails: true},
		"staged already":      {have: running, staged: offered},
		"another file staged": {have: running, staged: running, replies: []reply{{delta: delta}}, asked: []string{sum(running)}, delta: int64(len(delta))},
		"the binary it runs":  {have: offered},
	} {
		t.Run(name, func(t *testing.T) {
			d := testDaemon(t)
			have, dst := filepath.Join(t.TempDir(), "subspace"), filepath.Join(t.TempDir(), "subspace-v9.0.0")
			if c.have != nil {
				os.WriteFile(have, c.have, 0o755)
			}
			if c.staged != nil {
				os.WriteFile(dst, c.staged, 0o700)
			}
			var asked []string
			got, err := d.stageBinary(f, have, dst, func(from string, w io.Writer) ([]byte, error) {
				asked = append(asked, from)
				if len(asked) > len(c.replies) {
					t.Fatalf("download %d, saying it has %q", len(asked), from)
				}
				r := c.replies[len(asked)-1]
				w.Write(r.whole)
				return r.delta, r.err
			})
			if (err != nil) != c.fails || got != c.delta || !slices.Equal(asked, c.asked) {
				t.Fatalf("delta of %d bytes, downloads from %q, %v; want %d, %q, failure %v", got, asked, err, c.delta, c.asked, c.fails)
			}
			b, err := os.ReadFile(dst)
			if c.fails && err == nil || !c.fails && !bytes.Equal(b, offered) {
				t.Fatalf("staged %d bytes, %v", len(b), err)
			}
			if _, err := os.Stat(dst + ".part"); err == nil {
				t.Error("a part of a download is left")
			}
		})
	}
}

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
