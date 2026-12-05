// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/release"
)

// The node remembers the highest manifest sequence it was offered and
// warns when offered a lower one, or an expired manifest.
func TestReleaseFreshness(t *testing.T) {
	d := testDaemon(t)
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	newer := &release.Manifest{Version: "v0.5.12", Created: now, Expires: now.Add(release.DefaultManifestLife), Sequence: 200}
	older := &release.Manifest{Version: "v0.5.11", Created: now.Add(-time.Hour), Expires: now.Add(time.Hour), Sequence: 100}

	if w, err := d.releaseFreshness(newer, now); err != nil || len(w) != 0 {
		t.Fatalf("first offer: %q %v", w, err)
	}
	if w, err := d.releaseFreshness(older, now); err != nil || len(w) != 1 || !strings.Contains(w[0], "older") {
		t.Fatalf("older offer after a newer one: %q %v", w, err)
	}
	// Remembered across daemons (it is on disk).
	d2 := testDaemon(t)
	d2.cfg.StateDir = d.cfg.StateDir
	if w, _ := d2.releaseFreshness(older, now); len(w) != 1 {
		t.Fatalf("sequence forgotten: %q", w)
	}
	if w, _ := d.releaseFreshness(newer, now.Add(release.DefaultManifestLife)); len(w) != 1 || !strings.Contains(w[0], "expired") {
		t.Fatalf("expired: %q", w)
	}
	legacy := &release.Manifest{Version: "v0.5.10", Created: now}
	if _, err := d.releaseFreshness(legacy, release.LegacyManifestCutoff); err == nil {
		t.Fatal("old-format manifest accepted after the cutoff")
	}
	if w, err := d.releaseFreshness(legacy, now); err != nil || len(w) != 1 {
		t.Fatalf("old-format manifest before the cutoff: %q %v", w, err)
	}
}
