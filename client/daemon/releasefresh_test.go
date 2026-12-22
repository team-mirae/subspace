// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/release"
)

// The node remembers the highest manifest sequence it was offered and
// refuses a lower one; an expired manifest it warns about.
func TestReleaseFreshness(t *testing.T) {
	d := testDaemon(t)
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	newer := &release.Manifest{Version: "v0.5.12", Created: now, Expires: now.Add(release.DefaultManifestLife), Sequence: 200}
	older := &release.Manifest{Version: "v0.5.11", Created: now.Add(-time.Hour), Expires: now.Add(time.Hour), Sequence: 100}

	if w, seen, err := d.releaseFreshness(newer, now); err != nil || len(w) != 0 || seen != 200 {
		t.Fatalf("first offer: %q, seen %d, %v", w, seen, err)
	}
	if _, seen, err := d.releaseFreshness(older, now); !errors.Is(err, release.ErrOlder) || seen != 200 {
		t.Fatalf("older offer after a newer one: seen %d, %v", seen, err)
	}
	// Remembered across daemons (it is on disk).
	d2 := testDaemon(t)
	d2.cfg.StateDir = d.cfg.StateDir
	if _, _, err := d2.releaseFreshness(older, now); !errors.Is(err, release.ErrOlder) {
		t.Fatalf("sequence forgotten: %v", err)
	}
	if w, _, err := d.releaseFreshness(newer, now.Add(release.DefaultManifestLife)); err != nil || len(w) != 1 || !strings.Contains(w[0], "expired") {
		t.Fatalf("expired: %q %v", w, err)
	}
	// A manifest without a sequence is older than any with one; a node
	// that never saw one takes it until the cutoff.
	legacy := &release.Manifest{Version: "v0.5.10", Created: now}
	if _, _, err := d.releaseFreshness(legacy, now); !errors.Is(err, release.ErrOlder) {
		t.Fatalf("old-format manifest after a newer one: %v", err)
	}
	fresh := testDaemon(t)
	if _, _, err := fresh.releaseFreshness(legacy, release.LegacyManifestCutoff); err == nil {
		t.Fatal("old-format manifest accepted after the cutoff")
	}
	if w, _, err := fresh.releaseFreshness(legacy, now); err != nil || len(w) != 1 {
		t.Fatalf("old-format manifest before the cutoff: %q %v", w, err)
	}
}

// The record of the highest sequence offered is what tells an older release
// from a newer one, so the user hears of it when there is none to go by.
func TestReleaseRecordLost(t *testing.T) {
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	offer := func(seq uint64) *release.Manifest {
		return &release.Manifest{Version: "v0.5.12", Created: now, Expires: now.Add(release.DefaultManifestLife), Sequence: seq}
	}
	for name, damaged := range map[string]string{"empty": "", "no number": "two hundred\n", "too large": "99999999999999999999999\n"} {
		d := testDaemon(t)
		if err := os.WriteFile(d.releaseSeqFile(), []byte(damaged), 0o644); err != nil {
			t.Fatal(err)
		}
		w, seen, err := d.releaseFreshness(offer(200), now)
		if err != nil || seen != 200 || len(w) != 1 || !strings.Contains(w[0], "can't be read") {
			t.Errorf("%s record: warnings %q, seen %d, %v", name, w, seen, err)
		}
		// It is whole again after that.
		if _, _, err := d.releaseFreshness(offer(100), now); !errors.Is(err, release.ErrOlder) {
			t.Errorf("%s record: an older release after the one that replaced it: %v", name, err)
		}
	}
	// One that can't be written: its place is taken by a directory.
	d := testDaemon(t)
	if err := os.MkdirAll(filepath.Join(d.releaseSeqFile()+".tmp", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if w, _, err := d.releaseFreshness(offer(200), now); err != nil || len(w) != 1 || !strings.Contains(w[0], "can't remember") {
		t.Errorf("a record that can't be written: warnings %q, %v", w, err)
	}
}

// Whoever asks at the same time, the record ends up at the highest offer.
func TestReleaseRecordOnlyGrows(t *testing.T) {
	d := testDaemon(t)
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	const most = 64
	var wg sync.WaitGroup
	for seq := uint64(1); seq <= most; seq++ {
		wg.Go(func() {
			d.releaseFreshness(&release.Manifest{Version: "v0.5.12", Created: now, Expires: now.Add(time.Hour), Sequence: seq}, now)
		})
	}
	wg.Wait()
	if got, err := d.readReleaseSeq(); err != nil || got != most {
		t.Fatalf("the record holds %d, %v; want %d", got, err, most)
	}
}
