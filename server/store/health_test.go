// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Finding #65: a snapshot that failed made the commit before it look
// failed (it was durable and visible), and every later commit tried the
// whole snapshot again under the writer lock. The store now keeps the
// failure to itself: Update returns nil, Health says what is wrong, and
// the next try waits.
func TestSnapshotFailureDoesNotFailCommits(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes to read-only directories")
	}
	dir := t.TempDir()
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	s, _, err := Open(dir, testSchema, Options{SnapshotEvery: 3, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	commit := func(i int) {
		t.Helper()
		if err := s.Update(host, "add", func(tx *Tx) error {
			return Insert(tx, parents, parent{ID: fmt.Sprint("p", i), Name: fmt.Sprint("n", i)})
		}); err != nil {
			t.Fatalf("commit %d: %v (a failed snapshot must not fail the commit)", i, err)
		}
	}
	snapshots := func() int {
		b, _ := os.ReadFile(filepath.Join(dir, snapshotName))
		payload, _, _ := readFrame(b)
		return strings.Count(string(payload), `"id":"p`)
	}

	// No new files in the directory: the log still takes commits (it is
	// open), a snapshot can't be written.
	os.Chmod(dir, 0o500)
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	for i := 1; i <= 3; i++ {
		commit(i)
	}
	h := s.Health()
	if h.OK() || h.SnapshotErr == nil || h.SnapshotFailures != 1 || h.Broken != nil || h.Unsnapshotted != 3 || h.String() == "" {
		t.Fatalf("health after a failed snapshot: %+v", h)
	}
	if want := now.Add(snapshotRetryMin); !h.SnapshotRetry.Equal(want) {
		t.Fatalf("retry at %v, want %v", h.SnapshotRetry, want)
	}
	if err := s.Check(time.Second); err != nil {
		t.Fatalf("Check with a failing snapshot: %v (commits work; a restart would not help)", err)
	}
	// Until the retry time, commits don't try again.
	for i := 4; i <= 8; i++ {
		commit(i)
	}
	if h := s.Health(); h.SnapshotFailures != 1 {
		t.Fatalf("%d snapshot attempts before the retry time, want 1", h.SnapshotFailures)
	}
	// At the retry time it fails again and backs off further.
	now = now.Add(snapshotRetryMin)
	commit(9)
	if h := s.Health(); h.SnapshotFailures != 2 || !h.SnapshotRetry.Equal(now.Add(2*snapshotRetryMin)) {
		t.Fatalf("second failure: %+v", h)
	}
	// Once the directory takes files again, the next try works.
	os.Chmod(dir, 0o700)
	now = now.Add(2 * snapshotRetryMin)
	commit(10)
	if h := s.Health(); !h.OK() || h.Unsnapshotted != 0 || h.String() != "" {
		t.Fatalf("health after the snapshot worked: %+v", h)
	}
	if snapshots() != 10 {
		t.Fatalf("snapshot holds %d rows, want 10", snapshots())
	}
	// Nothing was lost on the way.
	s.Close()
	s, rep, err := Open(dir, testSchema, Options{})
	if err != nil || rep.Seq != 10 || countParents(t, s) != 10 {
		t.Fatalf("reopen: %+v %v", rep, err)
	}
	s.Close()
}

// A state that no longer fits a snapshot can't be fixed by trying again:
// the store stops trying (and says so) but keeps committing.
func TestSnapshotTooLargeStopsRetrying(t *testing.T) {
	defer func(old int) { maxFramePayload = old }(maxFramePayload)
	dir := t.TempDir()
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	s, _, err := Open(dir, testSchema, Options{SnapshotEvery: 4, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	maxFramePayload = 1500 // each commit fits, four rows together don't
	for i := 1; i <= 12; i++ {
		if err := s.Update(host, "add", func(tx *Tx) error {
			return Insert(tx, parents, parent{ID: fmt.Sprint("p", i), Name: strings.Repeat("x", 400) + fmt.Sprint(i)})
		}); err != nil {
			t.Fatalf("commit %d: %v", i, err)
		}
		now = now.Add(2 * snapshotRetryMax) // however long it waits
	}
	h := s.Health()
	if !h.SnapshotStopped || !errors.Is(h.SnapshotErr, ErrTooLarge) || h.SnapshotFailures != 1 || h.Unsnapshotted != 12 || !strings.Contains(h.String(), "STOPPED") {
		t.Fatalf("health: %+v", h)
	}
	if _, _, err := s.Backup(); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("backup of an oversized state: %v", err)
	}
	// The log has everything.
	maxFramePayload = 256 << 20
	crash(s)
	s, rep, err := Open(dir, testSchema, Options{})
	if err != nil || rep.Seq != 12 || rep.Replayed != 12 || countParents(t, s) != 12 {
		t.Fatalf("reopen: %+v %v", rep, err)
	}
	s.Close()
}

// Check answers within its deadline whatever the store is doing, and says
// which side is stuck.
func TestCheckDetectsAStuckStore(t *testing.T) {
	s, _ := open(t, t.TempDir())
	addParent(t, s, "p1", "alpha")
	if err := s.Check(time.Second); err != nil {
		t.Fatal(err)
	}

	// A writer that never finishes.
	s.wmu.Lock()
	start := time.Now()
	for range 3 { // repeated checks share one waiting probe
		if err := s.Check(50 * time.Millisecond); !errors.Is(err, ErrStuck) || !strings.Contains(err.Error(), "writer") {
			t.Fatalf("Check with the writer lock held: %v", err)
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("three checks took %v", d)
	}
	s.wmu.Unlock()
	if err := s.Check(time.Second); err != nil {
		t.Fatalf("Check after the writer finished: %v", err)
	}

	// Readers that can't get in (what finding #92 looked like from outside).
	s.mu.Lock()
	if err := s.Check(50 * time.Millisecond); !errors.Is(err, ErrStuck) || !strings.Contains(err.Error(), "read") {
		t.Fatalf("Check with reads blocked: %v", err)
	}
	s.mu.Unlock()
	if err := s.Check(time.Second); err != nil {
		t.Fatalf("Check after reads resumed: %v", err)
	}

	// A store that refuses commits is not healthy either.
	s.setBroken(errors.New("disk on fire"))
	if err := s.Check(time.Second); err == nil || errors.Is(err, ErrStuck) {
		t.Fatalf("Check on a broken store: %v", err)
	}
	if err := s.Update(host, "add", func(tx *Tx) error { return Insert(tx, parents, parent{ID: "p2", Name: "beta"}) }); err == nil {
		t.Fatal("a broken store took a commit")
	}
	s.hmu.Lock()
	s.health.Broken = nil
	s.hmu.Unlock()
	s.Close()
	if err := s.Check(time.Second); !errors.Is(err, ErrClosed) {
		t.Fatalf("Check on a closed store: %v", err)
	}
}

// Performance item P7: Backup held the writer lock while it encoded the
// snapshot and read up to 64 MiB of journal, so every commit waited for
// the daily backup. It now pins one moment and lets go. A commit made
// while the backup is still being read goes through, and is not in it.
func TestBackupDoesNotHoldTheWriterLock(t *testing.T) {
	s, _ := open(t, t.TempDir())
	addParent(t, s, "p1", "alpha")
	addEvent(t, s, "e1")

	committed := make(chan error, 1)
	testHookBackupPinned = func() {
		go func() {
			committed <- s.Update(host, "during backup", func(tx *Tx) error {
				if err := Insert(tx, events, event{ID: "e2", What: "late"}); err != nil {
					return err
				}
				return Insert(tx, parents, parent{ID: "p2", Name: "beta"})
			})
		}()
		select {
		case err := <-committed:
			committed <- err
		case <-time.After(10 * time.Second):
			committed <- errors.New("a commit waited for the backup to finish")
		}
	}
	defer func() { testHookBackupPinned = nil }()
	data, info, err := s.Backup()
	if err != nil {
		t.Fatal(err)
	}
	if err := <-committed; err != nil {
		t.Fatal(err)
	}
	if info.Seq != 2 || s.Seq() != 3 {
		t.Fatalf("backup at seq %d, store at %d", info.Seq, s.Seq())
	}
	s.Close()

	// The backup is the pinned moment exactly: snapshot and journal agree.
	dst := filepath.Join(t.TempDir(), "restored")
	if _, err := RestoreSnapshot(dst, testSchema, data); err != nil {
		t.Fatal(err)
	}
	r, rep := open(t, dst)
	defer r.Close()
	if rep.Seq != 2 || countParents(t, r) != 1 || auditCount(t, r) != 2 || strings.Join(readEvents(t, r, 0), ",") != "e1" {
		t.Fatalf("restored: seq %d, %d parents, %d audit rows, events %v", rep.Seq, countParents(t, r), auditCount(t, r), readEvents(t, r, 0))
	}
}

// ReadJournal doesn't hold the journal's lock while it hands out rows:
// every commit appends to the journal, so a slow reader (or one that
// commits, as here) would otherwise stop them all.
func TestReadJournalDoesNotBlockCommits(t *testing.T) {
	dir := t.TempDir()
	// A cache of 2 entries: the read below has to go to the files.
	s, _, err := Open(dir, testSchema, Options{JournalCache: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := range 6 {
		addEvent(t, s, fmt.Sprint("e", i))
	}
	done := make(chan error, 1)
	go func() {
		var seen []string
		err := ReadJournal(s, events, 0, func(e event) bool {
			seen = append(seen, e.ID)
			if len(seen) == 2 {
				// A commit from inside the callback: it needs the journal.
				if err := s.Update(host, "event", func(tx *Tx) error { return Insert(tx, events, event{ID: "late", What: "x"}) }); err != nil {
					t.Error(err)
				}
			}
			return true
		})
		if got := strings.Join(seen, ","); err == nil && got != "e5,e4,e3,e2,e1,e0" {
			err = fmt.Errorf("read %s: the entry committed meanwhile belongs to the next read", got)
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a commit made while the journal is being read never finished")
	}
	if got := strings.Join(readEvents(t, s, 0), ","); got != "late,e5,e4,e3,e2,e1,e0" {
		t.Fatalf("after the commit: %s", got)
	}
}
