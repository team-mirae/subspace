// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// event is a row of a journal table in the test schema.
type event struct {
	ID   string `json:"id"`
	What string `json:"what"`
}

var events = Define(testSchema, &Table[event]{
	Name:    "events",
	ID:      func(e *event) string { return e.ID },
	Journal: true,
})

func addEvent(t *testing.T, s *Store, id string) {
	t.Helper()
	if err := s.Update(host, "event", func(tx *Tx) error { return Insert(tx, events, event{ID: id, What: "x"}) }); err != nil {
		t.Fatal(err)
	}
}

func readEvents(t *testing.T, s *Store, max int) []string {
	t.Helper()
	var ids []string
	if err := ReadJournal(s, events, max, func(e event) bool { ids = append(ids, e.ID); return true }); err != nil {
		t.Fatal(err)
	}
	return ids
}

func auditCount(t *testing.T, s *Store) int {
	t.Helper()
	a, err := ListJournal(s, Audit)
	if err != nil {
		t.Fatal(err)
	}
	return len(a)
}

// crash releases a store's files without the final snapshot (as if the
// process died).
func crash(s *Store) {
	s.wal.close()
	s.jnl.f.Close()
	s.lock.Close()
}

func TestJournalRowsStayOutOfMemoryAndSnapshot(t *testing.T) {
	dir := t.TempDir()
	s, _ := open(t, dir)
	addParent(t, s, "p1", "alpha")
	addEvent(t, s, "e1")
	addEvent(t, s, "e2")
	if len(s.tables) != 3 || s.tables[AuditTable] != nil || s.tables["events"] != nil { // parent, child, notes
		t.Fatalf("journal tables are held in memory: %v", len(s.tables))
	}
	if got := readEvents(t, s, 0); strings.Join(got, ",") != "e2,e1" {
		t.Fatalf("ReadJournal newest first: %v", got)
	}
	if err := s.Snapshot(); err != nil {
		t.Fatal(err)
	}
	snap, _ := os.ReadFile(filepath.Join(dir, snapshotName))
	if strings.Contains(string(snap), `"audit"`) || strings.Contains(string(snap), `"e1"`) {
		t.Fatal("snapshot holds journal rows")
	}
	s.Close()
	s, _ = open(t, dir)
	defer s.Close()
	if got := readEvents(t, s, 0); strings.Join(got, ",") != "e2,e1" || auditCount(t, s) != 3 {
		t.Fatalf("after reopen: %v, %d audit rows", got, auditCount(t, s))
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("List on a journal table should panic")
			}
		}()
		s.View(func(v *View) error { List(v, Audit); return nil })
	}()
}

func TestJournalOnlyCommitDoesNotWakeWatchers(t *testing.T) {
	s, _ := open(t, t.TempDir())
	defer s.Close()
	addParent(t, s, "p1", "alpha")
	v1, ch := s.Watch()
	addEvent(t, s, "e1")
	if v2, _ := s.Watch(); v2 != v1 {
		t.Fatalf("log-only commit moved the state version %d -> %d", v1, v2)
	}
	select {
	case <-ch:
		t.Fatal("log-only commit woke watchers")
	default:
	}
	addParent(t, s, "p2", "beta")
	select {
	case <-ch:
	default:
		t.Fatal("state commit did not wake watchers")
	}
}

// The journal is fsynced only before a snapshot; after a crash the log
// supplies whatever the journal lost, exactly once.
func TestJournalRecoveredFromLog(t *testing.T) {
	dir := t.TempDir()
	s, _ := open(t, dir)
	addParent(t, s, "p1", "alpha")
	s.Snapshot()
	addEvent(t, s, "e1")
	addEvent(t, s, "e2")
	crash(s)
	// Lose the journal's last record (never fsynced), keep the first ones.
	jp := filepath.Join(dir, journalName)
	b, _ := os.ReadFile(jp)
	var offs []int
	scanFrames(b, func(p []byte) { offs = append(offs, len(p)+frameHeader) })
	os.WriteFile(jp, b[:len(b)-offs[len(offs)-1]+5], 0o600) // plus a torn partial frame
	s, _ = open(t, dir)
	if got := readEvents(t, s, 0); strings.Join(got, ",") != "e2,e1" || auditCount(t, s) != 3 {
		t.Fatalf("after crash: %v, %d audit rows", got, auditCount(t, s))
	}
	crash(s)
	s, _ = open(t, dir) // replays the same log again: no duplicates
	defer s.Close()
	if got := readEvents(t, s, 0); strings.Join(got, ",") != "e2,e1" || auditCount(t, s) != 3 {
		t.Fatalf("after second open: %v, %d audit rows", got, auditCount(t, s))
	}
}

func TestJournalRotation(t *testing.T) {
	dir := t.TempDir()
	opts := Options{SnapshotEvery: 7, JournalSegment: 2048, JournalKeep: 3, JournalCache: 5}
	s, _, err := Open(dir, testSchema, opts)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		if err := s.Update(host, "event", func(tx *Tx) error {
			return Insert(tx, events, event{ID: fmt.Sprintf("e%03d", i), What: strings.Repeat("x", 100)})
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Every segment is younger than JournalMinAge: kept up to four times
	// JournalKeep, and past that the store says it is losing recent
	// history (round-8 #43).
	segs, _ := filepath.Glob(filepath.Join(dir, journalName+"*"))
	if len(segs) != 1+4*3 {
		t.Fatalf("%d journal files, want current + 12", len(segs))
	}
	if h := s.Health(); h.OK() || h.JournalShortened.IsZero() || !strings.Contains(h.String(), "audit journal rotating fast") {
		t.Fatalf("health after deleting young segments: %+v", h)
	}
	got := readEvents(t, s, 0)
	if len(got) == 0 || got[0] != "e199" || len(got) >= 200 {
		t.Fatalf("rotated journal: %d entries, newest %v", len(got), got[:1])
	}
	for i := 1; i < len(got); i++ {
		if got[i] >= got[i-1] {
			t.Fatalf("not newest first at %d: %v", i, got[i-1:i+1])
		}
	}
	// max bounds what is examined (events and audit rows alike).
	if n := len(readEvents(t, s, 10)); n != 5 {
		t.Fatalf("max 10 entries gave %d events, want 5", n)
	}
	s.Close()
	s, _, _ = Open(dir, testSchema, opts)
	if again := readEvents(t, s, 0); len(again) != len(got) || again[0] != "e199" {
		t.Fatalf("after reopen: %d entries", len(again))
	}
	if h := s.Health(); !h.OK() {
		t.Fatalf("health after reopening: %v", h)
	}
	s.Close()

	// A month later the old segments may go: back to JournalKeep, and
	// nothing to report.
	opts.Now = func() time.Time { return time.Now().Add(31 * 24 * time.Hour) }
	s, _, _ = Open(dir, testSchema, opts)
	defer s.Close()
	for i := range 20 {
		if err := s.Update(host, "event", func(tx *Tx) error {
			return Insert(tx, events, event{ID: fmt.Sprintf("f%03d", i), What: strings.Repeat("x", 100)})
		}); err != nil {
			t.Fatal(err)
		}
	}
	segs, _ = filepath.Glob(filepath.Join(dir, journalName+"*"))
	if len(segs) != 1+3 {
		t.Fatalf("%d journal files with every rotated one old, want current + 3", len(segs))
	}
	if h := s.Health(); !h.OK() {
		t.Fatalf("health after deleting old segments: %v", h)
	}
}

// A backup of a store whose journal is damaged can be restored: it has every
// journal record that can still be read, and the store says that some can't.
func TestBackupOfDamagedJournal(t *testing.T) {
	dir := t.TempDir()
	opts := Options{SnapshotEvery: 20, JournalSegment: 16 << 10, JournalCache: 10}
	s, _, err := Open(dir, testSchema, opts)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		if err := s.Update(host, "event", func(tx *Tx) error {
			return Insert(tx, events, event{ID: fmt.Sprintf("e%03d", i), What: strings.Repeat("x", 100)})
		}); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	// One bit in a rotated file, and another one cut short.
	flipped, cut := filepath.Join(dir, segName(1)), filepath.Join(dir, segName(2))
	b, _ := os.ReadFile(flipped)
	b[len(b)/2] ^= 0x10
	os.WriteFile(flipped, b, 0o600)
	if b, err = os.ReadFile(cut); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(cut, b[:len(b)-5], 0o600)

	s, _, err = Open(dir, testSchema, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	data, info, err := s.Backup()
	if err != nil || info.Seq != 200 {
		t.Fatalf("backup: %+v, %v", info, err)
	}
	if h := s.Health(); h.OK() || !strings.Contains(h.String(), "audit journal damaged") || !strings.Contains(h.String(), journalName+".") {
		t.Errorf("health after a backup that left something out: %q", h)
	}
	dst := filepath.Join(t.TempDir(), "restored")
	if _, err := RestoreSnapshot(dst, testSchema, data); err != nil {
		t.Fatalf("the backup can't be restored: %v", err)
	}
	r, _ := open(t, dst)
	defer r.Close()
	if got := readEvents(t, r, 0); len(got) != 198 || got[0] != "e199" || got[197] != "e000" || auditCount(t, r) != 198 {
		t.Errorf("restored: %d events and %d audit rows, want all but the two damaged ones", len(got), auditCount(t, r))
	}
}

// writeOldStore lays out a store as the version before the journal wrote
// it: audit and event rows inside the snapshot, and a log record after it.
func writeOldStore(t *testing.T, dir string) {
	t.Helper()
	os.MkdirAll(dir, 0o700)
	now := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	audit := map[string]json.RawMessage{}
	for seq := uint64(1); seq <= 3; seq++ {
		b, _ := json.Marshal(AuditEntry{Seq: seq, Time: now, Actor: host, Action: fmt.Sprint("old", seq)})
		audit[auditID(seq)] = b
	}
	snap := snapshot{Format: 1, Seq: 3, Time: now, Tables: map[string]map[string]json.RawMessage{
		"parent":   {"p1": json.RawMessage(`{"id":"p1","name":"alpha"}`)},
		"child":    {},
		AuditTable: audit,
		"events":   {"e0": json.RawMessage(`{"id":"e0","what":"old"}`)},
	}}
	payload, _ := json.Marshal(snap)
	os.WriteFile(filepath.Join(dir, snapshotName), appendFrame(nil, payload), 0o600)
	a4, _ := json.Marshal(AuditEntry{Seq: 4, Time: now, Actor: host, Action: "old4"})
	rec, _ := json.Marshal(record{Seq: 4, Time: now, Ops: []op{
		{Table: "parent", ID: "p2", Value: json.RawMessage(`{"id":"p2","name":"beta"}`)},
		{Table: AuditTable, ID: auditID(4), Value: a4},
	}})
	os.WriteFile(filepath.Join(dir, walName), appendFrame(nil, rec), 0o600)
}

func checkMigrated(t *testing.T, s *Store) {
	t.Helper()
	a, err := ListJournal(s, Audit)
	if err != nil || len(a) != 4 {
		t.Fatalf("want 4 audit rows after migration, got %d (%v)", len(a), err)
	}
	for i, e := range a {
		if e.Seq != uint64(i+1) || e.Action != fmt.Sprint("old", i+1) {
			t.Fatalf("audit row %d: %+v", i, e)
		}
	}
	if got := readEvents(t, s, 0); strings.Join(got, ",") != "e0" {
		t.Fatalf("events after migration: %v", got)
	}
	if countParents(t, s) != 2 || s.Seq() != 4 {
		t.Fatalf("state after migration: %d parents, seq %d", countParents(t, s), s.Seq())
	}
}

func TestMigrateAuditOutOfSnapshot(t *testing.T) {
	dir := t.TempDir()
	writeOldStore(t, dir)
	s, rep := open(t, dir)
	if rep.Migrated != 4 {
		t.Fatalf("migrated %d rows, want 4 (3 audit + 1 event)", rep.Migrated)
	}
	if h := s.Health(); !h.OK() {
		t.Fatalf("health after the migration: %q", h)
	}
	checkMigrated(t, s)
	snap, _ := os.ReadFile(filepath.Join(dir, snapshotName))
	if strings.Contains(string(snap), "old1") {
		t.Fatal("snapshot still holds the audit rows")
	}
	addParent(t, s, "p3", "gamma")
	s.Close()
	s, rep = open(t, dir)
	defer s.Close()
	if rep.Migrated != 0 || auditCount(t, s) != 5 {
		t.Fatalf("second open: migrated %d, %d audit rows", rep.Migrated, auditCount(t, s))
	}
}

// A crash after the migrated segment is written but before the snapshot
// that drops the rows: the next open must not write them twice.
func TestMigrationInterrupted(t *testing.T) {
	dir := t.TempDir()
	writeOldStore(t, dir)
	s, _ := open(t, dir)
	crash(s)
	writeOldStore(t, dir) // the old snapshot and log again; journal files stay
	s, _ = open(t, dir)
	defer s.Close()
	checkMigrated(t, s)
}

func TestCommitOverFrameLimitIsRefused(t *testing.T) {
	defer func(old int) { maxFramePayload = old }(maxFramePayload)
	dir := t.TempDir()
	s, _ := open(t, dir)
	addParent(t, s, "p1", "alpha")
	maxFramePayload = 4096
	err := s.Update(host, "big", func(tx *Tx) error {
		return Insert(tx, parents, parent{ID: "big", Name: strings.Repeat("x", 8192)})
	})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized commit: %v", err)
	}
	addParent(t, s, "p2", "beta") // still usable
	s.Close()
	s, _ = open(t, dir)
	defer s.Close()
	if countParents(t, s) != 2 {
		t.Fatalf("after reopen: %d parents", countParents(t, s))
	}
}

func TestBackupIncludesJournal(t *testing.T) {
	s, _ := open(t, t.TempDir())
	addParent(t, s, "p1", "alpha")
	addEvent(t, s, "e1")
	data, _, err := s.Backup()
	s.Close()
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "restored")
	if _, err := RestoreSnapshot(dst, testSchema, data); err != nil {
		t.Fatal(err)
	}
	r, _ := open(t, dst)
	defer r.Close()
	if got := readEvents(t, r, 0); strings.Join(got, ",") != "e1" || auditCount(t, r) != 2 || countParents(t, r) != 1 {
		t.Fatalf("restored: %v, %d audit rows", got, auditCount(t, r))
	}
	bad := append([]byte{}, data...)
	bad[len(bad)-1] ^= 1
	if _, err := RestoreSnapshot(filepath.Join(t.TempDir(), "x"), testSchema, bad); err == nil {
		t.Fatal("damaged journal in a backup restored")
	}
}

// A commit that the log holds has been made, whatever becomes of its journal
// record: its caller is not told that it failed. The store takes no other,
// and writes the record when it is opened again.
func TestCommitWhoseJournalRecordFails(t *testing.T) {
	dir := t.TempDir()
	s, _ := open(t, dir)
	addParent(t, s, "p1", "alpha")
	s.jnl.f.Close() // a write fails, as on a full disk
	add := func(id, name string) error {
		return s.Update(host, "add", func(tx *Tx) error { return Insert(tx, parents, parent{ID: id, Name: name}) })
	}
	if err := add("p2", "beta"); err != nil {
		t.Errorf("a commit that was made is reported as failed: %v", err)
	}
	if n := countParents(t, s); n != 2 {
		t.Fatalf("%d rows, want 2", n)
	}
	if err := add("p3", "gamma"); err == nil || s.Health().Broken == nil || s.Check(time.Second) == nil {
		t.Errorf("the next commit: %v, health %q", err, s.Health())
	}
	crash(s)
	s, _ = open(t, dir)
	if n, a := countParents(t, s), auditCount(t, s); n != 2 || a != 2 {
		t.Errorf("opened again: %d rows and %d audit rows, want 2 and 2", n, a)
	}

	// Not so if the log can't be synced any more either: then its first sync
	// may have promised too much.
	s.jnl.f.Close()
	testHookJournalFailed = func() { s.wal.f.Close() }
	defer func() { testHookJournalFailed = nil }()
	if err := add("p3", "gamma"); err == nil {
		t.Error("a commit is reported as made, and the file system took neither its journal record nor another sync of the log")
	}
	crash(s)
}
