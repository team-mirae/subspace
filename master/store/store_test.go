// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A small schema: parents, children with a foreign key and a unique name.
type parent struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type child struct {
	ID       string `json:"id"`
	ParentID string `json:"parent_id"`
	Name     string `json:"name"`
}

var (
	testSchema = NewSchema()
	parents    = Define(testSchema, &Table[parent]{
		Name:   "parent",
		ID:     func(p *parent) string { return p.ID },
		Unique: []Unique[parent]{{Name: "name", Key: func(p *parent) (string, bool) { return p.Name, p.Name != "" }}},
		Check: func(_ Reader, old, new *parent) error {
			if old != nil && old.Name != new.Name {
				return errors.New("name is immutable")
			}
			return nil
		},
	})
	children = Define(testSchema, &Table[child]{
		Name: "child",
		ID:   func(c *child) string { return c.ID },
		Refs: []Ref[child]{{Name: "parent", Table: "parent", IDs: func(c *child) []string { return []string{c.ParentID} }}},
	})
)

var host = Actor{Host: "test"}

func open(t *testing.T, dir string) (*Store, *OpenReport) {
	t.Helper()
	s, rep, err := Open(dir, testSchema, Options{SnapshotEvery: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	return s, rep
}

func addParent(t *testing.T, s *Store, id, name string) {
	t.Helper()
	if err := s.Update(host, "add parent", func(tx *Tx) error {
		return Insert(tx, parents, parent{ID: id, Name: name})
	}); err != nil {
		t.Fatal(err)
	}
}

func countParents(t *testing.T, s *Store) int {
	var n int
	s.View(func(v *View) error { n = len(List(v, parents)); return nil })
	return n
}

func TestConstraints(t *testing.T) {
	s, _ := open(t, t.TempDir())
	defer s.Close()
	addParent(t, s, "p1", "alpha")

	cases := []struct {
		name string
		fn   func(tx *Tx) error
	}{
		{"duplicate unique key", func(tx *Tx) error { return Put(tx, parents, parent{ID: "p2", Name: "alpha"}) }},
		{"dangling foreign key", func(tx *Tx) error { return Put(tx, children, child{ID: "c1", ParentID: "nope"}) }},
		{"immutable field", func(tx *Tx) error { return Put(tx, parents, parent{ID: "p1", Name: "beta"}) }},
		{"duplicate insert", func(tx *Tx) error { return Insert(tx, parents, parent{ID: "p1", Name: "alpha"}) }},
		{"direct audit write", func(tx *Tx) error { return Put(tx, Audit, AuditEntry{Seq: 99}) }},
		{"delete audit row", func(tx *Tx) error { return Delete(tx, Audit, auditID(1)) }},
	}
	for _, c := range cases {
		if err := s.Update(host, c.name, c.fn); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}

	// Delete restricted while referenced, allowed once the child is gone.
	if err := s.Update(host, "add child", func(tx *Tx) error {
		return Put(tx, children, child{ID: "c1", ParentID: "p1"})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(host, "del parent", func(tx *Tx) error { return Delete(tx, parents, "p1") }); !errors.Is(err, ErrConstraint) {
		t.Fatalf("referenced delete: %v", err)
	}
	// Deleting both in one transaction is fine (constraints are deferred).
	if err := s.Update(host, "del both", func(tx *Tx) error {
		if err := Delete(tx, children, "c1"); err != nil {
			return err
		}
		return Delete(tx, parents, "p1")
	}); err != nil {
		t.Fatal(err)
	}
	// A unique key freed and reused in one transaction is fine too.
	addParent(t, s, "p3", "gamma")
	if err := s.Update(host, "swap", func(tx *Tx) error {
		if err := Delete(tx, parents, "p3"); err != nil {
			return err
		}
		return Put(tx, parents, parent{ID: "p4", Name: "gamma"})
	}); err != nil {
		t.Fatal(err)
	}
	// A failed transaction changes nothing.
	before := s.Seq()
	s.Update(host, "partial", func(tx *Tx) error {
		Put(tx, parents, parent{ID: "p5", Name: "ok"})
		return Put(tx, children, child{ID: "c9", ParentID: "missing"})
	})
	if s.Seq() != before || countParents(t, s) != 1 {
		t.Fatal("failed transaction left changes behind")
	}
}

func TestAuditAndActor(t *testing.T) {
	s, _ := open(t, t.TempDir())
	defer s.Close()
	if err := s.Update(Actor{}, "x", func(tx *Tx) error { return nil }); err == nil {
		t.Fatal("anonymous change accepted")
	}
	actor := Actor{UserID: "u1", CredentialID: "cred", AuthClass: "classical"}
	if err := s.Update(actor, "parent.add", func(tx *Tx) error {
		return Put(tx, parents, parent{ID: "p1", Name: "alpha"})
	}); err != nil {
		t.Fatal(err)
	}
	// A no-op update writes nothing, not even an audit row.
	if err := s.Update(actor, "noop", func(tx *Tx) error {
		return Put(tx, parents, parent{ID: "p1", Name: "alpha"})
	}); err != nil {
		t.Fatal(err)
	}
	a, err := ListJournal(s, Audit)
	if err != nil || len(a) != 1 {
		t.Fatalf("want 1 audit row, got %d (%v)", len(a), err)
	}
	e := a[0]
	if e.Actor != actor || e.Action != "parent.add" || len(e.Changes) != 1 || e.Changes[0].Before != nil || e.Changes[0].After == nil {
		t.Fatalf("bad audit entry: %+v", e)
	}
}

func TestReopenAndSnapshot(t *testing.T) {
	dir := t.TempDir()
	s, _ := open(t, dir)
	for i := 0; i < 10; i++ {
		addParent(t, s, fmt.Sprint("p", i), fmt.Sprint("n", i))
	}
	if err := s.Snapshot(); err != nil {
		t.Fatal(err)
	}
	for i := 10; i < 15; i++ {
		addParent(t, s, fmt.Sprint("p", i), fmt.Sprint("n", i))
	}
	// Simulate a crash: drop the store without Close (no final snapshot).
	s.wal.close()
	s.lock.Close()

	s2, rep := open(t, dir)
	defer s2.Close()
	if rep.SnapshotSeq != 10 || rep.Replayed != 5 || rep.Seq != 15 || rep.TornTail {
		t.Fatalf("report: %+v", rep)
	}
	if countParents(t, s2) != 15 {
		t.Fatal("rows lost")
	}
}

// A crash after the snapshot rename but before the log reset leaves records
// already in the snapshot; replay must skip them.
func TestCrashBetweenSnapshotAndLogReset(t *testing.T) {
	dir := t.TempDir()
	s, _ := open(t, dir)
	for i := 0; i < 5; i++ {
		addParent(t, s, fmt.Sprint("p", i), fmt.Sprint("n", i))
	}
	oldLog, _ := os.ReadFile(filepath.Join(dir, walName))
	if err := s.Snapshot(); err != nil {
		t.Fatal(err)
	}
	s.wal.close()
	s.lock.Close()
	os.WriteFile(filepath.Join(dir, walName), oldLog, 0o600) // put the stale log back

	s2, rep := open(t, dir)
	defer s2.Close()
	if rep.Seq != 5 || rep.Replayed != 0 || countParents(t, s2) != 5 {
		t.Fatalf("report %+v, %d rows", rep, countParents(t, s2))
	}
	addParent(t, s2, "p5", "n5") // and the store keeps working
}

// Truncating the log anywhere inside the last record loses exactly that
// record; the store reopens, reports the torn tail and accepts new commits.
func TestTornTailAtEveryOffset(t *testing.T) {
	src := t.TempDir()
	s, _ := open(t, src)
	addParent(t, s, "p1", "a")
	addParent(t, s, "p2", "b")
	before, _ := os.ReadFile(filepath.Join(src, walName))
	addParent(t, s, "p3", "c")
	full, _ := os.ReadFile(filepath.Join(src, walName))
	s.wal.close()
	s.lock.Close()

	for cut := len(before) + 1; cut < len(full); cut++ {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, walName), full[:cut], 0o600)
		s, rep, err := Open(dir, testSchema, Options{})
		if err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		if !rep.TornTail || rep.Seq != 2 || countParents(t, s) != 2 {
			t.Fatalf("cut %d: report %+v", cut, rep)
		}
		addParent(t, s, "p3", "c")
		s.Close()
		s, rep, err = Open(dir, testSchema, Options{})
		if err != nil || rep.TornTail || countParents(t, s) != 3 {
			t.Fatalf("cut %d: after repair: %v %+v", cut, err, rep)
		}
		s.Close()
	}

	// Zeros appended by the filesystem after a crash are also a torn tail.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, walName), append(full, make([]byte, 4096)...), 0o600)
	s, rep, err := Open(dir, testSchema, Options{})
	if err != nil || !rep.TornTail || countParents(t, s) != 3 {
		t.Fatalf("zero tail: %v %+v", err, rep)
	}
	s.Close()
}

// Damage anywhere but the tail must stop the store from opening.
func TestCorruptionRefusesToOpen(t *testing.T) {
	src := t.TempDir()
	s, _ := open(t, src)
	for i := 0; i < 3; i++ {
		addParent(t, s, fmt.Sprint("p", i), fmt.Sprint("n", i))
	}
	log, _ := os.ReadFile(filepath.Join(src, walName))
	s.Snapshot()
	snap, _ := os.ReadFile(filepath.Join(src, snapshotName))
	s.Close()

	_, first, _ := readFrame(log)
	for _, tc := range []struct {
		name, file string
		data       []byte
		at         int
	}{
		{"flip in first log record", walName, log, frameHeader + 3},
		{"flip in first log length", walName, log, 5},
		{"flip in first log magic", walName, log, 1},
		{"flip in last record's length", walName, log, lastStart(log) + 5},
		{"flip in snapshot", snapshotName, snap, len(snap) / 2},
	} {
		dir := t.TempDir()
		d := append([]byte{}, tc.data...)
		d[tc.at] ^= 0x40
		os.WriteFile(filepath.Join(dir, tc.file), d, 0o600)
		if _, _, err := Open(dir, testSchema, Options{}); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: want ErrCorrupt, got %v", tc.name, err)
		}
	}
	_ = first
}

// lastStart returns the offset of the last frame in b.
func lastStart(b []byte) int {
	off, last := 0, 0
	for {
		_, n, res := readFrame(b[off:])
		if res != frameOK {
			return last
		}
		last = off
		off += n
	}
}

func TestExclusiveLock(t *testing.T) {
	dir := t.TempDir()
	s, _ := open(t, dir)
	defer s.Close()
	if _, _, err := Open(dir, testSchema, Options{}); err == nil {
		t.Fatal("second Open of the same directory succeeded")
	}
}

// TestKill9 runs a child process that commits as fast as it can and prints
// each sequence number after Update returns (so after the fsync). The parent
// SIGKILLs it mid-stream, reopens the store, and checks that every
// acknowledged commit survived and the log replays cleanly. Repeated with
// snapshots interleaved.
func TestKill9(t *testing.T) {
	if os.Getenv("STORE_CRASH_CHILD") != "" {
		crashChild()
		return
	}
	for round := 0; round < 8; round++ {
		dir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestKill9$")
		cmd.Env = append(os.Environ(), "STORE_CRASH_CHILD="+dir)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(out)
		var acked uint64
		deadline := time.After(time.Duration(50+round*40) * time.Millisecond)
	read:
		for sc.Scan() {
			if n, err := strconv.ParseUint(strings.TrimSpace(sc.Text()), 10, 64); err == nil {
				acked = n
			}
			select {
			case <-deadline:
				break read
			default:
			}
		}
		cmd.Process.Signal(syscall.SIGKILL)
		cmd.Wait()
		if acked == 0 {
			t.Fatalf("round %d: child acknowledged nothing", round)
		}
		s, rep, err := Open(dir, testSchema, Options{})
		if err != nil {
			t.Fatalf("round %d: reopen after kill: %v", round, err)
		}
		if rep.Seq < acked {
			t.Fatalf("round %d: acknowledged seq %d lost (store at %d)", round, acked, rep.Seq)
		}
		if n := countParents(t, s); uint64(n) != rep.Seq {
			t.Fatalf("round %d: %d rows for seq %d", round, n, rep.Seq)
		}
		all, err := ListJournal(s, Audit)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if audits := len(all); uint64(audits) != rep.Seq {
			t.Fatalf("round %d: %d audit rows for seq %d", round, audits, rep.Seq)
		}
		t.Logf("round %d: acked %d, recovered %d (snapshot %d, replayed %d, torn %v)",
			round, acked, rep.Seq, rep.SnapshotSeq, rep.Replayed, rep.TornTail)
		s.Close()
	}
}

func crashChild() {
	dir := os.Getenv("STORE_CRASH_CHILD")
	s, _, err := Open(dir, testSchema, Options{SnapshotEvery: 37})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for i := 0; ; i++ {
		err := s.Update(host, "add", func(tx *Tx) error {
			return Insert(tx, parents, parent{ID: fmt.Sprintf("p%06d", i), Name: fmt.Sprintf("n%06d", i)})
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(s.Seq())
	}
}

func TestBackupRestore(t *testing.T) {
	s, _ := open(t, t.TempDir())
	for i := 0; i < 5; i++ {
		addParent(t, s, fmt.Sprint("p", i), fmt.Sprint("n", i))
	}
	data, info, err := s.Backup()
	if err != nil || info.Seq != 5 || info.Time.IsZero() {
		t.Fatal(info, err)
	}
	if got, err := ReadBackupInfo(data); err != nil || got.Seq != 5 || !got.Time.Equal(info.Time) {
		t.Fatalf("ReadBackupInfo: %+v %v, want %+v", got, err, info)
	}
	s.Close()
	dst := filepath.Join(t.TempDir(), "restored")
	if _, err := RestoreSnapshot(dst, testSchema, data); err != nil {
		t.Fatal(err)
	}
	r, rep, err := Open(dst, testSchema, Options{})
	if err != nil || rep.Seq != 5 || countParents(t, r) != 5 {
		t.Fatalf("restored: %+v %v", rep, err)
	}
	addParent(t, r, "p9", "n9") // usable after restore
	r.Close()
	if _, err := RestoreSnapshot(dst, testSchema, data); err == nil {
		t.Fatal("restored over a non-empty directory")
	}
	data[len(data)/2] ^= 1
	if _, err := RestoreSnapshot(filepath.Join(t.TempDir(), "x"), testSchema, data); err == nil {
		t.Fatal("corrupt backup restored")
	}
}

// A schema that gained a table can still be opened by the older schema
// (rollback) as long as the new table is empty: snapshots leave empty
// tables out.
func TestOlderSchemaOpensWhileNewTableEmpty(t *testing.T) {
	older := NewSchema()
	Define(older, &Table[parent]{Name: "parent", ID: func(p *parent) string { return p.ID }})
	dir := t.TempDir()
	s, _ := open(t, dir)
	addParent(t, s, "p1", "n1")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, _, err := Open(dir, older, Options{SnapshotEvery: 1 << 30})
	if err != nil {
		t.Fatalf("older schema refused a store whose new table is empty: %v", err)
	}
	s2.Close()
}
