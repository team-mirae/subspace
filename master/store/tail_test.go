// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// tailStore makes a store with three commits, closes it without a
// snapshot, and returns its directory, the log, and the offset of the
// log's last record.
func tailStore(t *testing.T) (dir string, log []byte, last int) {
	t.Helper()
	dir = t.TempDir()
	s, _ := open(t, dir)
	addParent(t, s, "p1", "a")
	addParent(t, s, "p2", "b")
	before, _ := os.ReadFile(filepath.Join(dir, walName))
	addParent(t, s, "p3", "c")
	s.jnl.close()
	s.wal.close()
	s.lock.Close()
	log, _ = os.ReadFile(filepath.Join(dir, walName))
	return dir, log, len(before)
}

func auditRows(t *testing.T, s *Store) []AuditEntry {
	t.Helper()
	rows, err := ListJournal(s, Audit)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// A last log record that is all there and fails its checksum is not what a
// crash leaves: the store refuses to open and leaves the files alone
// (it used to drop the commit and give its number to the
// next one).
func TestDamagedLastRecordRefused(t *testing.T) {
	dir, log, last := tailStore(t)
	for _, at := range []int{last + frameHeader, len(log) - 10, len(log) - 1} {
		bad := bytes.Clone(log)
		bad[at] ^= 0x01
		os.WriteFile(filepath.Join(dir, walName), bad, 0o600)
		_, _, err := Open(dir, testSchema, Options{})
		if !errors.Is(err, ErrLostCommits) || !errors.Is(err, ErrCorrupt) {
			t.Fatalf("flip at %d: opened, or the wrong refusal: %v", at, err)
		}
		if now, _ := os.ReadFile(filepath.Join(dir, walName)); !bytes.Equal(now, bad) {
			t.Fatalf("flip at %d: the refusal changed the log", at)
		}
	}
}

// The operator's override: the damaged record goes, its number is not
// given to another commit, and the audit log says what happened and who
// decided.
func TestAcceptLossDiscardsAndMarks(t *testing.T) {
	dir, log, _ := tailStore(t)
	log[len(log)-10] ^= 0x01
	os.WriteFile(filepath.Join(dir, walName), log, 0o600)
	who := Actor{Host: "host:operator@test"}
	s, rep, err := Open(dir, testSchema, Options{AcceptLoss: &who})
	if err != nil {
		t.Fatal(err)
	}
	l := rep.Lost
	if l == nil || l.LogBytes == 0 || l.From != 3 || l.To != 3 || l.JournalSeq != 3 || l.MarkSeq != 4 || rep.Seq != 4 || s.Seq() != 4 {
		t.Fatalf("report %+v lost %+v", rep, l)
	}
	if n := countParents(t, s); n != 2 {
		t.Fatalf("%d rows; the damaged commit must not be applied", n)
	}
	addParent(t, s, "p4", "d")
	if s.Seq() != 5 {
		t.Fatalf("next commit got %d: a lost commit's number was used again", s.Seq())
	}
	rows := auditRows(t, s)
	var seqs []uint64
	for _, r := range rows {
		seqs = append(seqs, r.Seq)
	}
	if len(rows) != 5 || rows[2].Action != "add parent" || rows[3].Action != LossAction || rows[3].Actor != who {
		t.Fatalf("audit rows %v: %+v", seqs, rows)
	}
	var noted Loss
	if len(rows[3].Changes) != 1 || json.Unmarshal(rows[3].Changes[0].After, &noted) != nil || noted.From != 3 || noted.To != 3 {
		t.Fatalf("mark: %+v", rows[3])
	}
	s.Close()

	// Afterwards the store opens as any other.
	s, rep, err = Open(dir, testSchema, Options{})
	if err != nil || rep.Lost != nil || rep.TornTail || rep.Seq != 5 || countParents(t, s) != 3 {
		t.Fatalf("after the repair: %v %+v", err, rep)
	}
	s.Close()
}

// A commit's journal record is written only after its log record is
// synced. A journal that is ahead of the log therefore shows commits that
// had finished and are gone, however clean or crash-like the log's end
// looks: cut inside the last record, or exactly before it.
func TestLogBehindJournalRefused(t *testing.T) {
	dir, log, last := tailStore(t)
	for _, cut := range []int{last, last + 5, len(log) - 1} {
		os.WriteFile(filepath.Join(dir, walName), log[:cut], 0o600)
		_, _, err := Open(dir, testSchema, Options{})
		if !errors.Is(err, ErrLostCommits) {
			t.Fatalf("cut at %d: opened, or the wrong refusal: %v", cut, err)
		}
		if now, _ := os.ReadFile(filepath.Join(dir, walName)); len(now) != cut {
			t.Fatalf("cut at %d: the refusal changed the log (%d bytes)", cut, len(now))
		}
	}
	who := Actor{Host: "host:operator@test"}
	s, rep, err := Open(dir, testSchema, Options{AcceptLoss: &who})
	if err != nil || rep.Lost == nil || rep.Lost.From != 3 || rep.Lost.To != 3 || rep.Lost.JournalSeq != 3 || rep.Lost.LogBytes != 0 {
		t.Fatalf("%v %+v %+v", err, rep, rep.Lost)
	}
	addParent(t, s, "p4", "d")
	if s.Seq() != 5 || countParents(t, s) != 3 {
		t.Fatalf("seq %d", s.Seq())
	}
	s.Close()
	if s, _, err = Open(dir, testSchema, Options{}); err != nil {
		t.Fatal(err)
	}
	s.Close()
}

// An ordinary crash stays recoverable without anyone's help: the append
// was cut short, and the journal, written after the log, has no record of
// the commit either.
func TestCrashTailStillRecovers(t *testing.T) {
	dir, log, last := tailStore(t)
	jpath := filepath.Join(dir, journalName)
	jb, _ := os.ReadFile(jpath)
	var sizes []int
	scanFrames(jb, func(p []byte) { sizes = append(sizes, len(p)+frameHeader) })
	if len(sizes) != 3 {
		t.Fatalf("journal has %d records", len(sizes))
	}
	jb = jb[:len(jb)-sizes[2]]
	for _, tail := range [][]byte{
		log[:last+5],     // inside the header
		log[:len(log)-1], // inside the payload
		append(bytes.Clone(log[:len(log)-7]), make([]byte, 7)...), // grown by the filesystem, data never written
		append(bytes.Clone(log[:last]), make([]byte, 512)...),     // nothing but zeros
	} {
		os.WriteFile(filepath.Join(dir, walName), tail, 0o600)
		os.WriteFile(jpath, jb, 0o600)
		s, rep, err := Open(dir, testSchema, Options{SnapshotEvery: 1 << 30})
		if err != nil || !rep.TornTail || rep.Lost != nil || rep.Seq != 2 || countParents(t, s) != 2 {
			t.Fatalf("tail of %d bytes: %v %+v", len(tail)-last, err, rep)
		}
		s.jnl.close()
		s.wal.close()
		s.lock.Close()
	}
}

// The journal's own last record. Cut short, it is a crash. Whole and
// failing its checksum, it is written again from the log while the log
// still has it; once a snapshot has emptied the log, it is refused like
// the log's, and given up only under the override.
func TestJournalDamagedLastRecord(t *testing.T) {
	dir, _, _ := tailStore(t)
	jpath := filepath.Join(dir, journalName)
	jb, _ := os.ReadFile(jpath)
	bad := bytes.Clone(jb)
	bad[len(bad)-10] ^= 0x01
	reopen := func(what string, tail []byte) *Store {
		t.Helper()
		os.WriteFile(jpath, tail, 0o600)
		s, rep, err := Open(dir, testSchema, Options{SnapshotEvery: 1 << 30})
		if err != nil || rep.Lost != nil || rep.Seq != 3 {
			t.Fatalf("%s: %v %+v", what, err, rep)
		}
		if rows := auditRows(t, s); len(rows) != 3 || rows[2].Seq != 3 {
			t.Fatalf("%s: audit rows %+v", what, rows)
		}
		return s
	}
	s := reopen("short journal tail", jb[:len(jb)-3])
	s.jnl.close()
	s.wal.close()
	s.lock.Close()
	s = reopen("damaged journal record, still in the log", bad)
	// The snapshot empties the log: from here on the journal is the only
	// place its rows are.
	if err := s.Snapshot(); err != nil {
		t.Fatal(err)
	}
	s.Close()

	os.WriteFile(jpath, bad, 0o600)
	if _, _, err := Open(dir, testSchema, Options{}); !errors.Is(err, ErrLostCommits) {
		t.Fatalf("damaged journal record that the log no longer holds: %v", err)
	}
	if now, _ := os.ReadFile(jpath); !bytes.Equal(now, bad) {
		t.Fatal("the refusal changed the journal")
	}
	who := Actor{Host: "host:operator@test"}
	s, rep, err := Open(dir, testSchema, Options{AcceptLoss: &who})
	if err != nil || rep.Lost == nil || rep.Lost.JournalBytes == 0 || rep.Lost.From != 0 || rep.Seq != 4 || countParents(t, s) != 3 {
		t.Fatalf("%v %+v %+v", err, rep, rep.Lost)
	}
	if rows := auditRows(t, s); len(rows) != 3 || rows[1].Seq != 2 || rows[2].Action != LossAction {
		t.Fatalf("audit rows: %+v", rows)
	}
	s.Close()
	if s, _, err = Open(dir, testSchema, Options{}); err != nil {
		t.Fatal(err)
	}
	s.Close()
}
