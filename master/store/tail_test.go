// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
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

// A power cut can leave a hole in the end of the journal that wasn't synced
// yet: a damaged record, or a page that never arrived, with whole records
// behind it. While the log has all of them, the store opens and writes them
// again. It refuses, and leaves the file alone, when the hole is in what a
// snapshot has taken out of the log, and when there is more behind it than
// the log accounts for.
func TestJournalHole(t *testing.T) {
	src := t.TempDir()
	s, _ := open(t, src)
	for i := range 8 {
		addParent(t, s, fmt.Sprintf("p%d", i+1), fmt.Sprint(i+1))
		if i == 1 {
			if err := s.Snapshot(); err != nil {
				t.Fatal(err)
			}
		}
	}
	crash(s)
	files := map[string][]byte{}
	for _, name := range []string{snapshotName, walName, journalName} {
		files[name], _ = os.ReadFile(filepath.Join(src, name))
	}
	ends := func(b []byte) (at []int) {
		at, off := []int{0}, 0
		scanFrames(b, func(p []byte) { off += frameHeader + len(p); at = append(at, off) })
		return at
	}
	rec, log := ends(files[journalName]), ends(files[walName])
	if len(rec) != 9 || len(log) != 7 {
		t.Fatalf("%d journal and %d log records", len(rec)-1, len(log)-1)
	}
	flip := func(at ...int) func(j, l []byte) ([]byte, []byte) {
		return func(j, l []byte) ([]byte, []byte) {
			for _, a := range at {
				j[a] ^= 1
			}
			return j, l
		}
	}
	for _, c := range []struct {
		name   string
		damage func(journal, log []byte) ([]byte, []byte)
		opens  bool
	}{
		{"in commit 4's record", flip(rec[3] + frameHeader + 5), true},
		{"in the header of commit 3's, the first after the snapshot", flip(rec[2]), true},
		{"in commits 3's and 7's", flip(rec[2]+20, rec[6]+20), true},
		{"zeros from commit 4's to 6's", func(j, l []byte) ([]byte, []byte) { clear(j[rec[3]+3 : rec[5]+40]); return j, l }, true},
		{"in commit 2's record, which only the journal has", flip(rec[1] + 20), false},
		{"in commit 4's, and commit 8 is gone from the log", func(j, l []byte) ([]byte, []byte) { j[rec[3]+20] ^= 1; return j, l[:log[5]] }, false},
		{"in commits 4's and 8's, and commit 8 is gone from the log", func(j, l []byte) ([]byte, []byte) { j[rec[3]+20] ^= 1; j[rec[7]+20] ^= 1; return j, l[:log[5]] }, false},
	} {
		dir := t.TempDir()
		j, l := c.damage(bytes.Clone(files[journalName]), bytes.Clone(files[walName]))
		for name, b := range map[string][]byte{snapshotName: files[snapshotName], walName: l, journalName: j} {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s, _, err := Open(dir, testSchema, Options{SnapshotEvery: 1 << 30})
		now, _ := os.ReadFile(filepath.Join(dir, journalName))
		if !c.opens {
			if !errors.Is(err, ErrCorrupt) || !bytes.Equal(now, j) {
				t.Errorf("%s: not refused, or the refusal changed the journal: %v", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if rows := auditRows(t, s); len(rows) != 8 || rows[7].Seq != 8 || countParents(t, s) != 8 || !bytes.Equal(now, files[journalName]) {
			t.Errorf("%s: %d audit rows; the journal is not what it was", c.name, len(rows))
		}
		s.Close()
	}
}

// Once a snapshot has emptied the log, the journal is the only place its rows
// are. A store whose journal has lost its end opens, and says which commits'
// rows are gone; it says nothing while the log can write that end again.
func TestJournalEndGone(t *testing.T) {
	src := t.TempDir()
	s, _ := open(t, src)
	for i := range 6 {
		addParent(t, s, fmt.Sprintf("p%d", i+1), fmt.Sprint(i+1))
	}
	log, _ := os.ReadFile(filepath.Join(src, walName))
	s.Close()
	snap, _ := os.ReadFile(filepath.Join(src, snapshotName))
	j, _ := os.ReadFile(filepath.Join(src, journalName))
	at := []int{0}
	scanFrames(j, func(p []byte) { at = append(at, at[len(at)-1]+frameHeader+len(p)) })
	for _, c := range []struct {
		name string
		j    []byte
		from uint64 // the first commit whose row is gone; 0: none
	}{
		{"whole", j, 0},
		{"the last record cut short", j[:len(j)-3], 6},
		{"zeros in its place", append(bytes.Clone(j[:at[5]]), make([]byte, len(j)-at[5])...), 6},
		{"two records gone", j[:at[4]], 5},
		{"no journal", nil, 1},
	} {
		for _, inLog := range []bool{false, true} {
			dir := t.TempDir()
			os.WriteFile(filepath.Join(dir, journalName), c.j, 0o600)
			if inLog { // a crash before the snapshot
				os.WriteFile(filepath.Join(dir, walName), log, 0o600)
			} else {
				os.WriteFile(filepath.Join(dir, snapshotName), snap, 0o600)
			}
			s, _ := open(t, dir)
			h, want := s.Health(), c.from
			if inLog {
				want = 0
			}
			if h.JournalMissingFrom != want || (want != 0) != (h.JournalMissingTo == 6) || h.OK() != (want == 0) {
				t.Errorf("%s, in the log %v: health %q, want the rows from commit %d on reported", c.name, inLog, h, want)
			}
			if n := len(auditRows(t, s)); countParents(t, s) != 6 || (want == 0 && n != 6) || (want != 0 && n != int(want)-1) {
				t.Errorf("%s, in the log %v: %d parents and %d audit rows", c.name, inLog, countParents(t, s), n)
			}
			if err := s.Check(time.Second); err != nil {
				t.Errorf("%s: the store takes commits, and its check says %v", c.name, err)
			}
			s.Close()
		}
	}
}

// The rows that are gone are named too when commits came after the snapshot,
// whose rows the start writes from the log.
func TestJournalEndGoneBeforeTheLog(t *testing.T) {
	dir := t.TempDir()
	s, _ := open(t, dir)
	for i := range 4 {
		addParent(t, s, fmt.Sprintf("p%d", i+1), fmt.Sprint(i+1))
	}
	s.Close() // with a snapshot
	s, _ = open(t, dir)
	addParent(t, s, "p5", "5")
	addParent(t, s, "p6", "6")
	crash(s)
	j, _ := os.ReadFile(filepath.Join(dir, journalName))
	at := []int{0}
	scanFrames(j, func(p []byte) { at = append(at, at[len(at)-1]+frameHeader+len(p)) })
	for _, c := range []struct {
		left     int // records in the journal
		from, to uint64
	}{{6, 0, 0}, {5, 0, 0}, {4, 0, 0}, {3, 4, 4}, {1, 2, 4}, {0, 1, 4}} {
		os.WriteFile(filepath.Join(dir, journalName), j[:at[c.left]], 0o600)
		s, _ = open(t, dir)
		if h := s.Health(); h.JournalMissingFrom != c.from || h.JournalMissingTo != c.to {
			t.Errorf("%d of 6 records left, the snapshot at 4, two more commits in the log: health %q, want rows %d to %d reported", c.left, h, c.from, c.to)
		}
		if n := len(auditRows(t, s)); n != min(c.left, 4)+2 {
			t.Errorf("%d records left: %d audit rows", c.left, n)
		}
		crash(s)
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
