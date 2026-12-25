// SPDX-License-Identifier: BSD-2-Clause

// Package store is master's embedded, single-writer datastore
// (docs/spec.md §3 "Storage"): an append-only log of checksummed JSON
// records, fsynced on every commit, plus periodic snapshots; the log is
// replayed on startup.
//
// Integrity rules live here, not in callers: every table declares its unique
// keys, foreign keys (always ON DELETE RESTRICT) and row checks, and a commit
// that would break any of them is rejected as a whole. Every commit also
// writes an audit row describing its changes, in the same atomic record.
// Audit rows and other journal tables live in rotated journal files, not in
// memory or snapshots (journal.go).
package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// File names inside the store directory.
const (
	walName      = "log"
	snapshotName = "snapshot"
	lockName     = "lock"
)

// Options tunes a store.
type Options struct {
	// SnapshotEvery takes a snapshot after this many commits (default 1000).
	SnapshotEvery int
	// Now is the clock used for commit and audit timestamps (default time.Now).
	Now func() time.Time
	// JournalSegment rotates the journal file past this many bytes
	// (default 16 MiB); JournalKeep rotated segments are kept (default 16,
	// older ones are deleted); JournalCache recent journal entries are kept
	// in memory for ReadJournal (default 2048).
	JournalSegment int64
	JournalKeep    int
	JournalCache   int
	// JournalMinAge keeps rotated segments past JournalKeep while their
	// newest record is younger than this (default 30 days), up to
	// JournalMaxKeep segments in all (default four times JournalKeep).
	// When even that cap deletes a segment younger than JournalMinAge,
	// Health says so (JournalShortened) and the log warns: the audit
	// history is being pushed out faster than it should be (round-8 #43).
	JournalMinAge  time.Duration
	JournalMaxKeep int
	// Log receives what the store deals with by itself and no caller can
	// act on: a snapshot that failed, and when one works again (default:
	// nowhere).
	Log *slog.Logger
	// JournalBudget names the budget a commit's journal bytes count
	// against, by who commits and what, and says how many shares that
	// budget has (always the same for one name; 0 is one); "" (and a nil
	// func) means none. JournalBudgetBytes is a share's journal bytes per
	// day (default: a sixteenth of JournalMaxKeep segments spread over
	// JournalMinAge, about 2 MiB with the defaults). A commit past its
	// budget gets ErrBudget (budget.go).
	JournalBudget      func(a Actor, action string) (name string, shares int)
	JournalBudgetBytes int64
	// AcceptLoss, when set, lets Open go on where it would return
	// ErrLostCommits: the damaged record is discarded, the sequence numbers
	// of what was lost are never used again, and an audit row by this actor
	// records what was given up (OpenReport.Lost). For an operator's
	// one-time decision (`master repair`); a server never sets it.
	AcceptLoss *Actor
}

// ErrLostCommits means the newest commits can't all be read back: the log
// or the journal ends in a whole record that fails its checksum, or the
// journal holds commits the log no longer has. Unlike a record cut short by
// a crash, these may have been acknowledged, so Open refuses rather than
// carry on without them. It is also an ErrCorrupt. The ways
// out are a restore from backup, or Options.AcceptLoss.
var ErrLostCommits = fmt.Errorf("%w: the newest commits are damaged or missing", ErrCorrupt)

// Loss is what Open gave up under Options.AcceptLoss.
type Loss struct {
	// LogBytes and JournalBytes are the sizes of the whole final records
	// that failed their checksum and were discarded (0: none).
	LogBytes     int `json:"log_bytes,omitempty"`
	JournalBytes int `json:"journal_bytes,omitempty"`
	// JournalSeq is the newest commit the journal holds that the log has
	// lost (0: none). Their audit rows are still in the journal; their
	// changes are not in the tables.
	JournalSeq uint64 `json:"journal_seq,omitempty"`
	// From..To are the sequence numbers given up; no later commit gets
	// one of them. Zero when only a journal record was lost.
	From uint64 `json:"from,omitempty"`
	To   uint64 `json:"to,omitempty"`
	// MarkSeq is the audit row (action LossAction) that records the above.
	MarkSeq uint64 `json:"-"`
}

// LossAction is the action of the audit row Open writes under
// Options.AcceptLoss; its one change, on table "store", holds the Loss.
const LossAction = "store.accept-loss"

// OpenReport describes what Open found, for logging by the caller.
type OpenReport struct {
	SnapshotSeq uint64 // sequence number of the snapshot loaded (0 = none)
	Replayed    int    // log records applied after the snapshot
	Seq         uint64 // last committed sequence number
	// TornTail is set when an incomplete final log record (a commit that
	// never finished) was discarded. TornBytes is its size on disk.
	TornTail  bool
	TornBytes int
	// Lost is set when Open went on under Options.AcceptLoss.
	Lost *Loss
	// Migrated counts journal-table rows (audit, ssh log) moved out of an
	// older snapshot into the journal.
	Migrated int
	// LastTime is the time of the newest commit or snapshot found (zero in
	// a new store). A host clock that reads earlier than it is wrong.
	LastTime time.Time
}

// Store is an open datastore. All methods are safe for concurrent use;
// writes are serialized.
type Store struct {
	dir    string
	schema *Schema
	opts   Options
	lock   *os.File
	log    *slog.Logger

	// wmu serializes writers (Update, Snapshot, Close); Backup holds it only
	// long enough to pin one moment. What only a writer touches (wal, the
	// snapshot retry state) is guarded by it alone.
	wmu sync.Mutex

	// mu guards tables and vers. View holds it for reading; a commit holds
	// it for writing only while it applies its changes in memory. Nothing
	// else takes it, and Seq, Watch and ReadJournal must never: sync.RWMutex
	// makes new readers wait once a writer waits, so a reader that took mu
	// again inside a View would wait for the commit that waits for its
	// View, for good (finding #92: that froze the whole coordinator).
	mu     sync.RWMutex
	tables map[string]*table // state table -> its rows
	vers   map[string]uint64 // table -> seq of the last commit that changed it

	// Read without mu (see above) and written while mu is held for writing:
	// inside a View they don't move, and agree with what the View shows.
	seq atomic.Uint64
	// watch is replaced by every commit that changes a watched table: Watch
	// returns its seq, and its channel is closed when the next one lands.
	watch  atomic.Pointer[watchState]
	closed atomic.Bool

	// budgets holds what is left of each journal budget; guarded by wmu.
	budgets map[string]*budget

	wal   *walFile
	jnl   *journal
	since atomic.Int64 // commits since the last snapshot

	hmu    sync.Mutex // guards health
	health Health
	// Automatic snapshots after a failure (writer only): none before
	// snapRetry, and none at all once snapStopped.
	snapRetry   time.Time
	snapStopped bool

	viewProbe, writeProbe probe // Check
	nest                  nesting

	// Filled by replay for Open: journal rows found in the snapshot (an
	// older store) and journal records from log records after it.
	migrateJ []journalRecord
	pendingJ []journalRecord
}

// watchState is what Watch returns: the seq of the last commit that changed
// a watched table, and a channel that the next such commit closes.
type watchState struct {
	seq     uint64
	changed chan struct{}
}

// record is one commit in the log.
type record struct {
	Seq  uint64    `json:"seq"`
	Time time.Time `json:"time"`
	Ops  []op      `json:"ops"`
}

type op struct {
	Table string          `json:"t"`
	ID    string          `json:"id"`
	Value json.RawMessage `json:"v,omitempty"` // nil = delete
}

// snapshot is the full state at Seq.
type snapshot struct {
	Format int                                   `json:"format"`
	Seq    uint64                                `json:"seq"`
	Time   time.Time                             `json:"time"`
	Tables map[string]map[string]json.RawMessage `json:"tables"`
}

// Open opens or creates the store in dir (mode 0700), loading the snapshot
// and replaying the log. It takes an exclusive lock on the directory so two
// processes can never write the same store.
func Open(dir string, schema *Schema, opts Options) (*Store, *OpenReport, error) {
	if opts.SnapshotEvery <= 0 {
		opts.SnapshotEvery = 1000
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.JournalSegment <= 0 {
		opts.JournalSegment = defaultSegment
	}
	if opts.JournalKeep <= 0 {
		opts.JournalKeep = defaultKeep
	}
	if opts.JournalCache <= 0 {
		opts.JournalCache = defaultCache
	}
	if opts.JournalMinAge <= 0 {
		opts.JournalMinAge = defaultMinAge
	}
	if opts.JournalMaxKeep < opts.JournalKeep {
		opts.JournalMaxKeep = 4 * opts.JournalKeep
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, lockName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, nil, fmt.Errorf("store: %s is in use by another process: %w", dir, err)
	}
	s := newStore(schema)
	s.dir, s.opts, s.lock, s.log = dir, opts, lock, opts.Log
	s.nest.on = underTest()
	rep, walEnd, err := s.load()
	if err != nil {
		lock.Close()
		return nil, nil, err
	}
	// The journal is looked at before the log is touched: a refusal
	// leaves the log as it was found, discarded tail included.
	j, err := openJournal(dir, opts)
	if err != nil {
		lock.Close()
		return nil, nil, err
	}
	if err := s.checkTail(rep, j); err != nil {
		j.close()
		lock.Close()
		return nil, nil, err
	}
	if s.wal, err = openWAL(filepath.Join(dir, walName), walEnd); err != nil {
		j.close()
		lock.Close()
		return nil, nil, err
	}
	// Every table starts at the version the store was opened at; a commit
	// moves the tables it changes to its own seq, which is higher.
	for name := range s.tables {
		s.vers[name] = s.seq.Load()
	}
	s.watch.Store(&watchState{seq: s.seq.Load(), changed: make(chan struct{})})
	if err := s.openJournal(rep, j); err != nil {
		s.wal.close()
		lock.Close()
		return nil, nil, err
	}
	if rep.Lost != nil {
		if err := s.markLoss(rep); err != nil {
			s.jnl.close()
			s.wal.close()
			lock.Close()
			return nil, nil, err
		}
	}
	// Clean up temporaries from an interrupted snapshot.
	if tmps, _ := filepath.Glob(filepath.Join(dir, ".tmp-*")); len(tmps) > 0 {
		for _, t := range tmps {
			os.Remove(t)
		}
	}
	return s, rep, nil
}

// newStore returns a store with an empty table for every state table of
// schema and nothing on disk (Open fills in the rest).
func newStore(schema *Schema) *Store {
	s := &Store{schema: schema, tables: map[string]*table{}, vers: map[string]uint64{}}
	for name, def := range schema.tables {
		if !def.journal() {
			s.tables[name] = newTable()
		}
	}
	s.watch.Store(&watchState{changed: make(chan struct{})})
	return s
}

// checkTail compares what replay made of the log with the journal j.
// A commit's journal record is written only once its log record is synced,
// so a journal that is ahead of the log proves the log has lost commits
// that had finished; a crash can't leave that. Open then stops with
// ErrLostCommits, or under Options.AcceptLoss notes what is given up and
// moves the sequence number past it, so no number of a lost commit is used
// for another one.
//
// The journal's own last record, when it is whole and fails its checksum
// (j.bad), is no loss while the log still holds that record and all after
// it: openJournal writes them again from there. (The journal is not synced
// at every commit, so it is the likelier of the two files to come back
// from a power cut with a bad end.) When the log no longer covers it, the
// record may be the audit row of a commit, or the trace of one the log has
// lost, and Open stops in the same way.
//
// A power cut can also leave a hole in that unsynced end, with records that
// did reach the disk behind it (j.damage). It is no loss under the same
// condition, if besides nothing behind the hole is newer than the log, and
// the end is no longer than what the log writes again: whatever can't be read
// in it is then a record the log has. Any other damage is ErrCorrupt.
func (s *Store) checkTail(rep *OpenReport, j *journal) error {
	seq := s.seq.Load()
	covered := j.last < seq && rep.SnapshotSeq <= j.last
	if j.damage != nil {
		again, err := s.pendingBytes(j.last)
		if err != nil {
			return err
		}
		if !covered || j.behind > seq || j.bad > again {
			return fmt.Errorf("%w: journal: %v", ErrCorrupt, j.damage)
		}
	}
	jbad := 0
	if j.bad > 0 {
		switch {
		case covered:
			s.log.Warn("store: the journal's end failed its checksum; written again from the log", "bytes", j.bad, "after_seq", j.last)
		case s.opts.AcceptLoss == nil:
			return fmt.Errorf("%w: the journal's last record (after commit %d, %d bytes) is whole but fails its checksum, and the log no longer holds it",
				ErrLostCommits, j.last, j.bad)
		default:
			jbad = j.bad
		}
	}
	if j.last > seq && s.opts.AcceptLoss == nil {
		what := "the log ends there cleanly"
		if rep.TornTail {
			what = fmt.Sprintf("the log ends in %d bytes of an unfinished record", rep.TornBytes)
		}
		return fmt.Errorf("%w: the journal holds commit %d but the log ends at %d (%s): %d finished commit(s) are gone from the log",
			ErrLostCommits, j.last, seq, what, j.last-seq)
	}
	if jbad > 0 || j.last > seq {
		if rep.Lost == nil {
			rep.Lost = &Loss{}
		}
		rep.Lost.JournalBytes = jbad
		if j.last > seq {
			rep.Lost.JournalSeq = j.last
		}
	}
	if err := j.dropBad(); err != nil {
		return err
	}
	if rep.Lost == nil {
		return nil
	}
	to := max(seq, j.last)
	if rep.Lost.LogBytes > 0 {
		// The discarded record's own number can't be read; it was at
		// least the next one.
		to = max(to, seq+1)
	}
	if to > seq {
		rep.Lost.From, rep.Lost.To = seq+1, to
		s.seq.Store(to)
		rep.Seq = to
	}
	return nil
}

// pendingBytes is how much openJournal appends to a journal whose last record
// is the one of commit after.
func (s *Store) pendingBytes(after uint64) (n int, err error) {
	for _, r := range s.pendingJ {
		if r.Seq > after {
			payload, err := json.Marshal(r)
			if err != nil {
				return 0, err
			}
			n += frameHeader + len(payload)
		}
	}
	return n, nil
}

// markLoss writes the audit row for what Open gave up under AcceptLoss and
// takes a snapshot, so the log starts again after the numbers given up.
// Until that snapshot is in place the next Open refuses again (the journal
// is ahead by the row written here), and the repair is simply repeated.
func (s *Store) markLoss(rep *OpenReport) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	seq := s.seq.Load() + 1
	detail, err := json.Marshal(rep.Lost)
	if err != nil {
		return err
	}
	row, err := json.Marshal(AuditEntry{Seq: seq, Time: s.opts.Now().UTC(), Actor: *s.opts.AcceptLoss, Action: LossAction,
		Changes: []Change{{Table: "store", ID: "lost", After: detail}}})
	if err != nil {
		return err
	}
	if err := s.jnl.append(journalRecord{Seq: seq, Ops: []op{{Table: AuditTable, ID: auditID(seq), Value: row}}}); err != nil {
		return err
	}
	s.seq.Store(seq)
	rep.Seq, rep.Lost.MarkSeq = seq, seq
	for name := range s.tables {
		s.vers[name] = seq
	}
	s.watch.Store(&watchState{seq: seq, changed: make(chan struct{})})
	return s.snapshotLocked()
}

// openJournal takes the opened journal j, moves journal rows out of an
// older snapshot, and appends journal records from the log that it lacks.
func (s *Store) openJournal(rep *OpenReport, j *journal) error {
	j.shortened = s.journalShortened
	s.jnl = j
	fail := func(err error) error { j.close(); return err }
	if len(s.migrateJ) > 0 {
		// Written atomically, once: if a crash comes before the snapshot
		// below, the next open finds the file and doesn't write it again.
		path := filepath.Join(s.dir, journalMigrated)
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			var buf []byte
			for _, r := range s.migrateJ {
				payload, err := json.Marshal(r)
				if err != nil {
					return fail(err)
				}
				buf = appendFrame(buf, payload)
			}
			if err := writeFileAtomic(path, buf); err != nil {
				return fail(err)
			}
		}
		for _, r := range s.migrateJ {
			rep.Migrated += len(r.Ops)
			j.last = max(j.last, r.Seq)
		}
	}
	// A snapshot is taken only once the journal is flushed, so no crash leaves
	// a journal that ends before it: rows are gone. (Those of the commits since
	// are in the log, and follow.)
	if j.last < rep.SnapshotSeq {
		s.journalMissing(j.last+1, rep.SnapshotSeq)
	}
	for _, r := range s.pendingJ {
		if r.Seq > j.last {
			if err := j.appendLocked(r); err != nil {
				return fail(err)
			}
		}
	}
	if err := j.fillCache(); err != nil {
		return fail(err)
	}
	if len(s.migrateJ) > 0 {
		// Drop the migrated rows from the snapshot.
		s.wmu.Lock()
		err := s.snapshotLocked()
		s.wmu.Unlock()
		if err != nil {
			return fail(err)
		}
	}
	s.migrateJ, s.pendingJ = nil, nil
	return nil
}

// load reads the snapshot and log into memory and returns the byte offset
// at which the log is well formed (anything after it is a torn tail).
func (s *Store) load() (*OpenReport, int64, error) {
	snapBytes, err := readAll(filepath.Join(s.dir, snapshotName))
	if err != nil {
		return nil, 0, err
	}
	walBytes, err := readAll(filepath.Join(s.dir, walName))
	if err != nil {
		return nil, 0, err
	}
	return s.replay(snapBytes, walBytes)
}

// replay applies a snapshot and a log to the in-memory tables. It does no
// I/O.
func (s *Store) replay(snapBytes, walBytes []byte) (*OpenReport, int64, error) {
	rep := &OpenReport{}
	seq := uint64(0)
	defer func() { s.seq.Store(seq) }()
	if len(snapBytes) > 0 {
		payload, n, res := readFrame(snapBytes)
		if res != frameOK || n != len(snapBytes) {
			return nil, 0, fmt.Errorf("%w: snapshot fails its checksum", ErrCorrupt)
		}
		var snap snapshot
		if err := json.Unmarshal(payload, &snap); err != nil || snap.Format != 1 {
			return nil, 0, fmt.Errorf("%w: snapshot is not readable", ErrCorrupt)
		}
		names := make([]string, 0, len(snap.Tables))
		for name := range snap.Tables {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			rows := snap.Tables[name]
			if def, ok := s.schema.tables[name]; ok && def.journal() {
				s.migrateJ = append(s.migrateJ, migrateRows(name, rows)...)
				continue
			}
			t, ok := s.tables[name]
			if !ok {
				return nil, 0, fmt.Errorf("%w: snapshot has unknown table %q", ErrCorrupt, name)
			}
			for id, v := range rows {
				t.put(id, &row{b: v})
			}
		}
		seq, rep.SnapshotSeq, rep.LastTime = snap.Seq, snap.Seq, snap.Time
	}

	off := 0
	for {
		payload, n, res := readFrame(walBytes[off:])
		switch res {
		case frameEOF:
			rep.Seq = seq
			return rep, int64(off), nil
		case frameTorn:
			rep.TornTail, rep.TornBytes, rep.Seq = true, len(walBytes)-off, seq
			return rep, int64(off), nil
		case frameBadLast:
			if s.opts.AcceptLoss == nil {
				return nil, 0, fmt.Errorf("%w: the log's last record (at byte %d, %d bytes, after commit %d) is whole but fails its checksum; "+
					"a crash leaves a short record, not this", ErrLostCommits, off, n, seq)
			}
			rep.Lost = &Loss{LogBytes: n}
			rep.Seq = seq
			return rep, int64(off), nil
		case frameBad:
			if allZero(walBytes[off:]) {
				// File extended with zeros by a crash (delayed allocation).
				rep.TornTail, rep.TornBytes, rep.Seq = true, len(walBytes)-off, seq
				return rep, int64(off), nil
			}
			return nil, 0, fmt.Errorf("%w: log damaged at byte %d", ErrCorrupt, off)
		}
		var rec record
		if err := json.Unmarshal(payload, &rec); err != nil {
			return nil, 0, fmt.Errorf("%w: log record at byte %d is not readable", ErrCorrupt, off)
		}
		off += n
		if rec.Seq <= rep.SnapshotSeq {
			continue // already in the snapshot (crash between snapshot and log reset)
		}
		if rec.Seq != seq+1 {
			return nil, 0, fmt.Errorf("%w: log sequence jumps from %d to %d", ErrCorrupt, seq, rec.Seq)
		}
		jr := journalRecord{Seq: rec.Seq}
		for _, o := range rec.Ops {
			if def, ok := s.schema.tables[o.Table]; ok && def.journal() {
				if o.Value != nil {
					jr.Ops = append(jr.Ops, o)
				}
				continue
			}
			t, ok := s.tables[o.Table]
			if !ok {
				return nil, 0, fmt.Errorf("%w: log references unknown table %q", ErrCorrupt, o.Table)
			}
			t.put(o.ID, &row{b: o.Value})
		}
		if len(jr.Ops) > 0 {
			s.pendingJ = append(s.pendingJ, jr)
		}
		seq = rec.Seq
		if rec.Time.After(rep.LastTime) {
			rep.LastTime = rec.Time
		}
		rep.Replayed++
	}
}

// migrateRows turns a journal table's snapshot rows (an older store kept
// them in memory) into journal records: audit rows keep their commit seq,
// other rows get seq 0, in id order.
func migrateRows(table string, rows map[string]json.RawMessage) []journalRecord {
	ids := make([]string, 0, len(rows))
	for id := range rows {
		ids = append(ids, id)
	}
	sort.Strings(ids) // audit ids are zero-padded seqs
	out := make([]journalRecord, 0, len(ids))
	for _, id := range ids {
		var seq uint64
		if table == AuditTable {
			var a struct {
				Seq uint64 `json:"seq"`
			}
			json.Unmarshal(rows[id], &a)
			seq = a.Seq
		}
		out = append(out, journalRecord{Seq: seq, Ops: []op{{Table: table, ID: id, Value: rows[id]}}})
	}
	return out
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// Seq returns the last committed sequence number. It takes no lock: it may
// be called anywhere, a View included, where it is the seq the View shows.
func (s *Store) Seq() uint64 { return s.seq.Load() }

// Watch returns the sequence number of the last commit that changed a
// watched table, and a channel that is closed at the next such commit.
// Commits that touch only journal tables (logs) or tables marked
// Table.Unwatched don't count: they advance Seq and leave Watch alone.
//
// It takes no lock, so it may be called anywhere. Inside a View its seq is
// the one of the state the View shows; outside, call it before the View
// that reads the state, so a commit in between is noticed, not missed.
func (s *Store) Watch() (uint64, <-chan struct{}) {
	w := s.watch.Load()
	return w.seq, w.changed
}

// Close takes a final snapshot and releases the store.
func (s *Store) Close() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed.Load() {
		return nil
	}
	var err error
	if s.Health().Broken == nil && s.since.Load() > 0 {
		err = s.snapshotLocked()
	}
	s.mu.Lock() // Views in progress finish first
	s.closed.Store(true)
	s.mu.Unlock()
	if s.nest.on {
		for name, t := range s.tables {
			for id, r := range t.rows {
				s.checkShared(name, id, r)
			}
		}
	}
	if cerr := s.wal.close(); err == nil {
		err = cerr
	}
	if cerr := s.jnl.close(); err == nil {
		err = cerr
	}
	s.lock.Close()
	return err
}

// ErrClosed is returned by operations on a closed store.
var ErrClosed = errors.New("store: closed")

// View runs fn with a consistent read-only view: no commit becomes visible
// while fn runs. fn may call Seq, Watch and ReadJournal, which take no lock.
// It must not call View, Update, Snapshot or Backup on this store: each
// waits for a lock that a commit arriving meanwhile will not let it have.
// In test binaries such a call panics (nesting.go).
func (s *Store) View(fn func(v *View) error) error {
	defer s.nest.enterView()()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed.Load() {
		return ErrClosed
	}
	return fn(&View{s: s})
}

// Actor identifies who made a change, for the audit log (spec §3).
type Actor struct {
	UserID       string `json:"user_id,omitempty"`
	CredentialID string `json:"credential_id,omitempty"`
	AuthClass    string `json:"auth_class,omitempty"` // classical | pq
	// Host is set for actions taken from a shell on the coordinator host
	// (init, recover, restore), e.g. "root@master".
	Host string `json:"host,omitempty"`
}

func (a Actor) valid() bool { return a.UserID != "" || a.Host != "" }

// Update runs fn in a read-write transaction. If fn returns nil and every
// constraint holds, the changes and their audit row are written to the log,
// fsynced, and made visible atomically. Otherwise nothing changes.
//
// A nil result means the commit is durable, an error that it was not made.
// (Only after a failed flush of the log may it still turn up when the store
// is opened again.) What follows a commit can fail without failing it: a
// periodic snapshot is logged, reported in Health and tried again later; a
// journal that can't be written makes the store refuse the commits after
// this one.
func (s *Store) Update(actor Actor, action string, fn func(tx *Tx) error) error {
	if !actor.valid() {
		return errors.New("store: every change needs an actor (user or host)")
	}
	if action == "" {
		return errors.New("store: every change needs an action name")
	}
	s.nest.mustBeOutsideView("Update")
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed.Load() {
		return ErrClosed
	}
	if broken := s.Health().Broken; broken != nil {
		return fmt.Errorf("store: unusable after earlier I/O failure: %w", broken)
	}

	now := s.opts.Now().UTC()
	tx := &Tx{s: s, now: now, writes: map[string]map[string]*row{}}
	// Readers may run concurrently; the writer lock keeps state stable.
	if err := fn(tx); err != nil {
		return err
	}
	if len(tx.order) == 0 {
		return nil // nothing to commit, nothing to audit
	}
	if err := tx.checkConstraints(); err != nil {
		return err
	}

	seq := s.seq.Load() + 1
	audit := AuditEntry{Seq: seq, Time: now, Actor: actor, Action: action}
	ops := make([]op, 0, len(tx.order)+1)
	for _, k := range tx.order {
		was, _ := s.tables[k.table].get(k.id)
		before, after := was.bytes(), tx.writes[k.table][k.id].b
		if s.nest.on {
			s.checkShared(k.table, k.id, was)
		}
		if bytes.Equal(before, after) {
			continue
		}
		ops = append(ops, op{Table: k.table, ID: k.id, Value: after})
		audit.Changes = append(audit.Changes, Change{
			Table: k.table, ID: k.id,
			Before: s.schema.tables[k.table].redact(before),
			After:  s.schema.tables[k.table].redact(after),
		})
	}
	if len(ops) == 0 {
		return nil
	}
	auditJSON, err := json.Marshal(audit)
	if err != nil {
		return err
	}
	ops = append(ops, op{Table: AuditTable, ID: auditID(seq), Value: auditJSON})

	payload, err := json.Marshal(record{Seq: seq, Time: now, Ops: ops})
	if err != nil {
		return err
	}
	if len(payload) > maxFramePayload {
		// Refused before anything is written: a frame this big could never
		// be read back, and the store would not open again.
		return fmt.Errorf("%w: commit %q is %d bytes", ErrTooLarge, action, len(payload))
	}
	if s.opts.JournalBudget != nil {
		if key, shares := s.opts.JournalBudget(actor, action); key != "" {
			// What the commit adds to the journal, near enough: its
			// rows for journal tables (the audit row among them).
			cost := frameHeader + 16
			for _, o := range ops {
				if s.schema.tables[o.Table].journal() {
					cost += len(o.Table) + len(o.ID) + len(o.Value) + 24
				}
			}
			if err := s.spend(key, shares, action, cost, now); err != nil {
				return err
			}
		}
	}
	if err := s.wal.append(payload); err != nil {
		s.setBroken(err)
		return err
	}

	jr := journalRecord{Seq: seq}
	watched := false
	s.mu.Lock()
	for _, o := range ops {
		def := s.schema.tables[o.Table]
		if def.journal() {
			jr.Ops = append(jr.Ops, o)
			continue
		}
		if !def.unwatched() {
			watched = true
		}
		s.vers[o.Table] = seq
		s.tables[o.Table].put(o.ID, tx.writes[o.Table][o.ID])
	}
	s.seq.Store(seq)
	if watched {
		// Inside mu, so a View never sees new rows under the old watch seq
		// or the other way round.
		close(s.watch.Swap(&watchState{seq: seq, changed: make(chan struct{})}).changed)
	}
	s.mu.Unlock()
	s.since.Add(1)
	if err := s.jnl.append(jr); err != nil {
		// The commit is durable in the log, its journal rows with it, so it
		// has not failed. The journal can't be trusted until the store is
		// reopened (which re-appends from the log): no more commits.
		s.setBroken(err)
		if testHookJournalFailed != nil {
			testHookJournalFailed()
		}
		// Asked once more, because it may be the file system that failed, all
		// of it: a sync that this falls into can report success for data that
		// never reached the disk. The next one doesn't.
		return s.wal.sync()
	}

	if int(s.since.Load()) >= s.opts.SnapshotEvery {
		s.autoSnapshot(now)
	}
	return nil
}

// testHookJournalFailed, if set, runs in Update when the commit is in the log
// and its journal record could not be written.
var testHookJournalFailed func()

// SnapshotError was what Update returned when a commit succeeded and the
// snapshot after it failed. Update no longer returns it (finding #65: every
// caller took it for a failed commit); a failed snapshot is in Health. The
// type stays for code that still checks for it.
type SnapshotError struct{ Err error }

func (e *SnapshotError) Error() string { return "store: commit ok, snapshot failed: " + e.Err.Error() }
func (e *SnapshotError) Unwrap() error { return e.Err }

// Snapshot writes the full state and resets the log.
func (s *Store) Snapshot() error {
	s.nest.mustBeOutsideView("Snapshot")
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed.Load() {
		return ErrClosed
	}
	err := s.snapshotLocked()
	s.noteSnapshot(s.opts.Now(), err)
	return err
}

// rowsLocked copies the table maps (not the rows, which are never modified
// in place) for a snapshot. Caller holds wmu, so no commit is in progress.
func (s *Store) rowsLocked(withEmpty bool) map[string]map[string]json.RawMessage {
	out := map[string]map[string]json.RawMessage{}
	for name, t := range s.tables {
		if len(t.rows) == 0 && !withEmpty {
			continue
		}
		m := make(map[string]json.RawMessage, len(t.rows))
		for id, r := range t.rows {
			m[id] = r.b
		}
		out[name] = m
	}
	return out
}

// snapshotLocked writes the snapshot atomically, then replaces the log with
// an empty one. A crash in between leaves old records in the log, which
// replay skips by sequence number. Caller holds wmu.
func (s *Store) snapshotLocked() error {
	// Empty tables are left out (Open creates every schema table), so
	// adding a table doesn't stop an older binary opening the store until
	// the table holds rows.
	snap := snapshot{Format: 1, Seq: s.seq.Load(), Time: s.opts.Now().UTC(), Tables: s.rowsLocked(false)}
	payload, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	if len(payload) > maxFramePayload {
		return fmt.Errorf("%w: snapshot is %d bytes", ErrTooLarge, len(payload))
	}
	// The log is about to be reset: its journal rows must be on disk.
	if err := s.jnl.sync(); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(s.dir, snapshotName), appendFrame(nil, payload)); err != nil {
		return err
	}
	// From here on the snapshot is in place. A failure below leaves it
	// unknown whether "log" is still the file this store appends to, and a
	// commit acknowledged into a file that is no longer the log would be
	// lost at the next start: stop writing. Reopening sorts it out (replay
	// skips whatever the snapshot already holds).
	if err := writeFileAtomic(filepath.Join(s.dir, walName), nil); err != nil {
		s.setBroken(err)
		return err
	}
	w, err := openWAL(filepath.Join(s.dir, walName), 0)
	if err != nil {
		s.setBroken(err)
		return err
	}
	old := s.wal
	s.wal = w
	old.close()
	s.since.Store(0)
	return nil
}

// key identifies a row.
type key struct{ table, id string }

// BackupInfo says what a backup holds: the sequence number of its snapshot
// and when the snapshot was taken.
type BackupInfo struct {
	Seq  uint64
	Time time.Time
}

// Backup returns a consistent copy of the whole store without touching the
// log: a framed snapshot (the same format as the snapshot file) followed by
// the newest journal frames (the audit and SSH logs), up to 64 MiB of them.
// Older rotated journal segments are only in the store directory. A journal
// record that is damaged on the disk is left out, and Health says so: with it
// the backup could not be restored (RestoreSnapshot takes no damaged data).
func (s *Store) Backup() ([]byte, BackupInfo, error) {
	// Writers are held off only while one moment is pinned (the rows as
	// they are, and the journal files open at their present length), so the
	// journal matches the snapshot. Encoding the snapshot and reading up to
	// 64 MiB of journal happen after the lock is released: commits don't
	// wait for a backup.
	s.nest.mustBeOutsideView("Backup")
	s.wmu.Lock()
	if s.closed.Load() {
		s.wmu.Unlock()
		return nil, BackupInfo{}, ErrClosed
	}
	snap := snapshot{Format: 1, Seq: s.seq.Load(), Time: s.opts.Now().UTC(), Tables: s.rowsLocked(true)}
	files, err := s.jnl.pin(backupJournalMax)
	s.wmu.Unlock()
	defer closePinned(files)
	if err != nil {
		return nil, BackupInfo{}, err
	}
	if testHookBackupPinned != nil {
		testHookBackupPinned()
	}
	payload, err := json.Marshal(snap)
	if err != nil {
		return nil, BackupInfo{}, err
	}
	if len(payload) > maxFramePayload {
		return nil, BackupInfo{}, fmt.Errorf("%w: snapshot is %d bytes", ErrTooLarge, len(payload))
	}
	out := appendFrame(nil, payload)
	for k := len(files) - 1; k >= 0; k-- { // oldest first
		b, err := files[k].read()
		if err != nil {
			return nil, BackupInfo{}, err
		}
		out = slices.Grow(out, len(b))
		if skipped := wholeFrames(b, func(frame []byte) { out = append(out, frame...) }); skipped > 0 {
			s.journalDamaged(filepath.Base(files[k].f.Name()), skipped)
		}
	}
	return out, BackupInfo{Seq: snap.Seq, Time: snap.Time}, nil
}

// testHookBackupPinned, if set, runs in Backup once the moment is pinned and
// the writer lock released (tests commit from it).
var testHookBackupPinned func()

// ReadBackupInfo returns what a backup (from Backup) holds, after checking
// the snapshot's checksum. It writes nothing.
func ReadBackupInfo(data []byte) (BackupInfo, error) {
	payload, _, res := readFrame(data)
	if res != frameOK {
		return BackupInfo{}, fmt.Errorf("%w: backup fails its checksum", ErrCorrupt)
	}
	// The tables (possibly hundreds of MiB) are skipped, not decoded.
	var head struct {
		Format int       `json:"format"`
		Seq    uint64    `json:"seq"`
		Time   time.Time `json:"time"`
	}
	if err := json.Unmarshal(payload, &head); err != nil || head.Format != 1 {
		return BackupInfo{}, fmt.Errorf("%w: backup is not readable", ErrCorrupt)
	}
	return BackupInfo{Seq: head.Seq, Time: head.Time}, nil
}

// RestoreSnapshot writes a backup (from Backup) as the snapshot of a new,
// empty store directory. The data is checked before anything is written.
func RestoreSnapshot(dir string, schema *Schema, data []byte) (uint64, error) {
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return 0, fmt.Errorf("store: restore target %s is not empty", dir)
	}
	payload, n, res := readFrame(data)
	if res != frameOK {
		return 0, fmt.Errorf("%w: backup fails its checksum", ErrCorrupt)
	}
	// After the snapshot: journal frames (backups from older versions have
	// none; their audit rows are in the snapshot and move on first open).
	jdata := data[n:]
	if end, _, err := scanFrames(jdata, nil); err != nil || end != int64(len(jdata)) {
		return 0, fmt.Errorf("%w: backup journal fails its checksum", ErrCorrupt)
	}
	var snap snapshot
	if err := json.Unmarshal(payload, &snap); err != nil || snap.Format != 1 {
		return 0, fmt.Errorf("%w: backup is not readable", ErrCorrupt)
	}
	for name := range snap.Tables {
		if _, ok := schema.tables[name]; !ok {
			return 0, fmt.Errorf("%w: backup has unknown table %q", ErrCorrupt, name)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	if err := writeFileAtomic(filepath.Join(dir, snapshotName), data[:n]); err != nil {
		return 0, err
	}
	if len(jdata) > 0 {
		if err := writeFileAtomic(filepath.Join(dir, journalName), jdata); err != nil {
			return 0, err
		}
	}
	return snap.Seq, nil
}
