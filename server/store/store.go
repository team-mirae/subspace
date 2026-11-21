// SPDX-License-Identifier: BSD-2-Clause

// Package store is hyperspace's embedded, single-writer datastore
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
	"os"
	"path/filepath"
	"sort"
	"sync"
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
}

// OpenReport describes what Open found, for logging by the caller.
type OpenReport struct {
	SnapshotSeq uint64 // sequence number of the snapshot loaded (0 = none)
	Replayed    int    // log records applied after the snapshot
	Seq         uint64 // last committed sequence number
	// TornTail is set when an incomplete final log record (a commit that
	// never finished) was discarded. TornBytes is its size on disk.
	TornTail  bool
	TornBytes int
	// Migrated counts journal-table rows (audit, ssh log) moved out of an
	// older snapshot into the journal.
	Migrated int
}

// Store is an open datastore. All methods are safe for concurrent use;
// writes are serialized.
type Store struct {
	dir    string
	schema *Schema
	opts   Options
	lock   *os.File

	wmu sync.Mutex // serializes writers (Update, Snapshot, Close)

	mu     sync.RWMutex // guards the fields below for readers
	seq    uint64
	tables map[string]map[string][]byte // table -> id -> canonical JSON
	wal    *walFile
	jnl    *journal
	// stateSeq is the seq of the last commit that changed a non-journal
	// table; Watch reports it, so log-only commits wake nobody.
	stateSeq uint64
	since    int   // commits since the last snapshot
	broken   error // set after an I/O failure; all writes then fail
	closed   bool
	// changed is closed and replaced on every commit, so long-polling
	// readers can wait for the next change (Watch).
	changed chan struct{}

	// Filled by replay for Open: journal rows found in the snapshot (an
	// older store) and journal records from log records after it.
	migrateJ []journalRecord
	pendingJ []journalRecord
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
	s := &Store{dir: dir, schema: schema, opts: opts, lock: lock, tables: map[string]map[string][]byte{}, changed: make(chan struct{})}
	for name, def := range schema.tables {
		if !def.journal() {
			s.tables[name] = map[string][]byte{}
		}
	}
	rep, walEnd, err := s.load()
	if err != nil {
		lock.Close()
		return nil, nil, err
	}
	if s.wal, err = openWAL(filepath.Join(dir, walName), walEnd); err != nil {
		lock.Close()
		return nil, nil, err
	}
	s.stateSeq = s.seq
	if err := s.openJournal(rep); err != nil {
		s.wal.close()
		lock.Close()
		return nil, nil, err
	}
	// Clean up temporaries from an interrupted snapshot.
	if tmps, _ := filepath.Glob(filepath.Join(dir, ".tmp-*")); len(tmps) > 0 {
		for _, t := range tmps {
			os.Remove(t)
		}
	}
	return s, rep, nil
}

// openJournal opens the journal, moves journal rows out of an older
// snapshot, and appends journal records from the log that it lacks.
func (s *Store) openJournal(rep *OpenReport) error {
	j, err := openJournal(s.dir, s.opts)
	if err != nil {
		return err
	}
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
				t[id] = []byte(v)
			}
		}
		s.seq, rep.SnapshotSeq = snap.Seq, snap.Seq
	}

	off := 0
	for {
		payload, n, res := readFrame(walBytes[off:])
		switch res {
		case frameEOF:
			rep.Seq = s.seq
			return rep, int64(off), nil
		case frameTorn:
			rep.TornTail, rep.TornBytes, rep.Seq = true, len(walBytes)-off, s.seq
			return rep, int64(off), nil
		case frameBad:
			if allZero(walBytes[off:]) {
				// File extended with zeros by a crash (delayed allocation).
				rep.TornTail, rep.TornBytes, rep.Seq = true, len(walBytes)-off, s.seq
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
		if rec.Seq != s.seq+1 {
			return nil, 0, fmt.Errorf("%w: log sequence jumps from %d to %d", ErrCorrupt, s.seq, rec.Seq)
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
			if o.Value == nil {
				delete(t, o.ID)
			} else {
				t[o.ID] = []byte(o.Value)
			}
		}
		if len(jr.Ops) > 0 {
			s.pendingJ = append(s.pendingJ, jr)
		}
		s.seq = rec.Seq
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

// Seq returns the last committed sequence number.
func (s *Store) Seq() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.seq
}

// Watch returns the sequence number of the last commit that changed state
// (any table but a journal table) and a channel that is closed at the next
// such commit. Commits that only append to the journal (logs) don't count.
func (s *Store) Watch() (uint64, <-chan struct{}) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.stateSeq, s.changed
}

// Close takes a final snapshot and releases the store.
func (s *Store) Close() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed {
		return nil
	}
	var err error
	if s.broken == nil && s.since > 0 {
		err = s.snapshotLocked()
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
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

// View runs fn with a consistent read-only view.
func (s *Store) View(fn func(v *View) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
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
	// (init, recover, restore), e.g. "root@hyperspace".
	Host string `json:"host,omitempty"`
}

func (a Actor) valid() bool { return a.UserID != "" || a.Host != "" }

// Update runs fn in a read-write transaction. If fn returns nil and every
// constraint holds, the changes and their audit row are written to the log,
// fsynced, and made visible atomically. Otherwise nothing changes.
func (s *Store) Update(actor Actor, action string, fn func(tx *Tx) error) error {
	if !actor.valid() {
		return errors.New("store: every change needs an actor (user or host)")
	}
	if action == "" {
		return errors.New("store: every change needs an action name")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.mu.RLock()
	closed, broken := s.closed, s.broken
	s.mu.RUnlock()
	if closed {
		return ErrClosed
	}
	if broken != nil {
		return fmt.Errorf("store: unusable after earlier I/O failure: %w", broken)
	}

	now := s.opts.Now().UTC()
	tx := &Tx{s: s, now: now, writes: map[string]map[string][]byte{}}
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

	seq := s.seq + 1
	audit := AuditEntry{Seq: seq, Time: now, Actor: actor, Action: action}
	ops := make([]op, 0, len(tx.order)+1)
	for _, k := range tx.order {
		after := tx.writes[k.table][k.id]
		before, _ := s.tables[k.table][k.id]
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
	if err := s.wal.append(payload); err != nil {
		s.mu.Lock()
		s.broken = err
		s.mu.Unlock()
		return err
	}

	jr := journalRecord{Seq: seq}
	stateChanged := false
	s.mu.Lock()
	for _, o := range ops {
		if s.schema.tables[o.Table].journal() {
			jr.Ops = append(jr.Ops, o)
			continue
		}
		stateChanged = true
		if o.Value == nil {
			delete(s.tables[o.Table], o.ID)
		} else {
			s.tables[o.Table][o.ID] = []byte(o.Value)
		}
	}
	s.seq = seq
	s.since++
	if stateChanged {
		s.stateSeq = seq
		close(s.changed)
		s.changed = make(chan struct{})
	}
	s.mu.Unlock()
	// After mu is released (ReadJournal callers may hold mu for reading
	// while they wait for the journal lock).
	if err := s.jnl.append(jr); err != nil {
		// The commit is durable in the log; the journal can't be trusted
		// until the store is reopened (which re-appends from the log).
		s.mu.Lock()
		s.broken = err
		s.mu.Unlock()
		return err
	}

	if s.since >= s.opts.SnapshotEvery {
		if err := s.snapshotLocked(); err != nil {
			// The commit itself is durable; a failed snapshot is retried on
			// the next commit. Report it without failing the commit.
			return &SnapshotError{Err: err}
		}
	}
	return nil
}

// SnapshotError reports that a commit succeeded but the snapshot after it
// failed.
type SnapshotError struct{ Err error }

func (e *SnapshotError) Error() string { return "store: commit ok, snapshot failed: " + e.Err.Error() }
func (e *SnapshotError) Unwrap() error { return e.Err }

// Snapshot writes the full state and resets the log.
func (s *Store) Snapshot() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed {
		return ErrClosed
	}
	return s.snapshotLocked()
}

// snapshotLocked writes the snapshot atomically, then replaces the log with
// an empty one. A crash in between leaves old records in the log, which
// replay skips by sequence number. Caller holds wmu.
func (s *Store) snapshotLocked() error {
	s.mu.RLock()
	snap := snapshot{Format: 1, Seq: s.seq, Time: s.opts.Now().UTC(), Tables: map[string]map[string]json.RawMessage{}}
	for name, rows := range s.tables {
		// Empty tables are left out (Open creates every schema table), so
		// adding a table doesn't stop an older binary opening the store
		// until the table holds rows.
		if len(rows) == 0 {
			continue
		}
		m := make(map[string]json.RawMessage, len(rows))
		for id, v := range rows {
			m[id] = v
		}
		snap.Tables[name] = m
	}
	s.mu.RUnlock()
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
	if err := writeFileAtomic(filepath.Join(s.dir, walName), nil); err != nil {
		return err
	}
	w, err := openWAL(filepath.Join(s.dir, walName), 0)
	if err != nil {
		s.mu.Lock()
		s.broken = err
		s.mu.Unlock()
		return err
	}
	old := s.wal
	s.wal = w
	old.close()
	s.since = 0
	return nil
}

// key identifies a row.
type key struct{ table, id string }

// sortedIDs returns the ids of rows in m in order.
func sortedIDs(m map[string][]byte) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Backup returns a consistent copy of the whole store without touching the
// log: a framed snapshot (the same format as the snapshot file) followed by
// the newest journal frames (the audit and SSH logs), up to 64 MiB of them.
// Older rotated journal segments are only in the store directory.
func (s *Store) Backup() ([]byte, uint64, error) {
	// Writers are held off so the journal matches the snapshot.
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.mu.RLock()
	snap := snapshot{Format: 1, Seq: s.seq, Time: s.opts.Now().UTC(), Tables: map[string]map[string]json.RawMessage{}}
	for name, rows := range s.tables {
		m := make(map[string]json.RawMessage, len(rows))
		for id, v := range rows {
			m[id] = v
		}
		snap.Tables[name] = m
	}
	s.mu.RUnlock()
	payload, err := json.Marshal(snap)
	if err != nil {
		return nil, 0, err
	}
	if len(payload) > maxFramePayload {
		return nil, 0, fmt.Errorf("%w: snapshot is %d bytes", ErrTooLarge, len(payload))
	}
	jb, err := s.jnl.backupBytes()
	if err != nil {
		return nil, 0, err
	}
	return append(appendFrame(nil, payload), jb...), snap.Seq, nil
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
	if end, err := scanFrames(jdata, nil); err != nil || end != int64(len(jdata)) {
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
