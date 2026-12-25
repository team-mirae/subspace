// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The journal holds the rows of journal tables (Table.Journal: the audit
// log and other logs that grow without bound) outside memory and outside
// snapshots, so the in-memory state and every snapshot stay small.
//
// Each commit that writes journal rows appends one frame (the same framing
// as the log) to the file "journal". Its rows are also in that commit's log
// record, so the journal isn't fsynced per commit: it is fsynced before a
// snapshot resets the log, and on open any log record newer than the
// journal's last frame is appended again. When "journal" passes
// Options.JournalSegment bytes it is renamed to "journal.NNNNNN" (numbers
// grow) and the oldest segments beyond Options.JournalKeep are deleted,
// unless their newest record (the file's modification time) is younger
// than Options.JournalMinAge: those stay, up to Options.JournalMaxKeep
// segments. Retention by size alone let anyone who can make commits push
// out the audit history in days (round-8 #43); now that takes four times
// the bytes, and when it happens Health reports it.
// "journal.000000" holds rows migrated out of an older store's snapshot.
const (
	journalName      = "journal"
	journalMigrated  = journalName + ".000000"
	defaultSegment   = 16 << 20
	defaultKeep      = 16
	defaultCache     = 2048
	defaultMinAge    = 30 * 24 * time.Hour
	backupJournalMax = 64 << 20 // journal bytes included in a Backup
)

// journalRecord is one commit's journal rows.
type journalRecord struct {
	Seq uint64 `json:"seq"`
	Ops []op   `json:"ops"`
}

// jentry is one journal row held in the recent-entries cache.
type jentry struct {
	table string
	value []byte
}

type journal struct {
	dir     string
	segMax  int64
	keep    int
	maxKeep int
	minAge  time.Duration
	now     func() time.Time
	// shortened, if set, is told when a segment younger than minAge is
	// deleted, and how old its newest record was. Called with mu held.
	shortened func(age time.Duration)
	// mu is held for an append and, by readers, only to copy the cache and
	// open the files: never while a file is read or a row decoded, since
	// every commit that writes a journal row (all of them: the audit row)
	// needs it.
	mu      sync.Mutex
	f       *os.File
	size    int64
	last    uint64   // seq of the newest record
	cache   []jentry // the newest entries on disk, oldest first
	cacheN  int
	cacheOK bool // cache holds every entry on disk
	// bad is the size of a whole last record that failed its checksum
	// when the file was opened, and is still in it (see dropBad).
	bad int
	// damage is set when the file was found damaged with more behind it: bad
	// is then the size of everything from there on, and behind the newest
	// record that can still be read in that.
	damage error
	behind uint64
}

// openJournal opens the current segment, discarding a torn final frame.
// A whole final frame that fails its checksum, or whatever follows from a
// damaged place on, is left in the file and its size kept in bad: the store
// decides (checkTail), then dropBad removes it.
func openJournal(dir string, opts Options) (*journal, error) {
	j := &journal{dir: dir, segMax: opts.JournalSegment, keep: opts.JournalKeep, maxKeep: max(opts.JournalMaxKeep, opts.JournalKeep),
		minAge: opts.JournalMinAge, now: opts.Now, cacheN: opts.JournalCache}
	if j.now == nil {
		j.now = time.Now
	}
	path := filepath.Join(dir, journalName)
	b, err := readAll(path)
	if err != nil {
		return nil, err
	}
	end, bad, err := scanFrames(b, nil)
	if err != nil {
		j.damage = err
		wholeFrames(b[end:], func(frame []byte) {
			var r journalRecord
			if json.Unmarshal(frame[frameHeader:], &r) != nil {
				r.Seq = math.MaxUint64 // nothing the store wrote
			}
			j.behind = max(j.behind, r.Seq)
		})
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != end && bad == 0 {
		if err := f.Truncate(end); err != nil {
			f.Close()
			return nil, err
		}
	}
	if _, err := f.Seek(end, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	j.bad = bad
	j.f, j.size = f, end
	// The newest record's seq: the last frame of the newest non-empty segment.
	err = j.eachRecord(func(r journalRecord) bool { j.last = r.Seq; return false })
	if err != nil {
		f.Close()
		return nil, err
	}
	return j, nil
}

// dropBad removes the unreadable end openJournal found: a last record, or
// everything from a damaged place on. Nothing may be appended before it is
// called.
func (j *journal) dropBad() error {
	if j.bad == 0 {
		return nil
	}
	j.bad, j.damage, j.behind = 0, nil, 0
	return j.f.Truncate(j.size)
}

// scanFrames calls fn (if set) with each whole frame in b and returns the
// offset where well-formed data ends. A torn tail after it is tolerated;
// a whole last record that fails its checksum (frameBadLast) is reported
// by its size, for the caller to refuse or to pass over. Damage with more
// behind it is an error, with its offset and the size of the rest.
func scanFrames(b []byte, fn func([]byte)) (end int64, bad int, err error) {
	off := 0
	for {
		payload, n, res := readFrame(b[off:])
		switch res {
		case frameEOF, frameTorn:
			return int64(off), 0, nil
		case frameBadLast:
			return int64(off), n, nil
		case frameBad:
			if allZero(b[off:]) {
				return int64(off), 0, nil
			}
			return int64(off), len(b) - off, fmt.Errorf("damaged at byte %d", off)
		}
		if fn != nil {
			fn(payload)
		}
		off += n
	}
}

// wholeFrames calls fn with every frame in b that checks out, its header
// included, and returns how many bytes are in none. After damage it goes on
// with the next whole frame. What it finds there was written as a frame: the
// header of one under 16 MiB has a zero byte, which a payload, being JSON,
// can't hold.
func wholeFrames(b []byte, fn func(frame []byte)) (skipped int) {
	for len(b) > 0 {
		if _, n, res := readFrame(b); res == frameOK {
			fn(b[:n])
			b = b[n:]
			continue
		}
		next := bytes.Index(b[1:], []byte(frameMagic)) + 1
		if next == 0 {
			next = len(b)
		}
		skipped += next
		b = b[next:]
	}
	return skipped
}

// segments lists journal files newest first: the current file, then the
// rotated ones by descending number.
func (j *journal) segments() ([]string, error) {
	ents, err := os.ReadDir(j.dir)
	if err != nil {
		return nil, err
	}
	var nums []int
	for _, e := range ents {
		if s, ok := strings.CutPrefix(e.Name(), journalName+"."); ok && len(s) == 6 {
			if n, err := strconv.Atoi(s); err == nil {
				nums = append(nums, n)
			}
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(nums)))
	out := []string{filepath.Join(j.dir, journalName)}
	for _, n := range nums {
		out = append(out, filepath.Join(j.dir, segName(n)))
	}
	return out, nil
}

func segName(n int) string { return fmt.Sprintf("%s.%06d", journalName, n) }

// pinned is a journal file opened for reading and how much of it to read.
// An open file stays readable when a rotation renames or deletes it, so
// the reading needs no lock.
type pinned struct {
	f    *os.File
	size int64
}

func (p pinned) read() ([]byte, error) {
	b := make([]byte, p.size)
	if _, err := p.f.ReadAt(b, 0); err != nil && !(errors.Is(err, io.EOF) && p.size == 0) {
		return nil, err
	}
	return b, nil
}

func closePinned(files []pinned) {
	for _, p := range files {
		p.f.Close()
	}
}

// pin opens the journal's files as they are now, newest first: the current
// file up to what has been written, then the rotated ones. With limit > 0
// it stops before the first rotated file that would take the total past
// limit bytes (Backup takes the newest 64 MiB, whole segments). The caller
// closes them (closePinned).
func (j *journal) pin(limit int64) ([]pinned, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.pinLocked(limit)
}

func (j *journal) pinLocked(limit int64) ([]pinned, error) {
	segs, err := j.segments()
	if err != nil {
		return nil, err
	}
	var out []pinned
	total := int64(0)
	for i, path := range segs {
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) && i > 0 {
			continue
		}
		if err != nil {
			closePinned(out)
			return nil, err
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			closePinned(out)
			return nil, err
		}
		size := st.Size()
		if i == 0 {
			size = min(size, j.size)
		} else if limit > 0 && total+size > limit {
			f.Close()
			break
		}
		out = append(out, pinned{f, size})
		total += size
	}
	return out, nil
}

// eachRecord calls fn with every record on disk, newest first, until fn
// returns false. Caller holds mu (or is Open).
func (j *journal) eachRecord(fn func(journalRecord) bool) error {
	files, err := j.pinLocked(0)
	if err != nil {
		return err
	}
	defer closePinned(files)
	return eachRecordIn(files, fn)
}

// eachRecordIn is eachRecord over pinned files; it needs no lock.
func eachRecordIn(files []pinned, fn func(journalRecord) bool) error {
	for _, p := range files {
		b, err := p.read()
		if err != nil {
			return err
		}
		name := filepath.Base(p.f.Name())
		var payloads [][]byte
		// A rotated segment's unreadable last record is passed over here,
		// as it always was: Open decides about the file still written to.
		if _, _, err := scanFrames(b, func(p []byte) { payloads = append(payloads, p) }); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrCorrupt, name, err)
		}
		for k := len(payloads) - 1; k >= 0; k-- {
			var r journalRecord
			if err := json.Unmarshal(payloads[k], &r); err != nil {
				return fmt.Errorf("%w: %s holds an unreadable record", ErrCorrupt, name)
			}
			if !fn(r) {
				return nil
			}
		}
	}
	return nil
}

// fillCache loads the newest entries from disk into the cache.
func (j *journal) fillCache() error {
	var rev []jentry
	full := true
	err := j.eachRecord(func(r journalRecord) bool {
		for k := len(r.Ops) - 1; k >= 0; k-- {
			if len(rev) == j.cacheN {
				full = false
				return false
			}
			rev = append(rev, jentry{r.Ops[k].Table, r.Ops[k].Value})
		}
		return true
	})
	if err != nil {
		return err
	}
	j.cache = j.cache[:0]
	for k := len(rev) - 1; k >= 0; k-- {
		j.cache = append(j.cache, rev[k])
	}
	j.cacheOK = full
	return nil
}

// append writes one record (no fsync; see the package comment) and rotates
// the segment when it is full.
func (j *journal) append(r journalRecord) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.appendLocked(r)
}

func (j *journal) appendLocked(r journalRecord) error {
	payload, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(payload) > maxFramePayload {
		return ErrTooLarge
	}
	frame := appendFrame(nil, payload)
	if _, err := j.f.Write(frame); err != nil {
		j.f.Truncate(j.size)
		j.f.Seek(j.size, io.SeekStart)
		return fmt.Errorf("store: journal write: %w", err)
	}
	j.size += int64(len(frame))
	j.last = r.Seq
	for _, o := range r.Ops {
		j.cache = append(j.cache, jentry{o.Table, o.Value})
	}
	if over := len(j.cache) - j.cacheN; over > 0 {
		j.cache = append(j.cache[:0], j.cache[over:]...)
		j.cacheOK = false
	}
	if j.size >= j.segMax {
		return j.rotateLocked()
	}
	return nil
}

// rotateLocked renames the current segment and starts an empty one, then
// deletes the oldest segments beyond keep that are older than minAge, and
// any beyond maxKeep.
func (j *journal) rotateLocked() error {
	if err := j.f.Sync(); err != nil {
		return err
	}
	segs, err := j.segments()
	if err != nil {
		return err
	}
	next := 1
	if len(segs) > 1 {
		n, _ := strconv.Atoi(strings.TrimPrefix(filepath.Base(segs[1]), journalName+"."))
		next = n + 1
	}
	cur := filepath.Join(j.dir, journalName)
	if err := os.Rename(cur, filepath.Join(j.dir, segName(next))); err != nil {
		return err
	}
	f, err := os.OpenFile(cur, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	j.f.Close()
	j.f, j.size = f, 0
	if err := syncDir(j.dir); err != nil {
		return err
	}
	// segs[0] is the old current file; segs[1:] the rotated ones, newest
	// first. Now there is one more rotated segment.
	rotated := append([]string{filepath.Join(j.dir, segName(next))}, segs[1:]...)
	for i := len(rotated) - 1; i >= j.keep; i-- {
		var age time.Duration
		if fi, err := os.Stat(rotated[i]); err == nil {
			age = j.now().Sub(fi.ModTime())
		}
		if age < j.minAge {
			if i < j.maxKeep {
				continue
			}
			if j.shortened != nil {
				j.shortened(age)
			}
		}
		os.Remove(rotated[i])
	}
	return nil
}

func (j *journal) sync() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.f.Sync()
}

func (j *journal) close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	err := j.f.Sync()
	if cerr := j.f.Close(); err == nil {
		err = cerr
	}
	return err
}

// read calls fn with the entries of table, newest first, until fn returns
// false or max entries (of any table; 0 = no limit) have been examined.
func (j *journal) read(table string, max int, fn func([]byte) bool) error {
	// Under the lock only this: a copy of the cache (entries are never
	// modified) and, if the cache can't answer alone, the files opened as
	// they are at this instant, so the two describe the same moment.
	j.mu.Lock()
	cache := slices.Clone(j.cache)
	var files []pinned
	var err error
	if !j.cacheOK && (max == 0 || max > len(cache)) {
		files, err = j.pinLocked(0)
	}
	j.mu.Unlock()
	if err != nil {
		return err
	}
	defer closePinned(files)

	seen := 0
	for k := len(cache) - 1; k >= 0; k-- {
		if max > 0 && seen >= max {
			return nil
		}
		seen++
		if e := cache[k]; e.table == table && !fn(e.value) {
			return nil
		}
	}
	if files == nil {
		return nil
	}
	// Older entries: read the files, skipping what the cache already gave
	// (the cache is always the newest stretch of the files).
	skip := len(cache)
	return eachRecordIn(files, func(r journalRecord) bool {
		for k := len(r.Ops) - 1; k >= 0; k-- {
			if skip > 0 {
				skip--
				continue
			}
			if max > 0 && seen >= max {
				return false
			}
			seen++
			if o := r.Ops[k]; o.Table == table && !fn(o.Value) {
				return false
			}
		}
		return true
	})
}

// ReadJournal calls fn with the rows of journal table t, newest first,
// until fn returns false. max bounds how many journal entries (of any
// table) are examined; 0 means all of them, which may read every journal
// file. Recent entries are served from memory.
//
// It takes none of the store's state locks and holds the journal's own
// only to copy what it will read, so it may be called anywhere (a View
// included) and neither waits for commits nor makes them wait.
func ReadJournal[T any](s *Store, t *Table[T], max int, fn func(T) bool) error {
	if !t.Journal {
		return fmt.Errorf("store: %s is not a journal table", t.Name)
	}
	if s.closed.Load() {
		return ErrClosed
	}
	var derr error
	err := s.jnl.read(t.Name, max, func(b []byte) bool {
		var v T
		if err := json.Unmarshal(b, &v); err != nil {
			derr = fmt.Errorf("%w: undecodable %s entry", ErrCorrupt, t.Name)
			return false
		}
		return fn(v)
	})
	if err != nil {
		return err
	}
	return derr
}

// ErrTooLarge means a commit, snapshot or backup would exceed the largest
// frame the store can read back; it is refused before anything is written.
var ErrTooLarge = errors.New("store: record too large")

// ListJournal returns every row of journal table t still on disk, oldest
// first. It reads all journal files; prefer ReadJournal with a limit.
func ListJournal[T any](s *Store, t *Table[T]) ([]T, error) {
	var out []T
	if err := ReadJournal(s, t, 0, func(v T) bool { out = append(out, v); return true }); err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}
