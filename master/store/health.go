// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// Health is what the store knows about its own condition. The zero value
// is a healthy store.
type Health struct {
	// Broken is set after an I/O failure in the log or the journal: every
	// commit is refused until the store is opened again.
	Broken error
	// SnapshotErr is why the last snapshot failed, nil once one works
	// again. Commits go on meanwhile: they are durable in the log, which
	// grows until a snapshot resets it.
	SnapshotErr error
	// SnapshotFailures counts failed snapshots in a row.
	SnapshotFailures int
	// SnapshotRetry is when the store tries the next automatic snapshot
	// after a failure (zero: at the next commit, or never: see
	// SnapshotStopped).
	SnapshotRetry time.Time
	// SnapshotStopped is set when the state no longer fits a snapshot
	// (ErrTooLarge). Trying again can't help, so the store doesn't until it
	// is opened again; backups fail for the same reason.
	SnapshotStopped bool
	// Unsnapshotted counts commits held only by the log.
	Unsnapshotted int
	// JournalShortened is when the journal last deleted a segment whose
	// newest record was younger than Options.JournalMinAge (it had reached
	// JournalMaxKeep segments), and JournalKept how old that record was:
	// audit history that recent is gone. Zero if it never happened since
	// the store was opened.
	JournalShortened time.Time
	JournalKept      time.Duration
	// JournalMissingFrom and JournalMissingTo are the commits whose rows were
	// gone from the end of the journal, and no longer in the log, when the
	// store was opened. Zero if none were.
	JournalMissingFrom, JournalMissingTo uint64
	// JournalDamaged names a journal file in which a backup found records
	// that can't be read, and JournalDamage how many bytes of it. Empty if
	// none did since the store was opened.
	JournalDamaged string
	JournalDamage  int
}

// OK reports whether nothing is wrong.
func (h Health) OK() bool {
	return h.Broken == nil && h.SnapshotErr == nil && h.JournalDamaged == "" && h.JournalMissingTo == 0 && h.JournalShortened.IsZero()
}

// String is one line for an operator; empty when nothing is wrong.
func (h Health) String() string {
	switch {
	case h.Broken != nil:
		return fmt.Sprintf("BROKEN: commits are refused after an I/O failure (%v); see to the disk first, then restart master", h.Broken)
	case h.SnapshotStopped:
		return fmt.Sprintf("SNAPSHOTS STOPPED: %v; commits are still durable in the log (%d since the last snapshot), which now only grows, and backups fail too", h.SnapshotErr, h.Unsnapshotted)
	case h.SnapshotErr != nil:
		return fmt.Sprintf("snapshot failing (%d in a row): %v; commits are still durable in the log (%d since the last snapshot); next try %s",
			h.SnapshotFailures, h.SnapshotErr, h.Unsnapshotted, h.SnapshotRetry.UTC().Format(time.RFC3339))
	case h.JournalDamaged != "":
		return fmt.Sprintf("audit journal damaged: %d bytes of %s can't be read, and backups are made without them; "+
			"look at the disk, and at who was on this host", h.JournalDamage, h.JournalDamaged)
	case h.JournalMissingTo != 0:
		return fmt.Sprintf("audit journal incomplete: at the start its end lacked the rows of commits %d to %d, and nothing else holds them; "+
			"look at the disk, and at who was on this host", h.JournalMissingFrom, h.JournalMissingTo)
	case !h.JournalShortened.IsZero():
		return fmt.Sprintf("audit journal rotating fast: at %s a segment whose newest record was %s old was deleted to stay within the size cap; "+
			"find what is writing so much (master audit), and copy the journal.* files off the host if you need that history",
			h.JournalShortened.UTC().Format(time.RFC3339), h.JournalKept.Round(time.Minute))
	}
	return ""
}

// journalShortened records that the journal deleted history younger than
// its minimum age (journal.shortened).
func (s *Store) journalShortened(age time.Duration) {
	s.hmu.Lock()
	s.health.JournalShortened, s.health.JournalKept = s.opts.Now(), age
	s.hmu.Unlock()
	s.log.Warn("store: audit journal rotating fast; deleted a segment younger than the minimum age", "newest_record_age", age.Round(time.Second),
		"min_age", s.opts.JournalMinAge, "max_segments", s.opts.JournalMaxKeep)
}

// journalMissing records that the journal ended before the snapshot.
func (s *Store) journalMissing(from, to uint64) {
	s.hmu.Lock()
	s.health.JournalMissingFrom, s.health.JournalMissingTo = from, to
	s.hmu.Unlock()
	s.log.Error("store: the end of the audit journal is missing", "from_seq", from, "to_seq", to)
}

// journalDamaged records that a backup left out part of a journal file.
func (s *Store) journalDamaged(file string, skipped int) {
	s.hmu.Lock()
	s.health.JournalDamaged, s.health.JournalDamage = file, skipped
	s.hmu.Unlock()
	s.log.Error("store: the audit journal is damaged; the backup is made without the records that can't be read", "file", file, "bytes", skipped)
}

// Health returns the store's condition. It takes no lock a commit holds for
// long, so it answers even when the store is stuck.
func (s *Store) Health() Health {
	s.hmu.Lock()
	defer s.hmu.Unlock()
	h := s.health
	h.Unsnapshotted = int(s.since.Load())
	return h
}

func (s *Store) setBroken(err error) {
	s.hmu.Lock()
	s.health.Broken = err
	s.hmu.Unlock()
	s.log.Error("store: I/O failure; no more commits until restart", "err", err)
}

// Snapshot retries after a failure start a minute later and back off to
// once an hour.
const (
	snapshotRetryMin = time.Minute
	snapshotRetryMax = time.Hour
)

// autoSnapshot takes the snapshot that is due after a commit. Its failure
// is the store's to deal with, never the caller's: the commit is already
// durable (finding #65: callers took the error for a failed commit, so
// sign-in set no cookie and an approved enrollment never got its
// certificate, while every later commit retried the snapshot under the
// writer lock). Caller holds wmu.
func (s *Store) autoSnapshot(now time.Time) {
	if s.snapStopped || now.Before(s.snapRetry) {
		return
	}
	s.noteSnapshot(now, s.snapshotLocked())
}

// noteSnapshot records the outcome of a snapshot for Health and the retry
// schedule. Caller holds wmu.
func (s *Store) noteSnapshot(now time.Time, err error) {
	s.hmu.Lock()
	failed := s.health.SnapshotErr != nil
	if err == nil {
		s.health.SnapshotErr, s.health.SnapshotFailures, s.health.SnapshotRetry, s.health.SnapshotStopped = nil, 0, time.Time{}, false
		s.snapRetry, s.snapStopped = time.Time{}, false
		s.hmu.Unlock()
		if failed {
			s.log.Info("store: snapshot works again")
		}
		return
	}
	s.health.SnapshotErr = err
	s.health.SnapshotFailures++
	n := s.health.SnapshotFailures
	if errors.Is(err, ErrTooLarge) {
		s.snapStopped, s.health.SnapshotStopped = true, true
		s.health.SnapshotRetry = time.Time{}
		s.hmu.Unlock()
		s.log.Error("store: the state no longer fits a snapshot; snapshots and backups stop, commits stay durable in the log, which now only grows", "err", err)
		return
	}
	wait := snapshotRetryMax
	if n < 8 { // 1, 2, 4 ... 64 minutes, capped
		wait = min(snapshotRetryMin<<(n-1), snapshotRetryMax)
	}
	s.snapRetry = now.Add(wait)
	s.health.SnapshotRetry = s.snapRetry
	s.hmu.Unlock()
	s.log.Warn("store: snapshot failed; commits stay durable in the log", "err", err, "failures", n, "retry_in", wait)
}

// ErrStuck is returned by Check when the store doesn't answer in time.
var ErrStuck = errors.New("store: not answering")

// probe runs one check at a time: while an earlier run is still blocked
// (the store is stuck), later callers wait on that one instead of leaving
// another goroutine behind each.
type probe struct {
	mu   sync.Mutex
	done chan struct{}
}

func (p *probe) start(fn func()) <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done != nil {
		select {
		case <-p.done:
		default:
			return p.done
		}
	}
	done := make(chan struct{})
	p.done = done
	go func() {
		fn()
		close(done)
	}()
	return done
}

// Check reports whether the store still answers, for a health endpoint: it
// runs an empty View and takes the writer lock, and returns ErrStuck when
// either takes longer than within. A process whose store is stuck stays
// alive and keeps accepting connections, so nothing restarts it unless
// something asks (finding #92). A store that refuses commits after an I/O
// failure fails the check too; a failing snapshot doesn't (commits work,
// and a restart wouldn't fix it).
func (s *Store) Check(within time.Duration) error {
	if s.closed.Load() {
		return ErrClosed
	}
	if h := s.Health(); h.Broken != nil {
		return fmt.Errorf("store: unusable after an I/O failure: %w", h.Broken)
	}
	view := s.viewProbe.start(func() { s.View(func(*View) error { return nil }) })
	// The writer lock, not mu: asking for mu as a writer would itself make
	// every new View wait behind this check.
	write := s.writeProbe.start(func() {
		s.wmu.Lock() // taking it is the whole check
		s.wmu.Unlock()
	})
	t := time.NewTimer(within)
	defer t.Stop()
	for view != nil || write != nil {
		select {
		case <-view:
			view = nil
		case <-write:
			write = nil
		case <-t.C:
			if view != nil {
				return fmt.Errorf("%w: a read did not finish in %v", ErrStuck, within)
			}
			return fmt.Errorf("%w: the writer lock was not free in %v", ErrStuck, within)
		}
	}
	return nil
}
