// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"sync"
	"sync/atomic"
)

// counterLog remembers, for each credential, the signature counters this
// process recorded recently and when, in a sequence of its own. A
// ceremony notes the sequence when its challenge is issued. An assertion
// whose counter is not past the stored one is then judged against the
// counter that was stored when its challenge was issued: below or equal
// to that, the key went backwards (a possible clone); above it, the key
// signed this assertion before another one that was recorded first, which
// is a race between two of the owner's own sign-ins.
//
// Ceremonies live in memory only, so everything recorded before this
// process started was recorded before any live ceremony began.
type counterLog struct {
	seq atomic.Uint64

	mu sync.Mutex
	by map[string]*counterHistory
}

// counterHistoryLen is how many recordings are kept per credential. A key
// used more often than that while one of its ceremonies is pending is
// judged leniently (refused, not flagged).
const counterHistoryLen = 8

type counterHistory struct {
	entries []counterEntry // oldest first
	floor   uint64         // seq of the newest entry dropped
}

type counterEntry struct {
	seq    uint64
	before uint32 // the stored counter this recording replaced
}

// begin returns the sequence a ceremony starting now is judged against.
func (l *counterLog) begin() uint64 { return l.seq.Load() }

// record notes that credential id's counter, before, has just been
// replaced. Called inside the commit that replaces it.
func (l *counterLog) record(id string, before uint32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.by == nil {
		l.by = map[string]*counterHistory{}
	}
	h := l.by[id]
	if h == nil {
		h = &counterHistory{}
		l.by[id] = h
	}
	if len(h.entries) == counterHistoryLen {
		h.floor = h.entries[0].seq
		h.entries = append(h.entries[:0], h.entries[1:]...)
	}
	h.entries = append(h.entries, counterEntry{seq: l.seq.Add(1), before: before})
}

// atBegin returns the counter credential id had stored when a ceremony
// that began at seq began, given cur, the one stored now. ok is false if
// that is no longer known.
func (l *counterLog) atBegin(id string, seq uint64, cur uint32) (count uint32, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	h := l.by[id]
	if h == nil {
		return cur, true
	}
	if h.floor > seq {
		return 0, false
	}
	for _, e := range h.entries {
		if e.seq > seq {
			return e.before, true
		}
	}
	return cur, true
}
