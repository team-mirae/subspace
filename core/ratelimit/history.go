// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"hash/maphash"
	"math"
	"time"
)

// netHistory is a count per network that halves every pendingHistory, for
// at most max networks: with the table full, the network counted least
// recently is forgotten, in constant time (a scan of the whole table on
// every new network, under the listener's lock, let fresh networks slow
// down every accept).
//
// A network is kept as a keyed hash of its prefix key, and the order is
// links by index in one slice, so the table holds no pointers: at its
// size, a map of strings to list elements cost about 170 bytes a network
// and a garbage collector that scans them all; this costs about 50. The
// key is random per table, so nobody can pick networks that share a
// count (with 64 bits, nor find two that do by chance).
type netHistory struct {
	max   int
	seed  maphash.Seed
	index map[uint64]int32
	ents  []historyEntry
	// head and tail: the networks counted most and least recently; -1
	// while the table is empty.
	head, tail int32
}

// historyEntry is one network's count: v as of at (Unix nanoseconds), and
// its neighbours in the order of counting (-1: none).
type historyEntry struct {
	h          uint64
	v          float64
	at         int64
	prev, next int32
}

func newNetHistory(max int) *netHistory {
	return &netHistory{max: max, seed: maphash.MakeSeed(), index: map[uint64]int32{}, head: -1, tail: -1}
}

// len is how many networks are counted.
func (t *netHistory) len() int { return len(t.ents) }

func (t *netHistory) value(e *historyEntry, now time.Time) float64 {
	if dt := now.UnixNano() - e.at; dt > 0 {
		return e.v * math.Exp2(-float64(dt)/float64(pendingHistory))
	}
	return e.v
}

// get is network key's count at now; 0 if it is not counted.
func (t *netHistory) get(key string, now time.Time) float64 {
	if i, ok := t.index[maphash.String(t.seed, key)]; ok {
		return t.value(&t.ents[i], now)
	}
	return 0
}

// add counts one more for network key, which becomes the one counted
// most recently.
func (t *netHistory) add(key string, now time.Time) {
	h := maphash.String(t.seed, key)
	if i, ok := t.index[h]; ok {
		e := &t.ents[i]
		e.v, e.at = t.value(e, now)+1, now.UnixNano()
		t.unlink(i)
		t.pushFront(i)
		return
	}
	var i int32
	if len(t.ents) < t.max {
		t.ents = append(t.ents, historyEntry{})
		i = int32(len(t.ents) - 1)
	} else {
		i = t.tail
		t.unlink(i)
		delete(t.index, t.ents[i].h)
	}
	t.ents[i] = historyEntry{h: h, v: 1, at: now.UnixNano()}
	t.index[h] = i
	t.pushFront(i)
}

// sub takes part back from network key's count (not below 0), and keeps
// its place in the order.
func (t *netHistory) sub(key string, part float64, now time.Time) {
	if i, ok := t.index[maphash.String(t.seed, key)]; ok {
		e := &t.ents[i]
		e.v, e.at = max(t.value(e, now)-part, 0), now.UnixNano()
	}
}

func (t *netHistory) unlink(i int32) {
	e := &t.ents[i]
	if e.prev >= 0 {
		t.ents[e.prev].next = e.next
	} else {
		t.head = e.next
	}
	if e.next >= 0 {
		t.ents[e.next].prev = e.prev
	} else {
		t.tail = e.prev
	}
	e.prev, e.next = -1, -1
}

func (t *netHistory) pushFront(i int32) {
	e := &t.ents[i]
	e.prev, e.next = -1, t.head
	if t.head >= 0 {
		t.ents[t.head].prev = i
	}
	t.head = i
	if t.tail < 0 {
		t.tail = i
	}
}
