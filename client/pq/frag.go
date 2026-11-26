// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"net/netip"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/pqpsk"
)

// Framing: "SQ" | version 1 | msg id (4) | index | count | payload.
const (
	frameHeader = 9
	// fragPayload is the fragment size every client accepts. An Init (2354
	// bytes with its MAC) and a response (2201) take three such fragments,
	// the response's third carrying one byte.
	fragPayload = 1100
	// largeFragPayload makes them two fragments each (findings G9): one
	// datagram less, each way, per rotation. Clients before v0.5.8 expect
	// exactly three and drop anything else, so it is used only towards
	// peers the caller marks (Peer.LargeFragments); both forms are accepted
	// from anyone. A frame of it is 1257 bytes on IPv6, 1334 through a
	// relay.
	largeFragPayload = 1200
	// maxFragPayload is the most payload a fragment of a message in several
	// fragments may carry; a longer one is not ours.
	maxFragPayload = largeFragPayload

	reassemblyTTL = 10 * time.Second
	// maxFragsPerSrc is how many messages one source may have in assembly.
	// A source is an IPv4 address or an IPv6 /64, whatever the port: one
	// host used to fill the whole table from changing ports (findings #98).
	// Peers behind one NAT share it, hence 8 and not 4.
	maxFragsPerSrc = 8
	// maxFrags is how many messages are in assembly in total; the oldest
	// gives way.
	maxFrags = 256
)

// fragTable holds the messages being put together from fragments. It has
// its own lock, and no fragment costs more than a few map operations:
// every junk fragment used to walk the whole table under the manager's
// lock, which every handler and the timer need, so a flood of them starved
// the exchange until every peer failed closed (findings #98).
type fragTable struct {
	mu    sync.Mutex
	byKey map[fragKey]*reassembly
	bySrc map[netip.Addr]fragList // per source, oldest first
	all   fragList                // every one, oldest first
}

type fragKey struct {
	from netip.AddrPort
	id   [4]byte
}

// reassembly is one message in assembly. It is in two lists: all of them,
// and its source's.
type reassembly struct {
	key     fragKey
	src     netip.Addr // the source it counts against
	parts   [][]byte
	got     int
	expires time.Time

	prev, next   *reassembly // in fragTable.all
	sprev, snext *reassembly // in fragTable.bySrc[src]
}

// fragList is a list of reassemblies in order of arrival.
type fragList struct {
	head, tail *reassembly
	n          int
}

// sourceOf is what a sender's fragments (and trial MACs) are counted
// against: its IPv4 address, or its IPv6 /64, since a host has all of one.
// An address that came from a relay is the peer's own virtual address,
// which the relay can't make up: it counts whole.
func sourceOf(from netip.AddrPort, relayed bool) netip.Addr {
	a := from.Addr().Unmap()
	if relayed || a.Is4() {
		return a
	}
	p, err := a.Prefix(64)
	if err != nil {
		return a
	}
	return p.Addr()
}

// add takes one frame and returns the message it completes, or nil. large:
// the message came in fewer fragments than the old size makes of it, so
// its sender cuts at the larger size (and takes it).
func (t *fragTable) add(f []byte, from netip.AddrPort, relayed bool, now time.Time) (msg []byte, large bool) {
	msg = t.assemble(f, from, relayed, now)
	return msg, msg != nil && int(f[8]) < fragCount(len(msg), fragPayload)
}

func (t *fragTable) assemble(f []byte, from netip.AddrPort, relayed bool, now time.Time) []byte {
	if len(f) < frameHeader || f[0] != 'S' || f[1] != 'Q' || f[2] != 1 {
		return nil
	}
	idx, count := int(f[7]), int(f[8])
	payload := f[frameHeader:]
	if !validCount(count) || idx >= count || len(payload) == 0 {
		return nil
	}
	// The first fragment's first payload byte is the message type: its
	// fragment count is fixed.
	if idx == 0 && !countOK(payload[0], count) {
		return nil
	}
	if count == 1 {
		return bytes.Clone(payload)
	}
	if len(payload) > maxFragPayload {
		return nil
	}
	key := fragKey{from: from}
	copy(key.id[:], f[3:7])

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byKey == nil {
		t.byKey, t.bySrc = map[fragKey]*reassembly{}, map[netip.Addr]fragList{}
	}
	// Entries are in order of arrival, which is the order they expire in.
	for t.all.head != nil && now.After(t.all.head.expires) {
		t.remove(t.all.head)
	}
	r := t.byKey[key]
	if r == nil {
		// Make room by evicting the oldest, of this source first, so a
		// flood of first fragments can't lock everyone out, and a source
		// that floods only loses its own. The evicted entry and its
		// buffers are used again: a flood on a full table allocates
		// nothing.
		src := sourceOf(from, relayed)
		var old *reassembly
		if l := t.bySrc[src]; l.n >= maxFragsPerSrc {
			old = l.head
		} else if len(t.byKey) >= maxFrags {
			old = t.all.head
		}
		if old != nil {
			t.remove(old)
			r = old
			parts := r.parts[:cap(r.parts)]
			for i := range parts {
				parts[i] = parts[i][:0]
			}
			for len(parts) < count {
				parts = append(parts, nil)
			}
			r.parts, r.got = parts[:count], 0
		} else {
			r = &reassembly{parts: make([][]byte, count)}
		}
		r.key, r.src, r.expires = key, src, now.Add(reassemblyTTL)
		t.byKey[key] = r
		// Append to both lists.
		r.prev, r.next = t.all.tail, nil
		if t.all.tail != nil {
			t.all.tail.next = r
		} else {
			t.all.head = r
		}
		t.all.tail = r
		t.all.n++
		l := t.bySrc[src]
		r.sprev, r.snext = l.tail, nil
		if l.tail != nil {
			l.tail.snext = r
		} else {
			l.head = r
		}
		l.tail = r
		l.n++
		t.bySrc[src] = l
	}
	if len(r.parts) != count || len(r.parts[idx]) != 0 {
		return nil
	}
	r.parts[idx] = append(r.parts[idx][:0], payload...)
	r.got++
	if r.got < count {
		return nil
	}
	t.remove(r)
	msg := bytes.Join(r.parts, nil)
	if !countOK(msg[0], count) {
		return nil
	}
	return msg
}

// remove takes r out of the table. t.mu is held.
func (t *fragTable) remove(r *reassembly) {
	delete(t.byKey, r.key)
	if r.prev != nil {
		r.prev.next = r.next
	} else {
		t.all.head = r.next
	}
	if r.next != nil {
		r.next.prev = r.prev
	} else {
		t.all.tail = r.prev
	}
	t.all.n--
	l := t.bySrc[r.src]
	if r.sprev != nil {
		r.sprev.snext = r.snext
	} else {
		l.head = r.snext
	}
	if r.snext != nil {
		r.snext.sprev = r.sprev
	} else {
		l.tail = r.sprev
	}
	l.n--
	if l.n == 0 {
		delete(t.bySrc, r.src)
	} else {
		t.bySrc[r.src] = l
	}
	r.prev, r.next, r.sprev, r.snext = nil, nil, nil, nil
}

// size returns the number of messages in assembly, in total and for one
// source (tests).
func (t *fragTable) size(src netip.Addr) (total, ofSrc int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.byKey), t.bySrc[src].n
}

func fragCount(size, payload int) int { return (size + payload - 1) / payload }

// countOK reports whether a message of type t may come in count fragments:
// what it makes cut at either fragment size.
func countOK(t byte, count int) bool {
	var size int
	switch t {
	case pqpsk.TypeResp2:
		size = pqpsk.RespSize
	case pqpsk.TypeInitConf, pqpsk.TypeAck:
		size = pqpsk.ConfSize
	case TypeInitAuth:
		size = pqpsk.InitSize + initAuthExtra
	default:
		return false
	}
	return count == fragCount(size, fragPayload) || count == fragCount(size, largeFragPayload)
}

// validCount: the fragment counts any message can have.
func validCount(n int) bool {
	return n >= 1 && n <= fragCount(pqpsk.InitSize+initAuthExtra, fragPayload)
}
