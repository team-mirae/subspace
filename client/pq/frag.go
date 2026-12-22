// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Framing in the clear: "SQ" | version 1 | msg id (4) | index | count |
// payload. (Sealed frames, version 2: seal.go.)
const (
	frameHeader = 9
	// fragPayload is the fragment size every client accepts. Under sx1 an
	// Init (keyx.InitSize+initAuthExtra, 3486 bytes) and a response
	// (keyx.RespSize, 3445; keyx.Resp2Size, 3477) take four such fragments.
	fragPayload = 1100
	// largeFragPayload makes them three fragments each (findings G9): one
	// datagram less, each way, per rotation. Clients before v0.5.8 took
	// only the cut at fragPayload, so it is used only towards peers the
	// caller marks (Peer.LargeFragments); both forms are accepted from
	// anyone. A frame of it is 1257 bytes on IPv6, 1334 through a relay.
	largeFragPayload = 1200
	// maxFragPayload is the most payload a fragment of a message in several
	// fragments may carry; a longer one is not ours.
	maxFragPayload = largeFragPayload

	reassemblyTTL = 10 * time.Second
	// maxAltFrags is how many fragments a message in assembly keeps beside
	// the first that came for their place, and maxCandidates how many
	// messages are made of one assembly (see reassembly.alts). A message
	// that is complete is kept for lateTTL more, among the last maxLate of
	// its pool, for the fragment that comes after the one that completed
	// it (fragTable.late).
	maxAltFrags   = 2
	maxCandidates = 4
	lateTTL       = 2 * time.Second
	maxLate       = 16
	// maxFragsPerSrc is how many messages one source may have in assembly.
	// A source is an address and port a peer is known at, and for anything
	// else an IPv4 address or an IPv6 /64, whatever the port: one host used
	// to fill the whole table from changing ports (findings #98). A peer's
	// own address and port is not counted with the rest of its address:
	// behind one NAT or one exit there are other senders, and what they
	// have in assembly is not the peer's to lose room to.
	maxFragsPerSrc = 8
	// maxFrags is how many messages from an address and port a peer is
	// known at are in assembly in total, maxNearFrags how many from other
	// ports of an address a peer is known at (a peer whose port is not
	// known yet, behind a NAT that gave the exchange a port of its own, and
	// whoever shares its address), maxUnknownFrags how many from any other
	// source; when a pool is full, its oldest gives way. So a source can
	// push out only what sources of its own kind started: however many
	// addresses junk comes from, a peer's half-built message stays.
	maxFrags        = 256
	maxNearFrags    = 128
	maxUnknownFrags = 128
)

// fragTable holds the messages being put together from fragments. It has
// its own lock, and no fragment costs more than a few map operations:
// every junk fragment used to walk the whole table under the manager's
// lock, which every handler and the timer need, so a flood of them starved
// the exchange until every peer failed closed (findings #98).
type fragTable struct {
	// known reports whether a source is an address and port a peer is known
	// at, near whether a peer is known at its address, whatever the port
	// (nil: none is). They are called without t.mu held and must not block
	// for long.
	known func(from netip.AddrPort, relayed bool) bool
	near  func(from netip.AddrPort, relayed bool) bool
	// perSrc and caps are the limits of a table for sealed frames; zero:
	// those for frames in the clear (maxFragsPerSrc, poolCap).
	perSrc int
	caps   [3]int

	mu    sync.Mutex
	byKey map[fragKey]*reassembly
	bySrc map[fragSrc]fragList // per source, oldest first
	pools [3]fragList          // per pool, oldest first
	// late are the messages completed last, per pool and oldest first:
	// out of the table and its counts, and still there for a fragment
	// that differs from the one they were completed with.
	late [3][]*reassembly
}

// Pools of the fragment table.
const (
	poolUnknown = 0
	poolNear    = 1
	poolKnown   = 2
)

var poolCap = [3]int{poolUnknown: maxUnknownFrags, poolNear: maxNearFrags, poolKnown: maxFrags}

// fragSrc is what a message in assembly counts against: an address and port
// a peer is known at (exact), or else the sender's address without the port
// (sourceOf); and of a sealed frame, who sealed it, so that what one peer
// sends pushes nothing of another's out that comes from the same address.
type fragSrc struct {
	addr  netip.Addr
	port  uint16
	exact bool
	peer  wireguard.PublicKey // zero for frames in the clear
}

// fragKey names a message in assembly: who sent it (peer: who sealed it,
// zero for one in the clear), from where, and the id it gave it.
type fragKey struct {
	from netip.AddrPort
	peer wireguard.PublicKey
	id   [msgIDSize]byte // of a frame in the clear: its 4 bytes, then zeros
}

// fragment is what one frame carries.
type fragment struct {
	id         [msgIDSize]byte
	peer       wireguard.PublicKey // who sealed it; zero: it came in the clear
	idx, count int
	payload    []byte
}

// reassembly is one message in assembly. It is in two lists: all of them,
// and its source's.
type reassembly struct {
	key     fragKey
	src     fragSrc // the source it counts against
	pool    int     // and the pool
	parts   [][]byte
	got     int
	expires time.Time
	// alts are fragments that came for a place that was taken, with other
	// bytes. Fragments carry no authentication (the message they make up
	// does), and the first to come for a place used to be the only one
	// kept: whoever saw a message's id could send one forged fragment
	// ahead of the real one, the message then failed its check, and with
	// that kept up no exchange completed until the tunnel failed closed
	// (round 11). Both are kept now, and every message they make is
	// handed on for its own check to pick the real one. A complete
	// assembly leaves the table and is kept a moment longer (fragTable.late)
	// for the real fragment that comes after the forged one completed it.
	alts []altFrag

	prev, next   *reassembly // in fragTable.pools[pool]
	sprev, snext *reassembly // in fragTable.bySrc[src]
}

// altFrag is a second fragment for a place of a message in assembly.
type altFrag struct {
	idx int
	b   []byte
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
	msgs, large := t.addAll(f, from, relayed, now)
	if len(msgs) == 0 {
		return nil, false
	}
	return msgs[0], large
}

// addAll is add for a frame that may complete more than one message: the
// one made of the fragments that came first, and those made with a second
// fragment that came for a place (reassembly.alts). At most one of them is
// what the sender sent; the caller's checks say which.
func (t *fragTable) addAll(f []byte, from netip.AddrPort, relayed bool, now time.Time) (msgs [][]byte, large bool) {
	msgs = t.assembleAll(f, from, relayed, now)
	return msgs, len(msgs) > 0 && int(f[8]) < fragCount(len(msgs[0]), fragPayload)
}

// assemble is assembleAll's first message, or nil.
func (t *fragTable) assemble(f []byte, from netip.AddrPort, relayed bool, now time.Time) []byte {
	if msgs := t.assembleAll(f, from, relayed, now); len(msgs) > 0 {
		return msgs[0]
	}
	return nil
}

func (t *fragTable) assembleAll(f []byte, from netip.AddrPort, relayed bool, now time.Time) [][]byte {
	if len(f) < frameHeader || f[0] != 'S' || f[1] != 'Q' || f[2] != 1 {
		return nil
	}
	fr := fragment{idx: int(f[7]), count: int(f[8]), payload: f[frameHeader:]}
	copy(fr.id[:], f[3:7])
	return t.place(fr, from, relayed, now)
}

// place puts one fragment in its place and returns the messages that
// completes.
func (t *fragTable) place(fr fragment, from netip.AddrPort, relayed bool, now time.Time) [][]byte {
	idx, count, payload := fr.idx, fr.count, fr.payload
	if !validCount(count) || idx >= count || len(payload) == 0 {
		return nil
	}
	// The first fragment's first payload byte is the message type: its
	// fragment count is fixed.
	if idx == 0 && !countOK(payload[0], count) {
		return nil
	}
	if count == 1 {
		return [][]byte{bytes.Clone(payload)}
	}
	if len(payload) > maxFragPayload {
		return nil
	}
	key := fragKey{from: from, peer: fr.peer, id: fr.id}
	// An address and port a peer is known at counts for itself: what comes
	// from other ports of its address can't push its messages out, and to
	// do that from the same port takes sending with a source that is not
	// one's own.
	pool, src := poolUnknown, fragSrc{addr: sourceOf(from, relayed)}
	switch {
	case t.known != nil && t.known(from, relayed):
		pool, src = poolKnown, fragSrc{addr: from.Addr().Unmap(), port: from.Port(), exact: true}
	case t.near != nil && t.near(from, relayed):
		pool = poolNear
	}
	src.peer = fr.peer

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byKey == nil {
		t.byKey, t.bySrc = map[fragKey]*reassembly{}, map[fragSrc]fragList{}
	}
	// Entries are in order of arrival, which is the order they expire in.
	for p := range t.pools {
		for t.pools[p].head != nil && now.After(t.pools[p].head.expires) {
			t.remove(t.pools[p].head)
		}
	}
	r := t.byKey[key]
	if r == nil {
		// A fragment of a message that was complete a moment ago: nothing
		// new if it is one the message was made of, and otherwise the
		// messages it makes with the rest.
		for _, d := range t.late[pool] {
			if d.key != key {
				continue
			}
			if now.After(d.expires) || len(d.parts) != count || bytes.Equal(d.parts[idx], payload) || len(d.alts) >= maxAltFrags ||
				slices.ContainsFunc(d.alts, func(a altFrag) bool { return a.idx == idx && bytes.Equal(a.b, payload) }) {
				return nil
			}
			d.alts = append(d.alts, altFrag{idx, bytes.Clone(payload)})
			return d.candidates(len(d.alts) - 1)
		}
		// Make room by evicting the oldest, of this source first, so a
		// flood of first fragments can't lock everyone out, and a source
		// that floods only loses its own; then the oldest of the source's
		// pool, so sources no peer is known at only push out each other.
		// (An address that sends sealed frames of several peers is as many
		// sources, and two of those fill the pool for unknown addresses.)
		// The evicted entry and its buffers are used again: a flood on a
		// full table allocates nothing.
		perSrc, caps := maxFragsPerSrc, poolCap
		if t.perSrc != 0 {
			perSrc, caps = t.perSrc, t.caps
		}
		var old *reassembly
		if l := t.bySrc[src]; l.n >= perSrc {
			old = l.head
		} else if t.pools[pool].n >= caps[pool] {
			old = t.pools[pool].head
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
			r.parts, r.got, r.alts = parts[:count], 0, nil
		} else {
			r = &reassembly{parts: make([][]byte, count)}
		}
		r.key, r.src, r.pool, r.expires = key, src, pool, now.Add(reassemblyTTL)
		t.byKey[key] = r
		// Append to both lists.
		all := &t.pools[pool]
		r.prev, r.next = all.tail, nil
		if all.tail != nil {
			all.tail.next = r
		} else {
			all.head = r
		}
		all.tail = r
		all.n++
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
	if len(r.parts) != count {
		return nil
	}
	if len(r.parts[idx]) != 0 {
		// The place is taken: the same fragment again is nothing new, and
		// another one for it is kept beside the first, up to a few.
		if bytes.Equal(r.parts[idx], payload) || len(r.alts) >= maxAltFrags ||
			slices.ContainsFunc(r.alts, func(a altFrag) bool { return a.idx == idx && bytes.Equal(a.b, payload) }) {
			return nil
		}
		r.alts = append(r.alts, altFrag{idx, bytes.Clone(payload)})
		return nil // with the rest, when the last place is filled
	}
	r.parts[idx] = append(r.parts[idx][:0], payload...)
	r.got++
	if r.got < count {
		return nil
	}
	t.remove(r)
	msgs := r.candidates(-1)
	if len(msgs) > 0 {
		// Kept a moment longer, outside the table: see late.
		r.expires = now.Add(lateTTL)
		l := append(t.late[pool], r)
		if len(l) > maxLate {
			l = l[1:]
		}
		t.late[pool] = l
	}
	return msgs
}

// candidates are the messages a complete assembly makes: of the fragments
// that came first, and of each choice among the second ones (two for one
// place are never in the same message). must >= 0: only those that use
// alts[must], the fragment that has just come. Those whose first byte
// doesn't go with the fragment count are left out.
func (r *reassembly) candidates(must int) [][]byte {
	var out [][]byte
	n := len(r.alts)
choices:
	for mask := 0; mask < 1<<n && len(out) < maxCandidates; mask++ {
		if must >= 0 && mask&(1<<must) == 0 {
			continue
		}
		parts := slices.Clone(r.parts)
		used := map[int]bool{}
		for i, a := range r.alts {
			if mask&(1<<i) == 0 {
				continue
			}
			if used[a.idx] {
				continue choices
			}
			used[a.idx], parts[a.idx] = true, a.b
		}
		if msg := bytes.Join(parts, nil); countOK(msg[0], len(r.parts)) {
			out = append(out, msg)
		}
	}
	return out
}

// remove takes r out of the table. t.mu is held.
func (t *fragTable) remove(r *reassembly) {
	delete(t.byKey, r.key)
	all := &t.pools[r.pool]
	if r.prev != nil {
		r.prev.next = r.next
	} else {
		all.head = r.next
	}
	if r.next != nil {
		r.next.prev = r.prev
	} else {
		all.tail = r.prev
	}
	all.n--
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
// source that is counted by its address alone (tests).
func (t *fragTable) size(src netip.Addr) (total, ofSrc int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.byKey), t.bySrc[fragSrc{addr: src}].n
}

func fragCount(size, payload int) int { return (size + payload - 1) / payload }

// countOK reports whether a message of type t may come in count fragments:
// what it makes cut at either fragment size.
func countOK(t byte, count int) bool {
	var size int
	switch t {
	case keyx.TypeResp:
		size = keyx.RespSize
	case keyx.TypeResp2:
		size = keyx.Resp2Size
	case keyx.TypeConf, keyx.TypeAck:
		size = keyx.ConfSize
	case TypeInitAuth:
		size = keyx.InitSize + initAuthExtra
	default:
		return false
	}
	return count == fragCount(size, fragPayload) || count == fragCount(size, largeFragPayload)
}

// validCount: the fragment counts any message can have.
func validCount(n int) bool {
	return n >= 1 && n <= fragCount(keyx.InitSize+initAuthExtra, fragPayload)
}
