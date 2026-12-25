// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Checking a response to one of our Inits costs two decapsulations, each
// P-521 and ML-KEM-1024 under sx1 (about 1 ms in all), before its confirm
// tag can be compared, and the session id it is matched by travels in
// clear: the peer itself, or anyone who saw the Init, can send any number
// of responses that fail. So they are budgeted, per peer and per source,
// and a response the budget has no room for is dropped unchecked.
//
// What the budget counts depends on the form of the exchange. A response
// to an Init2 (a peer with Peer.RespTag) is first held against its tag
// (keyx.PreCheck in handleResp and dispatch), which nobody but the peer
// the Init was made for can make: the budget then bounds what that peer
// itself can make this node work, and nobody else can use it up. A response
// to an Init carries nothing that could be checked first, so there the
// budget is all there is, and it counts whatever arrives under the session
// id. An exchange whose response found no room is lost; the peer's own
// exchange, the other way, does not depend on this budget and still
// completes (see yield in pq.go).
const (
	// From an address the peer is known at (listed, last direct, relay):
	// a burst, then two a second.
	respListedBurst = 8
	respListedRate  = 2
	// From anywhere else: a smaller burst, one a second, and these also
	// count against the source's own budget and a budget for all such
	// checks (respSources, the same rates as trial MACs).
	respOtherBurst = 4
	respOtherRate  = 1
	// Across all peers, for responses from listed addresses (whose source
	// can be spoofed): at about 1 ms a check, this caps the work forged
	// responses can cost at a fifth of a core, whatever the number of
	// peers. Honest traffic needs about one check per peer per Rotate.
	respAllBurst = 400
	respAllRate  = 200
)

// mayCheckResp reports whether a response to st's pending exchange, from
// from, may be checked now, and takes it from the budgets if so. m.mu is
// held.
func (m *Manager) mayCheckResp(st *peerState, from netip.AddrPort, relayed bool, now time.Time) bool {
	if relayed || st.listed(from) || m.relayed(st, from) {
		if m.takeListed(st, now) {
			return true
		}
	} else if st.respOther.take(now, respOtherRate, respOtherBurst) && m.respSources.allow(sourceOf(from, false), now) {
		return true
	}
	m.log.Debug("PQ response dropped unchecked: too many for this peer lately", "peer", st.WG.String(), "from", from)
	return false
}

// noteSID records that st has an exchange under sid: its own pending one,
// or one it is answering. m.mu is held.
func (m *Manager) noteSID(sid [8]byte, st *peerState) {
	if m.sids == nil {
		m.sids = map[[8]byte][]*peerState{}
	}
	l := m.sids[sid]
	for _, s := range l {
		if s == st {
			return
		}
	}
	m.sids[sid] = append(l, st)
}

// hasSID reports whether st still has an exchange under sid.
func (st *peerState) hasSID(sid [8]byte) bool {
	if st.pending != nil && st.pending.SessionID == sid || st.confirming != nil && st.confirming.SessionID == sid {
		return true
	}
	_, a := st.awaiting[sid]
	_, b := st.acked[sid]
	return a || b
}

// bySID returns the peers that have an exchange under sid, dropping those
// that no longer do. Session ids are random and chosen by whoever starts
// an exchange, so more than one peer can be under one (findings #78);
// that is a handful at most. m.mu is held.
func (m *Manager) bySID(sid [8]byte) []*peerState {
	l, ok := m.sids[sid]
	if !ok {
		return nil
	}
	keep := l[:0]
	for _, st := range l {
		if m.peers[st.WG] == st && st.hasSID(sid) {
			keep = append(keep, st)
		}
	}
	clear(l[len(keep):])
	if len(keep) == 0 {
		delete(m.sids, sid)
		return nil
	}
	m.sids[sid] = keep
	return keep
}

// sweepSIDs drops the ids no exchange is under any more. m.mu is held.
func (m *Manager) sweepSIDs() {
	for sid := range m.sids {
		m.bySID(sid)
	}
}

// ---- the socket reader's helper ----

// maxLaneJobs is how many messages of one peer wait for the worker; more
// are dropped (the peer sends again).
const maxLaneJobs = 2

// workQueue holds the work the socket's reader hands to the worker: each
// peer's in a lane of its own, the lanes served in turn. Answering an Init
// or checking a response takes KEM work; done on the reader, a peer
// that kept it busy made every other peer's messages wait, and the socket
// drop them once its buffer was full.
type workQueue struct {
	mu      sync.Mutex
	lanes   map[lane][]func()
	turn    []lane // lanes with work, next first
	wake    chan struct{}
	dropped atomic.Uint64
}

// lane says whose messages wait together: a peer's, those a relay brought
// apart from the rest. Copies of one message come both ways at once, and
// the ones must not take the places of the others.
type lane struct {
	peer    wireguard.PublicKey
	relayed bool
}

// add queues f in k's lane, unless the lane is full.
func (q *workQueue) add(k lane, f func()) bool {
	q.mu.Lock()
	if q.lanes == nil {
		q.lanes = map[lane][]func(){}
	}
	l := q.lanes[k]
	if len(l) >= maxLaneJobs {
		q.mu.Unlock()
		q.dropped.Add(1)
		return false
	}
	if len(l) == 0 {
		q.turn = append(q.turn, k)
	}
	q.lanes[k] = append(l, f)
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return true
}

// next takes the next job: the first of the lane whose turn it is.
func (q *workQueue) next() (func(), bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.turn) == 0 {
		return nil, false
	}
	k := q.turn[0]
	q.turn = q.turn[1:]
	l := q.lanes[k]
	f := l[0]
	l[0] = nil
	if l = l[1:]; len(l) == 0 {
		delete(q.lanes, k)
	} else {
		q.lanes[k] = l
		q.turn = append(q.turn, k)
	}
	return f, true
}

// worker runs the queued work until the manager closes.
func (m *Manager) worker() {
	defer m.wg.Done()
	for {
		for f, ok := m.work.next(); ok; f, ok = m.work.next() {
			select {
			case <-m.closed:
				return
			default:
			}
			f()
		}
		select {
		case <-m.closed:
			return
		case <-m.work.wake:
		}
	}
}

// dispatch is handle for what the socket's reader put together. What is
// cheap is done at once; answering an Init and checking a response go to
// the worker, in the lane of the peer they are for, once the cheap checks
// found that peer: the Init's MAC (openInit, itself budgeted) and a
// response's session id. relayed: a relay brought it (Inject).
func (m *Manager) dispatch(msg []byte, from netip.AddrPort, relayed bool, how form) {
	if len(msg) == 0 {
		return
	}
	switch msg[0] {
	case TypeInitAuth:
		// (An address that stands for a peer counts whole as a source: the
		// one behind a relay, and WireGuard's path to it.)
		m.mu.Lock()
		whole := relayed || m.isWGPath != nil && m.isWGPath(from)
		m.mu.Unlock()
		o, ok := m.openInit(msg, from, whole, how.keys)
		if !ok {
			return
		}
		queued := m.work.add(lane{o.peer, relayed}, func() {
			if o.dup {
				m.answerCopy(o.peer, from, relayed)
			} else {
				m.handleInit(o, from, relayed, how)
			}
		})
		if !queued {
			m.unopen(o)
		}
	case keyx.TypeResp, keyx.TypeResp2:
		sid, ok := keyx.SessionOf(msg)
		if !ok {
			return
		}
		// The lane of the peer whose exchange it is for, and only if it can
		// be that exchange's (keyx.PreCheck) or is the response that
		// exchange already took, come again by another path: a lane holds
		// two, and responses nobody made, under a session id read off the
		// wire, must not be what fills it when the peer's own arrives.
		m.mu.Lock()
		var k wireguard.PublicKey
		var pend *keyx.Pending
		found := false
		for _, s := range m.bySID(sid) {
			if s.confirming != nil && s.confirming.SessionID == sid && bytes.Equal(msg, s.confResp) {
				k, pend, found = s.WG, nil, true
				break
			}
			if s.pending != nil && s.pending.SessionID == sid {
				k, pend, found = s.WG, s.pending, true
			}
		}
		m.mu.Unlock()
		if !found {
			if !relayed {
				m.lateResponse(sid, msg, from)
			}
			return // no exchange of ours is waiting for it
		}
		if pend != nil && !m.static.PreCheck(pend, msg) {
			m.respRefused.Add(1)
			return
		}
		m.work.add(lane{k, relayed}, func() { m.handleResp(msg, from, relayed, how) })
	default:
		m.handleForm(msg, from, relayed, how)
	}
}

// takeListed takes a check of a response from a listed address from st's
// budget and the budget across all peers. m.mu is held.
func (m *Manager) takeListed(st *peerState, now time.Time) bool {
	return st.respListed.take(now, respListedRate, respListedBurst) && m.respAll.take(now, respAllRate, respAllBurst)
}
