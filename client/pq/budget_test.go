// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Fragments from many sources that are no peer's (an IPv6 /48 has 65,536
// /64s) can't push a peer's half-built message out of reassembly: they
// evict only one another.
func TestFragFloodFromManySourcesKeepsPeers(t *testing.T) {
	peer := netip.MustParseAddrPort("[2001:db8:1::1]:5001")
	ft := fragTable{known: func(from netip.AddrPort, relayed bool) bool {
		return relayed || sourceOf(from, false) == sourceOf(peer, false)
	}}
	now := time.Unix(1e9, 0)
	msg := make([]byte, keyx.RespSize)
	msg[0] = keyx.TypeResp
	msg[100] = 7
	honest := framesAt(msg, largeFragPayload)
	last := len(honest) - 1
	for _, f := range honest[:last] {
		if m, _ := ft.add(f, peer, false, now); m != nil {
			t.Fatal("complete before its last fragment")
		}
	}
	// 1024 /64s, 8 one-byte non-first fragments from each.
	for s := 0; s < 1024; s++ {
		for i := 0; i < maxFragsPerSrc; i++ {
			a := netip.MustParseAddrPort(fmt.Sprintf("[2001:db8:ff:%x::1]:%d", s, 1000+i))
			f := []byte{'S', 'Q', 1}
			f = binary.BigEndian.AppendUint32(f, uint32(s<<8|i))
			f = append(f, 1, 2, 0)
			ft.add(f, a, false, now)
		}
	}
	if total, _ := ft.size(peer.Addr()); total > maxUnknownFrags+1 {
		t.Fatalf("%d messages in assembly", total)
	}
	m, _ := ft.add(honest[last], peer, false, now)
	if !bytes.Equal(m, msg) {
		t.Fatal("a peer's message was pushed out of assembly by sources that are no peer's")
	}
	// A source no peer is known at still gets its messages through when
	// nothing floods.
	other := netip.MustParseAddrPort("[2001:db8:2::1]:5001")
	for _, f := range honest[:last] {
		ft.add(f, other, false, now)
	}
	if m, _ := ft.add(honest[last], other, false, now); !bytes.Equal(m, msg) {
		t.Fatal("a message from an unlisted source was not put together")
	}
}

// The manager counts as known the addresses and ports its peers are listed
// at and relayed sources, and as near a peer any other port of such an
// address (an IPv6 /64).
func TestSourceKnown(t *testing.T) {
	i, _, _ := manager(t)
	r, sr, _ := manager(t)
	v6 := netip.MustParseAddrPort("[2001:db8:5::1]:41821")
	i.SetPeers([]Peer{{WG: sr.WG, SPK: sr.Public(), Endpoints: []netip.AddrPort{ep(r), v6}}})
	listed, otherPort := ep(r), netip.MustParseAddrPort("127.0.0.1:9")
	if !i.sourceKnown(listed, false) || !i.sourceKnown(v6, false) {
		t.Fatal("the peer's listed address is not known")
	}
	if i.sourceKnown(otherPort, false) || i.sourceKnown(netip.MustParseAddrPort("[2001:db8:5::1]:9"), false) {
		t.Fatal("another port of the peer's address counts as the peer's")
	}
	if !i.sourceNear(listed) || !i.sourceNear(otherPort) || !i.sourceNear(netip.MustParseAddrPort("[2001:db8:5::2]:9")) {
		t.Fatal("the peer's address is not near the peer")
	}
	stranger := netip.MustParseAddrPort("198.51.100.7:4444")
	if i.sourceKnown(stranger, false) || i.sourceNear(stranger) {
		t.Fatal("an unlisted address is known")
	}
	if !i.sourceKnown(netip.MustParseAddrPort("[fd73:7562:7370::5]:2"), true) {
		t.Fatal("a relayed source is not known")
	}
}

// The peer an Init went to (or anyone who saw the Init) knows its session
// id and can send responses with it from anywhere. Each costs two KEM
// decapsulations to refuse, so they are checked within a budget, per peer
// and per source; the peer's own response still gets through.
func TestForgedResponsesBudgeted(t *testing.T) {
	c := newCrossing(t)
	c.hi.SetPeers([]Peer{{WG: c.sLo.WG, SPK: c.sLo.Public()}}) // hi only answers
	c.lo.SetPeers([]Peer{c.peerHi})
	waitFor(t, func() bool { return c.qLo.n() == initFrags })
	init := c.qLo.drain()
	c.lo.mu.Lock()
	sid := c.lo.peers[c.sHi.WG].pending.SessionID
	c.lo.mu.Unlock()
	forged := forgedResp(sid)
	flood := func(from netip.AddrPort) {
		for i := 0; i < 2000; i++ {
			forged[100], forged[101] = byte(i), byte(i>>8)
			c.lo.handle(bytes.Clone(forged), from, false, false)
		}
	}
	// From an address the peer is not known at: a few, then nothing.
	flood(netip.MustParseAddrPort("198.51.100.7:4444"))
	if n := c.lo.respChecks.Load(); n == 0 || n > respOtherBurst {
		t.Fatalf("%d of 2000 forged responses from elsewhere were checked", n)
	}
	// From the peer's own address: its own budget, a few more.
	before := c.lo.respChecks.Load()
	flood(c.aHi)
	if n := c.lo.respChecks.Load() - before; n == 0 || n > respListedBurst {
		t.Fatalf("%d of 2000 forged responses from the peer's address were checked", n)
	}
	// The budget refills, and the exchange was never cancelled: the real
	// response completes it.
	c.advance(time.Second)
	conf := c.toLo(c.toHi(init))
	if len(conf) == 0 {
		t.Fatal("the real response drew no InitConf")
	}
	c.toLo(c.toHi(conf))
	c.agree(t)
	// Nothing is left under the exchange's id once it is over.
	c.lo.mu.Lock()
	c.lo.sweepSIDs()
	left := len(c.lo.sids)
	c.lo.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d session ids still indexed after the exchange", left)
	}
}

// InitConf and Ack find their exchange by its session id, not by a walk
// over every peer; the index forgets ids whose exchange is over.
func TestSessionIndex(t *testing.T) {
	m, _, _ := manager(t)
	var peers []Peer
	for i := 0; i < 50; i++ {
		k, _ := wireguard.GeneratePrivateKey(nil)
		s, _ := keyx.GenerateStatic(k.Public())
		peers = append(peers, Peer{WG: k.Public(), SPK: s.Public()})
	}
	m.SetPeers(peers)
	m.mu.Lock()
	defer m.mu.Unlock()
	a, b := m.peers[peers[3].WG], m.peers[peers[7].WG]
	sid := [8]byte{1, 2, 3}
	// Two peers under one id (one copied the other's): both are found.
	a.awaiting = map[[8]byte]*awaitConf{sid: {c: &keyx.Confirmed{}}}
	b.awaiting = map[[8]byte]*awaitConf{sid: {c: &keyx.Confirmed{}}}
	m.noteSID(sid, a)
	m.noteSID(sid, b)
	m.noteSID(sid, a)
	if got := m.bySID(sid); len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("found %d peers", len(got))
	}
	if m.bySID([8]byte{9}) != nil {
		t.Fatal("an unknown id found a peer")
	}
	delete(a.awaiting, sid)
	if got := m.bySID(sid); len(got) != 1 || got[0] != b {
		t.Fatal("a peer whose exchange ended is still found")
	}
	b.awaiting = nil
	m.sweepSIDs()
	if len(m.sids) != 0 {
		t.Fatal("an id no exchange is under is still indexed")
	}
}

// The reader's work goes to the worker in a lane per peer, served in turn:
// one peer's messages can't hold up another's, and a peer that sends more
// than the worker keeps up with loses only its own.
func TestWorkLanes(t *testing.T) {
	var q workQueue
	q.wake = make(chan struct{}, 1)
	var ran []string
	job := func(s string) func() { return func() { ran = append(ran, s) } }
	var a, b lane
	b.peer[0] = 1
	for i := 0; i < 10; i++ {
		q.add(a, job("a"))
	}
	q.add(b, job("b"))
	// (What a relay brings from a peer has places of its own.)
	q.add(lane{peer: a.peer, relayed: true}, job("a by relay"))
	for f, ok := q.next(); ok; f, ok = q.next() {
		f()
	}
	if got := fmt.Sprint(ran); got != "[a b a by relay a]" {
		t.Fatalf("ran %s", got)
	}
	if q.dropped.Load() != 8 {
		t.Fatalf("%d dropped", q.dropped.Load())
	}
}

// An Init dropped because its peer's lane of the worker queue was full
// does not count as taken: another copy of it, arriving once there is
// room, is answered instead of waiting for an answer that never comes
// (round-6 #186).
func TestInitDroppedFromFullLaneIsAnsweredLater(t *testing.T) {
	r, sr, _, _ := managerWithIdentity(t)
	i, si, _, _ := managerWithIdentity(t)
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public(), AuthInit: true}})
	sealed := sealedInit(t, i, sr)

	// Hold the worker in a job of the peer's, and fill the peer's lane.
	started, release := make(chan struct{}), make(chan struct{})
	r.work.add(lane{peer: si.WG}, func() { close(started); <-release })
	<-started
	for range maxLaneJobs {
		if !r.work.add(lane{peer: si.WG}, func() {}) {
			t.Fatal("the lane filled early")
		}
	}
	from := netip.MustParseAddrPort("192.0.2.5:5001")
	dropped := r.work.dropped.Load()
	r.dispatch(sealed, from, false, form{})
	if r.work.dropped.Load() != dropped+1 {
		t.Fatal("the Init was not dropped")
	}
	close(release)
	waitFor(t, func() bool {
		r.work.mu.Lock()
		defer r.work.mu.Unlock()
		return len(r.work.lanes[lane{peer: si.WG}]) == 0
	})

	r.dispatch(sealed, netip.MustParseAddrPort("198.51.100.5:5001"), false, form{})
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.peers[si.WG].lastResp != nil
	})
}

// An Init answered after a newer one was taken leaves the newer one's
// state alone: copies of the newer Init don't get the older one's
// response, and unopen can still undo the newer one if it is dropped
// (round-7 #201).
func TestOlderInitAnsweredLateLeavesNewerOnesState(t *testing.T) {
	var off atomic.Int64
	clock := func() time.Time { return time.Now().Add(time.Duration(off.Load())) }
	rk, _ := wireguard.GeneratePrivateKey(nil)
	ik, _ := wireguard.GeneratePrivateKey(nil)
	r, sr, _ := managerFor(t, rk, clock)
	i, si, _ := managerFor(t, ik, clock)
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public(), AuthInit: true}})
	from := netip.MustParseAddrPort("192.0.2.5:5001")

	initA := sealedInit(t, i, sr)
	oA, ok := r.openInit(initA, from, false, nil)
	if !ok || oA.dup {
		t.Fatal("Init A was not taken")
	}
	off.Add(int64(2 * minInitInterval))
	initB := sealedInit(t, i, sr)
	oB, ok := r.openInit(initB, from, false, nil)
	if !ok || oB.dup {
		t.Fatal("Init B was not taken")
	}
	// A's answer is made only now, while B waits to be (or was dropped).
	r.handleInit(oA, from, false, form{})
	r.mu.Lock()
	st := r.peers[si.WG]
	gotResp := st.lastResp != nil
	r.mu.Unlock()
	if gotResp {
		t.Fatal("Init A's response was kept as the one for copies of Init B")
	}
	// B was dropped after all: it is put back, so a copy of it is taken
	// as a fresh Init and answered, not left waiting as a copy.
	r.unopen(oB)
	o, ok := r.openInit(initB, from, false, nil)
	if !ok || o.dup {
		t.Fatalf("a copy of the dropped Init B was not taken afresh (ok %v, dup %v)", ok, o.dup)
	}
}

// However many peers are being forged at once, the responses checked from
// their listed addresses stay within one budget across all of them.
func TestForgedResponsesGlobalCap(t *testing.T) {
	m := &Manager{}
	now := time.Unix(1000, 0)
	checked := 0
	for p := 0; p < 1000; p++ {
		st := &peerState{}
		for i := 0; i < respListedBurst; i++ {
			if m.takeListed(st, now) {
				checked++
			}
		}
	}
	if checked > respAllBurst {
		t.Fatalf("%d responses checked at once across 1000 peers, cap %d", checked, respAllBurst)
	}
}
