// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"math"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// Punches go by the clock the nodes share, not by the system's: two nodes
// whose clocks are an hour apart find each other.
func TestPunchesGoByTheSharedClock(t *testing.T) {
	b, peer := newPunchNode(t), newRawPeer(t)
	b.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: {peer.addr}})
	b.paths.SetPeerInfo(map[Key]PeerInfo{peer.key: {Punch2: true}})
	mesh := func() time.Time { return time.Now().Add(-49 * time.Hour) }
	if peer.answer(b, peer.probe(b.key, mesh(), 1)) != nil {
		t.Fatal("a probe two days old was answered")
	}
	b.sock.SetDate(mesh)
	if peer.answer(b, peer.probe(b.key, mesh(), 2)) == nil {
		t.Fatal("a probe dated by the shared clock wasn't answered")
	}
	b.sock.Probe(peer.key, []netip.AddrPort{peer.addr})
	got := peer.recv()
	tag, ms, _, err := relayproto.ParsePunch2(got)
	if err != nil {
		t.Fatal(err)
	}
	if want := relayproto.PunchTag(peer.punchKey(b.key), relayproto.PunchEpochOf(mesh()), b.key); tag != want {
		t.Fatal("the tag is of another epoch than the shared clock's")
	}
	if d := mesh().Sub(time.UnixMilli(int64(ms))); d < 0 || d > 5*time.Second {
		t.Fatalf("dated %v before the shared clock", d)
	}
}

// So do the calls that a relay carries, both ways.
func TestCallsGoByTheSharedClock(t *testing.T) {
	a, b := newPunchNode(t), newPunchNode(t)
	a.paths.SetPeers(map[Key][]netip.AddrPort{b.key: nil})
	b.paths.SetPeers(map[Key][]netip.AddrPort{a.key: nil})
	a.relayed(b.key)
	b.relayed(a.key)
	for _, n := range []*punchNode{a, b} {
		n.sock.SetCallAddrs(func(bool) []netip.AddrPort { return []netip.AddrPort{n.addr} })
		n.sock.SetCallFilter(func(in []netip.AddrPort) []netip.AddrPort { return in })
	}
	mesh := func() time.Time { return time.Now().Add(-49 * time.Hour) }
	a.sock.SetDate(mesh)
	a.sock.Call(b.key)
	a.carry(t, b)
	if n := b.carry(t, a); n != 0 {
		t.Fatal("a call two days old was answered")
	}
	b.sock.SetDate(mesh)
	a.sock.Call(b.key)
	if n := a.carry(t, b); n != 1 {
		t.Fatalf("%d frames for a call", n)
	}
	waitFor(t, "the callee's probe to be answered", func() bool { return b.punchedTo(a.key) == a.addr })
}

// Time values at the ends of a uint64, and where a signed difference to the
// clock would wrap around to nothing, are not close to it.
func TestPunchTimesDoNotWrap(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	for _, at := range []uint64{0, 1, now, 1 << 62, 1<<63 - 1, 1 << 63, math.MaxUint64 - punchWindow, math.MaxUint64 - 1} {
		seen := map[Key]*relayproto.Replay{}
		for _, off := range []uint64{1 << 63, 1<<63 - 1, 1<<63 + 1, punchWindow + 1, math.MaxUint64 - punchWindow, 1 << 62, 3 << 62} {
			ms := at + off
			if far := max(ms, at)-min(ms, at) > punchWindow; !far {
				continue
			}
			if takeTime(seen, Key{1}, ms, at) {
				t.Errorf("at %d, a frame dated %d was taken", at, ms)
			}
		}
		if w := seen[Key{1}]; w != nil {
			t.Errorf("at %d, a frame that wasn't taken moved the window to %d", at, w.Last())
		}
	}
	b, peer := newPunchNode(t), newRawPeer(t)
	b.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: nil})
	at := time.Now()
	b.sock.SetDate(func() time.Time { return at })
	key := peer.punchKey(b.key)
	probe := func(ms uint64) []byte {
		return relayproto.Punch2(key, relayproto.PunchTag(key, relayproto.PunchEpochOf(at), peer.key), ms, [relayproto.TxIDLen]byte{1})
	}
	if peer.answer(b, probe(1<<63+uint64(at.UnixMilli()))) != nil {
		t.Error("a probe dated 2^63 ms from now was answered")
	}
	if peer.answer(b, probe(uint64(at.UnixMilli()))) == nil {
		t.Error("the peer's next probe wasn't")
	}
}

// Before 1970 (a board with no battery for its clock) there are tags all the
// same, and times.
func TestPunchesOfAClockThatStartsOver(t *testing.T) {
	for _, at := range []time.Time{time.Unix(0, 0), time.Unix(5, 0), time.Unix(-5, 0), time.Unix(math.MinInt64/2, 0)} {
		b, peer := newPunchNode(t), newRawPeer(t)
		b.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: nil})
		b.sock.SetDate(func() time.Time { return at })
		key := peer.punchKey(b.key)
		p := relayproto.Punch2(key, relayproto.PunchTag(key, relayproto.PunchEpochOf(at), peer.key), 60_000, [relayproto.TxIDLen]byte{1})
		if peer.answer(b, p) == nil {
			t.Errorf("at %v: not answered", at)
		}
		b.sock.mu.Lock()
		one := b.sock.nextMs(peer.key, at, 2)
		two := b.sock.nextMs(peer.key, at, 1)
		b.sock.mu.Unlock()
		if one > 10_000 || two != one+2 {
			t.Errorf("at %v: dated %d and then %d", at, one, two)
		}
	}
}

// A clock that was ahead and is right again: a little, and the times sent go
// on from the last; far, and they go by the clock at once.
func TestPunchTimesAfterTheClockIsSetBack(t *testing.T) {
	s, k, now := newPunchNode(t).sock, Key{1}, time.Now()
	next := func(at time.Time, n int) uint64 {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.nextMs(k, at, n)
	}
	ms := uint64(now.UnixMilli())
	if got := next(now.Add(time.Minute), 3); got != ms+60_000 {
		t.Fatalf("dated %d", got)
	}
	if got := next(now, 1); got != ms+60_003 {
		t.Fatalf("a minute back: %d, want %d", got, ms+60_003)
	}
	next(now.Add(time.Hour), 1)
	if got := next(now, 1); got != ms {
		t.Fatalf("an hour back: %d, want the clock's %d", got, ms)
	}
}

// The receiver's clock was ahead, and it took times from then. Once it is
// right the peer is heard again within two minutes, and nothing is taken a
// second time before the time it carries has come.
func TestPunchesAreTakenAfterThisNodesClockIsPutRight(t *testing.T) {
	seen, k := map[Key]*relayproto.Replay{}, Key{1}
	now := uint64(time.Now().UnixMilli())
	taken := map[uint64]bool{}
	take := func(ms, now uint64) bool {
		ok := takeTime(seen, k, ms, now)
		if ok && taken[ms] {
			t.Fatalf("%d taken twice", ms)
		}
		taken[ms] = taken[ms] || ok
		return ok
	}
	for i := range uint64(100) {
		take(now+i*1000, now) // some of them ahead
	}
	const hour = 3_600_000
	if !take(now+hour, now+hour) {
		t.Fatal("not taken with both clocks ahead")
	}
	var heard uint64
	for s := uint64(0); s < 300 && heard == 0; s++ {
		at := now + s*1000
		for ms := range taken {
			take(ms, at)
		}
		if take(at, at) {
			heard = s
		}
	}
	if heard == 0 || heard > uint64(relayproto.PunchWindow/time.Second)+1 {
		t.Fatalf("heard again after %d s", heard)
	}
	// Put right by a few seconds, it forgets nothing.
	k = Key{2}
	clear(taken)
	ahead := now + punchWindow - 100 // a peer almost two minutes ahead
	if !take(ahead, now) {
		t.Fatal("not taken from a peer that is ahead")
	}
	for _, back := range []uint64{1, 1000, 5000, 9000} {
		take(now-back, now-back)
		take(ahead, now-back)
		take(ahead, now)
	}
}

// SetDate may come while the socket is read.
func TestSetDateWhileReading(t *testing.T) {
	b, peer := newPunchNode(t), newRawPeer(t)
	b.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: nil})
	var asked atomic.Int64
	for i := range 20 {
		b.sock.SetDate(func() time.Time { asked.Add(1); return time.Now() })
		peer.udp.WriteToUDPAddrPort(peer.probe(b.key, time.Now(), byte(i)), b.addr)
	}
	waitFor(t, "the clock to be asked", func() bool { return asked.Load() > 0 })
}
