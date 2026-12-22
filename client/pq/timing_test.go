// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// simNode is one manager in a simulation: its own clock, and its frames
// captured instead of sent.
type simNode struct {
	m    *Manager
	st   *keyx.Static
	sink *sink
	q    *outq
	addr netip.AddrPort

	// The node's two clocks, as time.Now reads them: the monotonic one
	// counts the time awake, the wall clock the time asleep as well.
	mu    sync.Mutex
	base  time.Time
	awake time.Duration
	slept time.Duration
}

func (n *simNode) now() time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	return afterSleep(n.base.Add(n.awake), n.slept)
}

// sim is two managers that know each other. lo holds the lower WireGuard
// key: the designated initiator.
type sim struct {
	t      *testing.T
	lo, hi *simNode
	// lost: frames sent by lo (0) or hi (1) don't arrive.
	lost [2]bool
}

func newSim(t *testing.T) *sim {
	needSleepClock(t)
	base := time.Now()
	mk := func(addr string) *simNode {
		n := &simNode{base: base, q: &outq{}, addr: netip.MustParseAddrPort(addr)}
		n.m, n.st, n.sink = manager(t, n.now)
		// The simulation moves the clock and runs the timer pass itself.
		n.m.mu.Lock()
		n.m.manual = true
		n.m.mu.Unlock()
		n.m.SetVia(n.q.via)
		return n
	}
	a, b := mk("192.0.2.1:41821"), mk("192.0.2.2:41821")
	s := &sim{t: t, lo: a, hi: b}
	if bytes.Compare(a.st.WG[:], b.st.WG[:]) > 0 {
		s.lo, s.hi = b, a
	}
	s.lo.m.SetPeers([]Peer{{WG: s.hi.st.WG, SPK: s.hi.st.Public(), Endpoints: []netip.AddrPort{s.hi.addr}, RespTag: allTagged, Sealed: allSealed}})
	s.hi.m.SetPeers([]Peer{{WG: s.lo.st.WG, SPK: s.lo.st.Public(), Endpoints: []netip.AddrPort{s.lo.addr}, RespTag: allTagged, Sealed: allSealed}})
	return s
}

// arrive takes a frame as the socket would (not through a relay).
func (n *simNode) arrive(frame []byte, from netip.AddrPort) {
	msgs, how := n.m.receive(frame, from, false)
	for _, msg := range msgs {
		n.m.handleForm(msg, from, false, how)
	}
}

// pump delivers what each node sent until nothing is in flight.
func (s *sim) pump() {
	for range 50 {
		fl, fh := s.lo.q.drain(), s.hi.q.drain()
		if len(fl) == 0 && len(fh) == 0 {
			return
		}
		if !s.lost[0] {
			for _, f := range fl {
				s.hi.arrive(f, s.lo.addr)
			}
		}
		if !s.lost[1] {
			for _, f := range fh {
				s.lo.arrive(f, s.hi.addr)
			}
		}
	}
	s.t.Fatal("messages still in flight after 50 rounds")
}

// tick runs the timer pass of the given nodes (both if none is given), for
// each whose timer would have fired by now. A manager sleeps until
// something is due, on a timer that counts the time awake only, as the
// real one does: nothing wakes a node early because its wall clock moved.
func (s *sim) tick(nodes ...*simNode) {
	if len(nodes) == 0 {
		nodes = []*simNode{s.lo, s.hi}
	}
	for _, n := range nodes {
		if n.timerFired() {
			n.m.tick()
		}
	}
}

// timerFired reports whether the manager's timer, had the simulation not
// taken its place, would have fired by now.
func (n *simNode) timerFired() bool {
	n.m.mu.Lock()
	due := n.m.due
	n.m.mu.Unlock()
	// Sub is by the monotonic readings, which the simulated sleep leaves
	// alone.
	return !due.IsZero() && n.now().Sub(due) >= 0
}

func (s *sim) advance(d time.Duration) {
	for _, n := range []*simNode{s.lo, s.hi} {
		n.mu.Lock()
		n.awake += d
		n.mu.Unlock()
	}
}

// run lets d pass, second by second: timer pass, delivery, clocks. With a
// condition it stops as soon as that holds and returns how long it took.
func (s *sim) run(d time.Duration, cond func() bool, nodes ...*simNode) (time.Duration, bool) {
	for el := time.Duration(0); ; el += time.Second {
		s.tick(nodes...)
		s.pump()
		if cond != nil && cond() {
			return el, true
		}
		if el >= d {
			return d, cond == nil
		}
		s.advance(time.Second)
	}
}

// agreed: both ends hold the same PSK and neither has failed closed.
func (s *sim) agreed() bool {
	pl, nl := s.lo.sink.last(s.hi.st.WG)
	ph, nh := s.hi.sink.last(s.lo.st.WG)
	return nl > 0 && nh > 0 && pl == ph && !s.lo.m.Established(s.hi.st.WG).IsZero() && !s.hi.m.Established(s.lo.st.WG).IsZero() &&
		!s.lo.m.FailedClosed(s.hi.st.WG) && !s.hi.m.FailedClosed(s.lo.st.WG)
}

func (s *sim) establish() {
	s.t.Helper()
	if _, ok := s.run(30*time.Second, s.agreed); !ok {
		s.t.Fatal("no PSK established")
	}
}

// sleep puts n to sleep for d: its monotonic clock stands still and
// nothing reaches it or leaves it, while the other node goes on. When it
// wakes its wall clock has counted the sleep.
func (s *sim) sleep(n *simNode, d time.Duration) {
	other := s.hi
	if n == s.hi {
		other = s.lo
	}
	for el := time.Duration(0); el < d; el += time.Second {
		s.tick(other)
		other.q.drain()
		other.mu.Lock()
		other.awake += time.Second
		other.mu.Unlock()
	}
	n.q.drain()
	n.mu.Lock()
	n.slept += d
	n.mu.Unlock()
	wireguard.SimulateSleep(d)
}

// Findings P1: a node that slept longer than a PSK lives believed its PSKs
// as young as when the lid closed (Go's monotonic clock stops in a sleep),
// while its peer had failed closed and backed off. Recovery took up to two
// minutes when the sleeper is the designated side and up to five when the
// peer is. Ages count the sleep now. The manager's timer does not: it
// counts time awake, like the clock it replaced, so the manager looks at
// those ages when it is told to, and on its own only when the timer set
// before the sleep runs down.
//
//   - Told by the caller that saw the wake (KickAll): at once.
//   - Told that the peer is back (Seen, from the handshake the sleeper's
//     first packet starts): the peer that stayed awake starts over at once.
//   - Told nothing: within the time the timer had left, which is at most
//     the rotation time, where it used to be up to five minutes.
func TestWakeFromSleep(t *testing.T) {
	for _, sleeperIsLower := range []bool{true, false} {
		for _, slept := range []time.Duration{MaxPSKAge + time.Minute, 2 * time.Hour} {
			for _, told := range []string{"KickAll on the sleeper", "Seen on its peer", "nothing"} {
				s := newSim(t)
				s.establish()
				s.run(Rotate/2, nil) // a PSK half a rotation old on both
				laptop, server := s.lo, s.hi
				if !sleeperIsLower {
					laptop, server = s.hi, s.lo
				}
				s.sleep(laptop, slept)
				if !server.m.FailedClosed(laptop.st.WG) {
					t.Fatal("the node that stayed awake did not fail closed")
				}
				// On waking, the sleeper's monotonic clock says its PSK is
				// half a rotation old.
				if mono := laptop.now().Sub(laptop.m.Established(server.st.WG)); mono > Rotate {
					t.Fatalf("the simulated monotonic clock counted the sleep: %v", mono)
				}
				limit := 2 * RetryEvery
				switch told {
				case "KickAll on the sleeper":
					laptop.m.KickAll()
				case "Seen on its peer":
					server.m.Seen(laptop.st.WG)
				default:
					limit = Rotate + lateStart + 2*RetryEvery
				}
				took, ok := s.run(limit+time.Minute, s.agreed)
				if !ok || took > limit {
					t.Errorf("sleeper holds the lower key=%v, asleep %v, told %s: PSKs agree %v after waking (ok=%v), want within %v",
						sleeperIsLower, slept, told, took, ok, limit)
				}
			}
		}
	}
}

// A sleep shorter than a PSK's life needs nothing special: both ends still
// hold the PSK, and the rotation that came due is made on waking.
func TestShortSleepKeepsThePSK(t *testing.T) {
	s := newSim(t)
	s.establish()
	s.run(Rotate/2, nil)
	before, _ := s.lo.sink.last(s.hi.st.WG)
	// Past the rotation, and the PSK still younger than MaxPSKAge on waking.
	s.sleep(s.lo, MaxPSKAge-Rotate)
	if s.lo.m.FailedClosed(s.hi.st.WG) || s.hi.m.FailedClosed(s.lo.st.WG) {
		t.Fatal("failed closed after a sleep shorter than a PSK lives")
	}
	s.lo.m.KickAll() // the caller saw the wake
	took, ok := s.run(time.Minute, func() bool { p, _ := s.lo.sink.last(s.hi.st.WG); return s.agreed() && p != before })
	if !ok || took > 2*RetryEvery {
		t.Fatalf("the rotation that came due during the sleep took %v after waking (ok=%v)", took, ok)
	}
}

// lastAttempt is when n last started an exchange with peer.
func lastAttempt(n *simNode, peer wireguard.PublicKey) time.Time {
	n.m.mu.Lock()
	defer n.m.mu.Unlock()
	return n.m.peers[peer].lastAttempt
}

// backOff runs n alone against a silent peer until its retries are minutes
// apart, and stops a few seconds after one of them.
func (s *sim) backOff(n *simNode, peer wireguard.PublicKey) {
	s.t.Helper()
	s.run(40*time.Minute, nil, n)
	n.m.mu.Lock()
	tries := n.m.peers[peer].tries
	n.m.mu.Unlock()
	if retryWait(tries) != maxRetryEvery {
		s.t.Fatalf("not backed off after 40 minutes of silence (%d tries)", tries)
	}
	last := lastAttempt(n, peer)
	if _, ok := s.run(10*time.Minute, func() bool { return lastAttempt(n, peer) != last }, n); !ok {
		s.t.Fatal("no attempt in ten minutes")
	}
	last = lastAttempt(n, peer)
	s.advance(time.Second)
	s.run(20*time.Second, nil, n)
	if lastAttempt(n, peer) != last {
		s.t.Fatal("an attempt 20 s after the last one, while backed off")
	}
}

// Findings P1: nothing told a node whose retries had backed off to minutes
// that its peer was back. Kick (the caller knows the path changed) and
// Seen (the datapath saw the peer's handshake) start over.
func TestKickAndSeen(t *testing.T) {
	s := newSim(t)
	s.establish()
	peer := s.hi.st.WG
	attempted := func(since time.Time) func() bool {
		return func() bool { return lastAttempt(s.lo, peer) != since }
	}
	s.lost = [2]bool{true, true} // the peer goes silent
	s.backOff(s.lo, peer)
	if !s.lo.m.FailedClosed(peer) {
		t.Fatal("not failed closed")
	}

	// Seen: the next attempt follows at once (the last being more than
	// RetryEvery ago), and calling it over and over brings no more than
	// one attempt per RetryEvery.
	last := lastAttempt(s.lo, peer)
	s.lo.m.Seen(peer)
	if took, ok := s.run(time.Minute, attempted(last), s.lo); !ok || took > 0 {
		t.Fatalf("after Seen the next attempt took %v (ok=%v), want at once", took, ok)
	}
	n := 0
	last = lastAttempt(s.lo, peer)
	for range 60 {
		s.advance(time.Second)
		s.lo.m.Seen(peer)
		s.tick(s.lo)
		if l := lastAttempt(s.lo, peer); l != last {
			last = l
			n++
		}
	}
	if want := 60 / int(RetryEvery/time.Second); n > want {
		t.Fatalf("%d attempts in a minute of Seen calls, want %d at most (one per %v)", n, want, RetryEvery)
	}
	if n < 6 {
		t.Fatalf("only %d attempts in a minute of Seen calls: the backoff did not start over", n)
	}

	// Backed off again. KickAll makes the attempt at once.
	s.backOff(s.lo, peer)
	last = lastAttempt(s.lo, peer)
	s.lo.m.KickAll()
	if took, ok := s.run(time.Minute, attempted(last), s.lo); !ok || took > 0 {
		t.Fatalf("after KickAll the next attempt took %v (ok=%v), want at once", took, ok)
	}
	// Kicked right after an attempt, the next one still keeps a second's
	// distance; with the peer back, it completes.
	s.lost = [2]bool{}
	s.lo.m.Kick(peer)
	s.tick(s.lo)
	if lastAttempt(s.lo, peer) != s.lo.now() && s.agreed() {
		t.Fatal("two attempts in the same second")
	}
	if took, ok := s.run(time.Minute, s.agreed); !ok || took > 2*time.Second {
		t.Fatalf("after Kick, with the peer back, agreement took %v (ok=%v)", took, ok)
	}
	// A fresh PSK is left alone, kicked or not.
	last = lastAttempt(s.lo, peer)
	s.lo.m.KickAll()
	s.hi.m.KickAll()
	s.run(Rotate/2, nil)
	if lastAttempt(s.lo, peer) != last {
		t.Fatal("Kick started an exchange although the PSK is fresh")
	}
}

// Findings W1: the manager woke every second, peers or not. It sleeps
// until something is due: never with no peers, and not between rotations.
func TestNoIdleWakeups(t *testing.T) {
	idle, _, _ := manager(t)
	a, sa, ka := manager(t)
	b, sb, kb := manager(t)
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}}})
	b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public(), Endpoints: []netip.AddrPort{ep(a)}}})
	waitFor(t, func() bool {
		pa, na := ka.last(sb.WG)
		pb, nb := kb.last(sa.WG)
		return na > 0 && nb > 0 && pa == pb
	})
	time.Sleep(300 * time.Millisecond) // the exchange's last timers settle
	ta, tb := a.ticks.Load(), b.ticks.Load()
	time.Sleep(2500 * time.Millisecond)
	if n := idle.ticks.Load(); n != 0 {
		t.Errorf("a manager with no peers woke %d times", n)
	}
	if na, nb := a.ticks.Load()-ta, b.ticks.Load()-tb; na != 0 || nb != 0 {
		t.Errorf("two managers with a fresh PSK woke %d and %d times in 2.5 s; nothing is due until the rotation (%v)", na, nb, Rotate)
	}
}

// On a pair that rotates on time, nothing ever comes due for the side that
// answers: its timer pass never runs. What it keeps per finished exchange
// (to acknowledge a retransmitted InitConf) must not wait for that pass to
// be dropped.
func TestFinishedExchangesAreForgottenWithoutATimerPass(t *testing.T) {
	s := newSim(t)
	s.establish()
	for range int(20 * Rotate / time.Second) { // 20 rotations; only the designated side's timer runs
		s.advance(time.Second)
		s.tick(s.lo)
		s.pump()
	}
	if !s.agreed() {
		t.Fatal("the pair fell apart")
	}
	s.hi.m.mu.Lock()
	kept := len(s.hi.m.peers[s.lo.st.WG].acked)
	s.hi.m.mu.Unlock()
	if kept > 1 {
		t.Fatalf("the answering side still keeps %d finished exchanges after 20 rotations", kept)
	}
}

// What the timer is set for is what the timer pass acts on: right after a
// pass nothing that was due is left, so no wake is wasted or repeated.
func TestScheduleMatchesTick(t *testing.T) {
	s := newSim(t)
	due := func(n *simNode) string {
		n.m.mu.Lock()
		defer n.m.mu.Unlock()
		now := n.now()
		for _, st := range n.m.peers {
			switch d, ok := n.m.attemptIn(st, now); {
			case ok && d <= 0:
				return "an attempt"
			case !st.pskAt.IsZero() && n.m.since(now, st.pskAt) >= MaxPSKAge:
				return "the PSK's expiry"
			case st.pending != nil && n.m.since(now, st.pendingAt) >= pendingTTL:
				return "a pending exchange's end"
			case st.confirming != nil && n.m.since(now, st.confSent) >= confResend:
				return "an InitConf to send again"
			}
		}
		return ""
	}
	s.lost = [2]bool{true, false} // the designated side is never heard: retries, expiry, backoff
	for range 1500 {
		s.tick()
		for _, n := range []*simNode{s.lo, s.hi} {
			if what := due(n); what != "" {
				t.Fatalf("%s is still due right after the timer pass", what)
			}
		}
		s.pump()
		s.advance(time.Second)
	}
}

// Findings P11: a socket that keeps failing used to be read again at once,
// for ever. The reads back off, and the owner is told once.
func TestSocketFailureIsReported(t *testing.T) {
	m, _, _ := manager(t)
	var mu sync.Mutex
	var got []error
	m.SetOnFatal(func(err error) { mu.Lock(); got = append(got, err); mu.Unlock() })
	start := time.Now()
	m.conn.Close() // the socket dies under the manager, which was not closed
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(got) > 0 })
	if d := time.Since(start); d < 500*time.Millisecond {
		t.Fatalf("reported after %v: the reads did not back off", d)
	}
	time.Sleep(1500 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] == nil {
		t.Fatalf("the owner was told %d times, want once", len(got))
	}
}

// The owner told of a dead socket closes the manager, from the callback.
func TestOnFatalMayCloseTheManager(t *testing.T) {
	m, _, _ := manager(t)
	closed := make(chan struct{})
	m.SetOnFatal(func(error) {
		m.Close()
		close(closed)
	})
	m.conn.Close()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("closing the manager from OnFatal hangs")
	}
}
