// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// These tests are for what a review of the manager found once its timer
// fired only when something was due and its targets no longer followed
// every response.

// The manager's timer counts the time awake, and PSK ages count the time
// asleep as well: after a sleep the PSKs are past their end while the timer
// set before it has a minute or two to run. Nothing looked at the clock
// until then. The caller that sees the wake says so (KickAll); and without
// one, whatever shows a peer at work is a moment to look: the datapath
// seeing its handshake (Seen) or asking when a rotation is due
// (RotationDue). Here the real loop runs, on clocks whose wall time jumps
// eleven minutes, as a sleep of both nodes does to them.
func TestWakeIsNoticedWithoutTheTimer(t *testing.T) {
	needSleepClock(t)
	for _, told := range []string{"KickAll", "Seen", "RotationDue"} {
		t.Run(told, func(t *testing.T) {
			var slept atomic.Int64
			clock := func() time.Time { return afterSleep(time.Now(), time.Duration(slept.Load())) }
			a, sa, ka := manager(t, clock)
			b, sb, kb := manager(t, clock)
			a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}}})
			b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public(), Endpoints: []netip.AddrPort{ep(a)}}})
			agreed := func(more int) func() bool {
				return func() bool {
					pa, na := ka.last(sb.WG)
					pb, nb := kb.last(sa.WG)
					return na > more && nb > 0 && pa == pb && !a.FailedClosed(sb.WG)
				}
			}
			waitFor(t, agreed(0))
			time.Sleep(200 * time.Millisecond)
			_, installs := ka.last(sb.WG)
			ticks := a.ticks.Load()
			slept.Store(int64(11 * time.Minute)) // longer than a PSK lives
			wireguard.SimulateSleep(11 * time.Minute)

			// The timer knows nothing of it.
			time.Sleep(300 * time.Millisecond)
			if _, n := ka.last(sb.WG); n != installs || a.ticks.Load() != ticks {
				t.Fatal("the timer fired for a sleep: this test's clock is not doing what it is meant to")
			}
			switch told {
			case "KickAll":
				a.KickAll()
			case "Seen":
				a.Seen(sb.WG)
			case "RotationDue":
				if due := a.RotationDue(sb.WG); !due.Before(clock()) {
					t.Fatalf("after eleven minutes asleep the rotation is due in %v", due.Sub(clock()))
				}
			}
			// The PSK that ended is replaced with a random one, and then by
			// the one a new exchange brings.
			waitFor(t, agreed(installs+1))
		})
	}
}

// A verified response no longer set the retry backoff back (so that a relay
// passing responses and dropping confirmations couldn't keep the attempts
// coming; where they go is what findings #97 needed, and that is decided
// otherwise). The cost: after an outage the lower side's attempts are
// minutes apart; the path returns, its next exchange gets as far as the
// peer installing the PSK, and the Acks are lost. v0.5.7 tried again five
// seconds after the response. Without that the two ends held different
// PSKs until the peer's own late start, a rotation on, and with a v0.5.7
// peer, which never starts, for the rest of the backoff.
func TestHalfFinishedExchangeStartsTheBackoffOver(t *testing.T) {
	n := newNet(t, func(direct, _ netip.AddrPort) []netip.AddrPort { return []netip.AddrPort{direct} })
	n.establish()
	start := n.lo.now()
	at := func() time.Duration { return n.lo.now().Sub(start) }
	const outageFrom, outageTo, acksLostTo = 100 * time.Second, 440 * time.Second, 455 * time.Second
	n.hi.m.SetVia(func(to netip.AddrPort, frame []byte) bool { // hi's Acks are lost for 15 s after the outage
		if a := at(); a >= outageTo && a < acksLostTo && frameType(frame) == keyx.TypeAck {
			return true
		}
		n.mu.Lock()
		n.sent[1] = append(n.sent[1], wire{to, bytes.Clone(frame)})
		n.mu.Unlock()
		return true
	})
	n.direct = func(int) bool { a := at(); return a < outageFrom || a >= outageTo }
	for at() < acksLostTo {
		n.tick()
		n.pump()
		n.advance(time.Second)
	}
	pl, _ := n.lo.sink.last(n.hi.st.WG)
	ph, _ := n.hi.sink.last(n.lo.st.WG)
	if pl == ph {
		t.Fatal("the scenario did not leave the two ends on different PSKs")
	}
	// The path is whole from here on.
	if took, ok := n.run(10*time.Minute, n.agreed); !ok || took > 2*RetryEvery {
		t.Fatalf("the peer answered and installed, the path is whole, and the two ends hold different PSKs for another %v (agreed=%v)", took, ok)
	}
}

// The InitConf goes to every address the response came from, and every
// place went to whichever copy came first. A relay that carried the
// response and repeated it from three more addresses left none for the
// copy from the peer's own address: the exchange was the relay's to drop,
// as in findings #97. Addresses the peer isn't known at share two places
// now, and can't take the others. (Inject stands for any arrival.)
func TestCopiesFromElsewhereLeaveThePeersAddressesTheirPlace(t *testing.T) {
	c := newCrossing(t)
	var mu sync.Mutex
	var confTo []netip.AddrPort
	c.lo.SetVia(func(to netip.AddrPort, frame []byte) bool {
		if frameType(frame) == keyx.TypeConf {
			mu.Lock()
			confTo = append(confTo, to)
			mu.Unlock()
		}
		return c.qLo.via(to, frame)
	})
	c.hi.SetPeers([]Peer{{WG: c.sLo.WG, SPK: c.sLo.Public()}}) // hi doesn't initiate
	c.lo.SetPeers([]Peer{c.peerHi})
	waitFor(t, func() bool { return c.qLo.n() >= initFrags })
	resp := c.toHi(c.qLo.drain())
	if len(resp) == 0 || frameType(resp[0]) != respType() {
		t.Fatal("no response")
	}
	elsewhere := []string{"[fd73:7562:7370::2]:2", "198.51.100.9:1", "198.51.100.9:2", "198.51.100.9:3", "198.51.100.9:4"}
	for _, from := range elsewhere {
		for _, f := range resp { // the relay's copy first, then the same bytes from other sources
			inject(c.lo, f, netip.MustParseAddrPort(from))
		}
	}
	for _, f := range resp { // then the copy from the peer's own listed address
		inject(c.lo, f, c.aHi)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(confTo, c.aHi) {
		t.Fatalf("the response's copy from the peer's listed address %v drew no InitConf: it went to %v only", c.aHi, confTo)
	}
	// The first source, and of the other four no more than two.
	if len(confTo) > 1+maxUnlisted+1 {
		t.Fatalf("the InitConf went to %d addresses: %v", len(confTo), confTo)
	}
}

// The per-peer limit on what goes through a relay (findings #101) covered
// the responses and our own Inits, not the Acks. A peer that sent its Init
// directly (so the response went back directly) and then its InitConf
// through the relay nine times drew an Ack and eight more there, every
// second, each charged to this node's share of the relay.
func TestAcksThroughARelayAreLimited(t *testing.T) {
	t.Parallel()
	n := newNet(t, nil)
	n.establish()
	const seconds = 120
	acks := 0
	for range seconds {
		n.advance(time.Second)
		init, pend, err := n.lo.st.Initiate(n.hi.st.WG, n.hi.st.Public())
		if err != nil {
			t.Fatal(err)
		}
		n.lo.m.mu.Lock()
		key := n.lo.m.initKey(n.hi.st.WG)
		n.lo.m.mu.Unlock()
		for _, f := range frames(n.lo.m.sealInit(key, init)) {
			n.hi.arrive(f, n.lo.addr)
		}
		n.hi.m.mu.Lock()
		resp := n.hi.m.peers[n.lo.st.WG].lastResp
		n.hi.m.mu.Unlock()
		c, err := n.lo.st.Finish(pend, resp)
		if err != nil {
			t.Fatal(err)
		}
		for range 1 + maxReAcks {
			inject(n.hi.m, frames(c.Conf())[0], n.virt[0])
		}
		n.mu.Lock()
		for _, w := range n.sent[1] {
			if w.to == n.virt[0] && frameType(w.frame) == keyx.TypeAck {
				acks++
			}
		}
		n.sent[1] = nil
		n.mu.Unlock()
	}
	// First Acks and repeats each have a burst and one every relayEvery.
	if most := 2 * (relayAckBurst + seconds/int(relayEvery/time.Second) + 1); acks > most {
		t.Fatalf("%d Acks through the relay in %d s at one peer's prompting, want %d at most", acks, seconds, most)
	}
	if acks < relayAckBurst {
		t.Fatalf("only %d Acks through the relay: an honest pair needs one per rotation", acks)
	}
}

// A copy of the Init last taken from a peer counted as "another copy"
// however old it was, and where it came from was recorded as where the
// peer is. Sent again by anyone who had seen it, from any address, it
// became where the next rotation's first and only Init went. A copy is one
// only while the exchange it started can still complete, and no copy
// teaches an address the peer isn't known at.
func TestRecordedInitChangesNothing(t *testing.T) {
	n := newNet(t, nil)
	n.direct = func(int) bool { return false } // only the relay joins the two
	n.establish()
	n.advance(5 * time.Second)
	rec := sealedInit(t, n.hi.m, n.lo.st) // an Init of hi's, as someone on the relay's path sees it
	for _, f := range frames(rec) {
		inject(n.lo.m, f, n.virt[1])
	}
	n.pump()
	attacker := netip.MustParseAddrPort("203.0.113.66:4444")
	heard := func() (lastDirect, heard netip.AddrPort) {
		n.lo.m.mu.Lock()
		defer n.lo.m.mu.Unlock()
		st := n.lo.m.peers[n.hi.st.WG]
		return st.lastDirect, st.heard
	}
	toAttacker := func() int {
		n.mu.Lock()
		defer n.mu.Unlock()
		c := 0
		for _, w := range n.sent[0] {
			if w.to == attacker {
				c++
			}
		}
		return c
	}

	// While the exchange can still complete, the copy from an unknown
	// address is answered (the peer may be behind a NAT), within the
	// places such addresses get; but it is not where the peer is.
	for _, f := range frames(rec) {
		n.lo.arrive(f, attacker)
	}
	if toAttacker() == 0 {
		t.Fatal("a copy that came a moment after the Init, from another address, was not answered")
	}
	if _, h := heard(); h == attacker {
		t.Fatal("a copy from an address the peer isn't known at was taken for where the peer is")
	}
	n.pump()

	// A rotation on, the recorded Init's time still passes for recent
	// (within maxInitSkew), and lo's own exchange is in flight: its
	// rotation's Init has no answer yet. A copy of the peer's last Init then
	// drew lo's Init to wherever the copy came from. It is no copy any more.
	taken := n.lo.now()
	n.relay = func(int, byte) bool { return false }
	pending := func() bool {
		n.lo.m.mu.Lock()
		defer n.lo.m.mu.Unlock()
		return n.lo.m.peers[n.hi.st.WG].pending != nil
	}
	for el := 0; !pending(); el++ {
		if el > int(Rotate/time.Second)+10 {
			t.Fatal("no rotation started")
		}
		n.advance(time.Second)
		n.tick()
		n.pump()
	}
	if age := n.lo.now().Sub(taken); age < confirmTTL || age >= maxInitSkew {
		t.Fatalf("the recorded Init is %v old: this test needs it past %v and within %v", age, confirmTTL, maxInitSkew)
	}
	for _, f := range frames(rec) {
		n.lo.arrive(f, attacker)
	}
	if c := toAttacker(); c != 0 {
		t.Fatalf("an Init taken %v ago, sent again while an exchange of our own was in flight, drew %d frames to its sender", n.lo.now().Sub(taken), c)
	}
	n.relay = nil

	n.rotations(10*time.Minute, Rotate+2*RetryEvery) // the Init is ten minutes old by now
	alone := 0
	for el := time.Duration(0); el < 6*time.Minute; el += time.Second {
		if el%(30*time.Second) == 0 {
			for _, f := range frames(rec) {
				n.lo.arrive(f, attacker)
			}
		}
		n.tick()
		n.mu.Lock()
		there, others := 0, 0
		for _, w := range n.sent[0] {
			if w.to == attacker {
				there++
			} else if frameType(w.frame) == TypeInitAuth {
				others++
			}
		}
		n.mu.Unlock()
		if there > 0 && others == 0 {
			alone++
		}
		if there > 0 {
			t.Fatalf("%v after it was taken, a recorded Init sent again drew %d frames to its sender", 10*time.Minute+el, there)
		}
		n.pump()
		n.advance(time.Second)
	}
	if ld, _ := heard(); alone > 0 || ld == attacker {
		t.Fatalf("a ten-minute-old Init sent again from %v: lastDirect is %v, and %d rotations sent their first Init there and nowhere else", attacker, ld, alone)
	}
}

// SetOnFatal's function runs on its own goroutine and may close the
// manager; the owner's own Close can come at the same moment. Close looked
// at the channel and closed it in two steps, and two of them panicked.
func TestCloseFromTwoGoroutines(t *testing.T) {
	k, _ := wireguard.GeneratePrivateKey(nil)
	st, _ := keyx.GenerateStatic(k.Public())
	for round := range 2000 {
		m, err := newManager(st, netip.MustParseAddrPort("127.0.0.1:0"), func(wireguard.PublicKey, wireguard.PresharedKey, bool) {}, nil, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		panics := make(chan string, 2)
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					if r := recover(); r != nil {
						panics <- fmt.Sprint(r)
					}
				}()
				<-start
				m.Close()
			}()
		}
		close(start)
		wg.Wait()
		select {
		case p := <-panics:
			t.Fatalf("round %d: two Close calls at once: panic: %s", round, p)
		default:
		}
	}
}

// An owner that sets its OnFatal function after the socket began to fail
// is told all the same; it was not, because the failure had been marked as
// told with nobody there to tell.
func TestOnFatalSetAfterTheFailure(t *testing.T) {
	m, _, _ := manager(t)
	m.mu.Lock()
	m.fatalErr = errors.New("the socket is gone") // what the reader records after readFailuresFatal failed reads
	if m.tellFatal() != nil {
		t.Fatal("told with nobody to tell")
	}
	m.mu.Unlock()
	got := make(chan error, 2)
	m.SetOnFatal(func(err error) { got <- err })
	select {
	case err := <-got:
		if err == nil {
			t.Fatal("told with no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an OnFatal function set after the socket failed was never called")
	}
	m.SetOnFatal(func(err error) { got <- err })
	select {
	case <-got:
		t.Fatal("told twice")
	case <-time.After(100 * time.Millisecond):
	}
}

// The line about a peer's clock was not to repeat within the hour, since
// an old Init sent again by whoever recorded it draws it too. But every
// Init the peer really sent cleared the mark, so the recorded one drew the
// line again after each rotation: fifteen times in half an hour, about a
// peer whose clock is right. An Init no newer than one already taken says
// nothing of the peer's clock and draws no line at all.
func TestClockWarningIsNotDrawnByAReplay(t *testing.T) {
	var out logSink
	kr, _ := wireguard.GeneratePrivateKey(nil)
	sr, _ := keyx.GenerateStatic(kr.Public())
	base := time.Now()
	var mu sync.Mutex
	offset := time.Duration(0)
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return base.Add(offset) }
	step := func(d time.Duration) { mu.Lock(); offset += d; mu.Unlock() }
	r, err := newManager(sr, netip.MustParseAddrPort("127.0.0.1:0"), func(wireguard.PublicKey, wireguard.PresharedKey, bool) {},
		slog.New(slog.NewTextHandler(&out, nil)), now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	if err := r.SetIdentity(kr); err != nil {
		t.Fatal(err)
	}
	i, si, _ := manager(t, now) // the peer's clock is right
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public()}})
	deliver := func(msg []byte, from string) {
		for _, f := range frames(msg) {
			inject(r, f, netip.MustParseAddrPort(from))
		}
	}
	recorded := sealedInit(t, i, sr)
	deliver(recorded, "192.0.2.9:41821")
	step(5 * time.Minute)
	for range 15 { // half an hour of rotations; after each, the recorded Init comes again
		step(2 * time.Minute)
		deliver(sealedInit(t, i, sr), "192.0.2.9:41821")
		deliver(recorded, "203.0.113.50:9")
	}
	if n := out.count("more than 2 minutes apart"); n != 0 {
		t.Fatalf("%d warnings about the peer's clock in half an hour, for a peer whose clock is right", n)
	}
	// One Init an hour ahead, however often it comes, is one message: it
	// could be a recording, and draws no line either (R10-PQ-c). A peer
	// whose clock is really off sends Init after Init, each newer, and is
	// reported (TestClockSkewIsReported).
	step(time.Second)
	ahead := sealedInit(t, i, sr)
	step(-time.Hour) // as this node sees it, the peer is now an hour ahead
	for range 5 {
		deliver(ahead, "192.0.2.9:41821")
		deliver(sealedInit(t, i, sr), "192.0.2.9:41821")
		step(time.Minute)
	}
	if n := out.count("more than 2 minutes apart"); n != 0 {
		t.Fatalf("%d warnings drawn by one Init sent again and again", n)
	}
}

// An Init from the peer is often what makes an exchange of our own due: it
// starts the retry backoff over, and may be the first we hear of where the
// peer is. With a timer that fires the moment something is due, ours went
// out while the answer to the peer's was being made, and one of the two
// exchanges was thrown away. Ours waits while the peer's can complete.
func TestOwnExchangeWaitsForTheOneBeingAnswered(t *testing.T) {
	c := newCrossing(t)
	c.hi.SetPeers([]Peer{c.peerLo})
	waitFor(t, func() bool { return c.qHi.n() == initFrags })
	c.qHi.drain()             // hi's own Init is lost,
	c.advance(pendingTTL + 1) // given up, and its retry due
	c.hi.tick()
	c.qHi.drain()
	c.advance(RetryEvery + time.Second) // and the next one due too
	c.lo.SetPeers([]Peer{c.peerHi})
	waitFor(t, func() bool { return c.qLo.n() == initFrags })
	resp := c.toHi(c.qLo.drain()) // lo's Init arrives at hi
	time.Sleep(100 * time.Millisecond)
	resp = append(resp, c.qHi.drain()...)
	for _, f := range resp {
		if frameType(f) == TypeInitAuth {
			t.Fatal("an Init of its own went out while the node was answering the peer's")
		}
	}
	if len(resp) != respFrags || frameType(resp[0]) != respType() {
		t.Fatalf("%d frames in answer to an Init, want the response", len(resp))
	}
	ack := c.toHi(c.toLo(resp))
	c.toLo(ack)
	c.agree(t)
	// Not when the peer's exchanges don't complete: its next Init finds the
	// one before it still waiting for an InitConf, and ours goes.
	d := newCrossing(t)
	d.hi.SetPeers([]Peer{d.peerLo})
	waitFor(t, func() bool { return d.qHi.n() == initFrags })
	d.qHi.drain()
	d.lo.SetPeers([]Peer{d.peerHi})
	waitFor(t, func() bool { return d.qLo.n() == initFrags })
	d.toHi(d.qLo.drain()) // answered; the InitConf never comes
	d.advance(RetryEvery)
	d.lo.tick() // lo tries again
	waitFor(t, func() bool { return d.qLo.n() == initFrags })
	sent := d.toHi(d.qLo.drain())
	waitFor(t, func() bool {
		sent = append(sent, d.qHi.drain()...)
		return slices.ContainsFunc(sent, func(f []byte) bool { return frameType(f) == TypeInitAuth })
	})
}
