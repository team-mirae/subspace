// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// junkInit is an "authenticated" Init nobody sent: the right size, the
// current time, a MAC of nothing.
func junkInit(now time.Time, n int) []byte {
	msg := make([]byte, initAuthExtra+keyx.InitSize)
	msg[0] = TypeInitAuth
	binary.BigEndian.PutUint64(msg[1:9], uint64(now.UnixNano()))
	binary.BigEndian.PutUint32(msg[9:], uint32(n))
	msg[initAuthExtra] = keyx.TypeInit
	return msg
}

// Findings #45: to find who sent an Init the responder tries a MAC per
// peer. That scan had no budget, so junk Inits could keep the reader busy
// until every PSK expired. An Init from an address a peer is expected at is
// tried against that peer first and needs no scan; scans, for Inits from
// anywhere else, are limited per source and in all.
func TestTrialMACBudget(t *testing.T) {
	r, sr, _ := manager(t)
	i, si, _ := manager(t)
	home := netip.MustParseAddrPort("198.51.100.7:41821") // where the map says i is
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public(), Endpoints: []netip.AddrPort{home}}})
	now := time.Now()
	accepted := func() int64 {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.peers[si.WG].lastTS
	}

	// One host floods: it gets its own few scans and no more.
	flooder := netip.MustParseAddrPort("203.0.113.5:999")
	for n := 0; n < 500; n++ {
		r.handle(junkInit(now, n), netip.AddrPortFrom(flooder.Addr(), uint16(1000+n)), false, false)
	}
	if r.trials.allow(flooder.Addr(), now) {
		t.Fatal("a source that sent 500 junk Inits still has scans left")
	}
	// It used up only its own: an Init of the peer's from an address
	// nobody listed (a new NAT mapping) is still found.
	sealed := sealedInit(t, i, sr)
	r.handle(sealed, netip.MustParseAddrPort("192.0.2.200:5555"), false, false)
	first := accepted()
	if first == 0 {
		t.Fatal("one flooding host kept a real Init from an unlisted address from being found")
	}

	// A flood from forged addresses, each new: the budget for all sources
	// runs out, and unlisted addresses wait.
	for n := 0; n < 4*trialTotalBurst; n++ {
		r.handle(junkInit(now, n), netip.AddrPortFrom(netip.AddrFrom4([4]byte{100, 64, byte(n >> 8), byte(n)}), 4000), false, false)
	}
	if r.trials.allow(netip.MustParseAddr("192.0.2.201"), now) {
		t.Fatal("scans left after a flood from forged sources: nothing bounds the work")
	}
	// The peer at its listed address needs no scan, so it is not held up.
	time.Sleep(time.Second + 100*time.Millisecond) // one Init per peer per second
	r.handle(sealedInit(t, i, sr), home, false, false)
	if accepted() == first {
		t.Fatal("a flood of junk Inits kept a peer at its listed address from being answered")
	}
	// Nor is a relayed peer: its address is its own, and the flood can't
	// take it.
	virt := netip.MustParseAddrPort("[fd73:7562:7370::9]:2")
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public(), Endpoints: []netip.AddrPort{virt}}})
	time.Sleep(time.Second + 100*time.Millisecond)
	before := accepted()
	r.handle(sealedInit(t, i, sr), virt, true, false)
	if accepted() == before {
		t.Fatal("a flood of junk Inits kept a relayed peer from being answered")
	}
}

// The budget's table of sources stays bounded, and quiet sources are
// forgotten to make room.
func TestTrialBudgetTable(t *testing.T) {
	var b trialBudget
	now := time.Now()
	for n := 0; n < 3*maxTrialSources; n++ {
		b.allow(netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)}), now)
	}
	if len(b.sources) > maxTrialSources {
		t.Fatalf("%d sources remembered", len(b.sources))
	}
	later := now.Add(time.Minute)
	if !b.allow(netip.MustParseAddr("192.0.2.1"), later) {
		t.Fatal("a new source is refused although every other one has been quiet for a minute")
	}
	if len(b.sources) > 2 {
		t.Fatalf("quiet sources were not forgotten: %d left", len(b.sources))
	}
	var one bucket
	n := 0
	for range 100 {
		if one.take(now, trialsPerSource, trialBurst) {
			n++
		}
	}
	if n != trialBurst {
		t.Fatalf("a burst of %d passed, want %d", n, trialBurst)
	}
	if !one.take(now.Add(time.Second/trialsPerSource+time.Millisecond), trialsPerSource, trialBurst) {
		t.Fatal("no token after the refill time")
	}
}

// logSink collects log lines.
type logSink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logSink) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logSink) count(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.buf.String(), sub)
}

// Findings #126: a peer whose clock is more than two minutes off gets no
// PSK, and nothing said why. One line per peer says it now.
func TestClockSkewIsReported(t *testing.T) {
	var out logSink
	kr, _ := wireguard.GeneratePrivateKey(nil)
	sr, _ := keyx.GenerateStatic(kr.Public())
	base := time.Now()
	var mu sync.Mutex
	offset := time.Duration(0)
	rnow := func() time.Time { mu.Lock(); defer mu.Unlock(); return base.Add(offset) }
	r, err := newManager(sr, netip.MustParseAddrPort("127.0.0.1:0"), func(wireguard.PublicKey, wireguard.PresharedKey, bool) {},
		slog.New(slog.NewTextHandler(&out, nil)), rnow)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	if err := r.SetIdentity(kr); err != nil {
		t.Fatal(err)
	}
	// i's clock is two hours behind r's: too far for a first Init
	// (firstContactSkew), so it is refused and the skew said.
	i, si, _ := manager(t, func() time.Time { return rnow().Add(-2 * time.Hour) })
	from := netip.MustParseAddrPort("192.0.2.9:41821")
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public(), Endpoints: []netip.AddrPort{from}}})
	const line = "more than 2 minutes apart"
	for range 3 { // each a second after the one before, as the peer's retries are
		r.handle(sealedInit(t, i, sr), from, false, false)
		mu.Lock()
		offset += time.Second
		mu.Unlock()
	}
	if n := out.count(line); n != 1 {
		t.Fatalf("%d lines about the peer's clock after three refused Inits, want 1:\n%s", n, out.buf.String())
	}
	if !strings.Contains(out.buf.String(), "2h0m0s behind") || !strings.Contains(out.buf.String(), si.WG.String()) {
		t.Fatalf("the line doesn't name the peer and the difference:\n%s", out.buf.String())
	}
	r.mu.Lock()
	awaiting := len(r.peers[si.WG].awaiting)
	r.mu.Unlock()
	if awaiting != 0 {
		t.Fatal("an Init with a time far from ours was answered")
	}
	// Junk with a far-off time is nobody's: no line.
	old := junkInit(base.Add(-time.Hour), 1)
	r.handle(old, from, false, false)
	if n := out.count(line); n != 1 {
		t.Fatalf("junk with an old time was reported as a peer's clock (%d lines)", n)
	}
	// It is said again after an hour, not before.
	mu.Lock()
	offset = skewLogEvery + time.Minute
	mu.Unlock()
	r.handle(sealedInit(t, i, sr), from, false, false)
	r.handle(sealedInit(t, i, sr), from, false, false)
	if n := out.count(line); n != 2 {
		t.Fatalf("%d lines after an hour, want 2", n)
	}
}

// Findings #126: the timer wipes a pending exchange while a reader checks
// a response against it. Run with -race: this reported the wipe.
func TestPendingWipedWhileChecked(t *testing.T) {
	clock := time.Now()
	var cmu sync.Mutex
	now := func() time.Time { cmu.Lock(); defer cmu.Unlock(); return clock }
	step := func(d time.Duration) { cmu.Lock(); clock = clock.Add(d); cmu.Unlock() }
	a, _, _ := manager(t, now)
	pk, _ := wireguard.GeneratePrivateKey(nil)
	peer, _ := keyx.GenerateStatic(pk.Public())
	nowhere := netip.MustParseAddrPort("127.0.0.1:9")
	a.SetPeers([]Peer{{WG: peer.WG, SPK: peer.Public(), Endpoints: []netip.AddrPort{nowhere}}})
	a.tick()
	a.mu.Lock()
	pend := a.peers[peer.WG].pending
	a.mu.Unlock()
	if pend == nil {
		t.Fatal("no pending exchange")
	}
	forged := forgedResp(pend.SessionID) // the right session id (it travels in clear), junk otherwise
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				a.handle(forged, nowhere, false, false)
			}
		}
	}()
	time.Sleep(20 * time.Millisecond)
	step(pendingTTL + time.Second) // the timer now wipes the pending the reader is using
	a.tick()
	time.Sleep(20 * time.Millisecond)
	close(stop)
	wg.Wait()
}

// exchangeTo runs i's Init through r and returns r's view of the exchange
// awaiting its InitConf, and the InitConf i would send.
func exchangeTo(t *testing.T, i *Manager, si *keyx.Static, r *Manager, sr *keyx.Static, from netip.AddrPort) (sid [8]byte, conf []byte) {
	t.Helper()
	init, pend, err := si.Initiate(sr.WG, sr.Public())
	if err != nil {
		t.Fatal(err)
	}
	i.mu.Lock()
	key := i.initKey(sr.WG)
	i.mu.Unlock()
	r.handle(i.sealInit(key, init), from, false, false)
	r.mu.Lock()
	a := r.peers[si.WG].awaiting[pend.SessionID]
	resp := r.peers[si.WG].lastResp
	r.mu.Unlock()
	if a == nil || resp == nil {
		t.Fatal("the Init was not answered")
	}
	c, err := si.Finish(pend, resp)
	if err != nil {
		t.Fatal(err)
	}
	return pend.SessionID, c.Conf()
}

// Findings #78: session ids travel in clear. A second peer that used one it
// saw made the first peer's InitConf miss whenever the responder happened
// to look at the wrong peer first. Every peer waiting on the id is tried.
func TestInitConfFindsItsPeerAmongSameSessionIDs(t *testing.T) {
	for round := 0; round < 20; round++ { // map order decided it: about half failed
		r, sr, kr := manager(t)
		a, sa, _ := manager(t)
		var peers []Peer
		peers = append(peers, Peer{WG: sa.WG, SPK: sa.Public()})
		var others []*keyx.Static
		for range 6 {
			_, s, _ := manager(t)
			others = append(others, s)
			peers = append(peers, Peer{WG: s.WG, SPK: s.Public()})
		}
		r.SetPeers(peers)
		from := netip.MustParseAddrPort("192.0.2.1:41821")
		sid, conf := exchangeTo(t, a, sa, r, sr, from)
		// The other peers each have an exchange awaiting confirmation
		// under the same session id (as if each had sent an Init with it).
		r.mu.Lock()
		for _, s := range others {
			c := &keyx.Confirmed{SessionID: sid, Peer: s.WG}
			r.peers[s.WG].awaiting = map[[8]byte]*awaitConf{sid: {c: c, at: time.Now()}}
		}
		r.mu.Unlock()
		r.handle(conf, from, false, false)
		if _, n := kr.last(sa.WG); n != 1 {
			t.Fatalf("round %d: the InitConf missed its peer among others holding the same session id", round)
		}
		for _, s := range others {
			if _, n := kr.last(s.WG); n != 0 {
				t.Fatal("an InitConf installed a PSK for a peer it was not for")
			}
		}
		r.Close()
		a.Close()
	}
}

// Findings #79: answers to retransmissions went to any source address, any
// number of times. An Ack is sent again only for the InitConf that was
// accepted, a bounded number of times; another copy of an Init is answered
// once per source.
func TestRetransmissionAnswersAreBounded(t *testing.T) {
	r, sr, kr := manager(t)
	i, si, _ := manager(t)
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public()}})
	q := &outq{}
	r.SetVia(func(to netip.AddrPort, frame []byte) bool { return q.via(to, frame) })
	sent := func() int { n := q.n(); q.drain(); return n }
	from := netip.MustParseAddrPort("192.0.2.1:41821")
	elsewhere := netip.MustParseAddrPort("203.0.113.77:53")

	init, pend, _ := si.Initiate(sr.WG, sr.Public())
	i.mu.Lock()
	key := i.initKey(sr.WG)
	i.mu.Unlock()
	sealed := i.sealInit(key, init)
	respFrames := fragCount(keyx.RespSize, fragPayload)
	r.handle(sealed, from, false, false)
	if n := sent(); n != respFrames {
		t.Fatalf("the Init was answered with %d frames, want %d", n, respFrames)
	}
	// The same Init again from the same source: not answered again.
	r.handle(sealed, from, false, false)
	r.handle(sealed, from, false, false)
	if n := sent(); n != 0 {
		t.Fatalf("a second copy from the same source drew %d frames", n)
	}
	// A copy that came by another path is answered there, once.
	r.handle(sealed, elsewhere, false, false)
	if n := sent(); n != respFrames {
		t.Fatalf("a copy from another path drew %d frames, want %d", n, respFrames)
	}
	r.handle(sealed, elsewhere, false, false)
	if n := sent(); n != 0 {
		t.Fatal("the second copy from the other path was answered again")
	}
	// No more than a few paths in all.
	for n := 0; n < 3*maxCopies; n++ {
		r.handle(sealed, netip.AddrPortFrom(elsewhere.Addr(), uint16(2000+n)), false, false)
	}
	if n := sent(); n > (maxCopies-2)*respFrames {
		t.Fatalf("copies from %d sources drew %d frames", 3*maxCopies, n)
	}

	// Finish the exchange.
	r.mu.Lock()
	resp := r.peers[si.WG].lastResp
	r.mu.Unlock()
	c, err := si.Finish(pend, resp)
	if err != nil {
		t.Fatal(err)
	}
	conf := c.Conf()
	r.handle(conf, from, false, false)
	if n := sent(); n != 1 {
		t.Fatalf("the InitConf drew %d frames, want the Ack", n)
	}
	if _, n := kr.last(si.WG); n != 1 {
		t.Fatal("no PSK installed")
	}
	// Something with the session id but not the InitConf: no Ack, wherever
	// it claims to come from.
	forged := bytes.Clone(conf)
	forged[len(forged)-1] ^= 1
	r.handle(forged, elsewhere, false, false)
	if n := sent(); n != 0 {
		t.Fatal("an Ack was sent for an InitConf that doesn't verify")
	}
	// The real one, retransmitted because the Ack was lost: acked again,
	// but not for ever.
	acks := 0
	for range 3 * maxReAcks {
		r.handle(conf, from, false, false)
		acks += sent()
	}
	if acks != maxReAcks {
		t.Fatalf("%d Acks for %d retransmissions, want %d", acks, 3*maxReAcks, maxReAcks)
	}
	if _, n := kr.last(si.WG); n != 1 {
		t.Fatal("a retransmitted InitConf installed again")
	}
}

// R10-PQ-b: once a peer's clock that was ahead is put right, the Init it
// sent while ahead no longer sets the replay floor, so its new Inits are
// taken. The ones sent while it was ahead must stay replays.
func TestAheadInitsStayReplaysAfterCorrection(t *testing.T) {
	base := time.Now()
	var mu sync.Mutex
	elapsed, ahead := time.Duration(0), time.Duration(0)
	rnow := func() time.Time { mu.Lock(); defer mu.Unlock(); return base.Add(elapsed) }
	inow := func() time.Time { mu.Lock(); defer mu.Unlock(); return base.Add(elapsed + ahead) }
	set := func(e, a time.Duration) { mu.Lock(); elapsed, ahead = e, a; mu.Unlock() }
	r, sr, _ := manager(t, rnow)
	i, si, _ := manager(t, inow)
	from := netip.MustParseAddrPort("192.0.2.9:41821")
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public(), Endpoints: []netip.AddrPort{from}}})
	take := func(msg []byte) bool {
		_, ok := r.openInit(msg, from, false, nil)
		return ok
	}
	if !take(sealedInit(t, i, sr)) {
		t.Fatal("first Init with agreeing clocks refused")
	}
	set(5*time.Second, 10*time.Minute)
	wrong := sealedInit(t, i, sr)
	if !take(wrong) {
		t.Fatal("a newer Init from a peer already taken was refused for skew")
	}
	set(10*time.Second, 0)
	if !take(sealedInit(t, i, sr)) {
		t.Fatal("a rightly dated Init after the correction was refused")
	}
	set(15*time.Second, 0)
	if take(wrong) {
		t.Fatal("the Init sent while the clock was ahead was taken again after the correction")
	}
	if !take(sealedInit(t, i, sr)) {
		t.Fatal("a fresh Init was refused after the replay")
	}
}

// The initiator has one exchange in flight. A responder that answered two
// of its Inits kept the older one awaiting after the newer one completed,
// so an InitConf of the older one held back by someone on the path and
// sent later installed the older PSK over the one both ends agreed on.
// A valid InitConf ends the peer's other exchanges.
func TestHeldBackInitConfOfAnOlderExchange(t *testing.T) {
	var mu sync.Mutex
	clk := time.Now()
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clk }
	step := func(d time.Duration) { mu.Lock(); clk = clk.Add(d); mu.Unlock() }
	r, sr, kr := manager(t, now)
	i, si, _ := manager(t, now)
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public()}})
	from := netip.MustParseAddrPort("192.0.2.10:4000")

	_, confX := exchangeTo(t, i, si, r, sr, from) // its InitConf is held back
	step(1100 * time.Millisecond)
	_, confY := exchangeTo(t, i, si, r, sr, from)
	r.handle(confY, from, false, false)
	pskY, n := kr.last(si.WG)
	if n != 1 {
		t.Fatal("the newer exchange did not install")
	}
	r.mu.Lock()
	left := len(r.peers[si.WG].awaiting)
	r.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d exchanges still await an InitConf after the peer confirmed a newer one", left)
	}
	step(2 * time.Second)
	r.handle(confX, from, false, false)
	if psk, n := kr.last(si.WG); psk != pskY || n != 1 {
		t.Fatalf("a held-back InitConf of an older exchange installed its PSK (installs: %d)", n)
	}
}

// The held-back InitConf sent before the newer exchange's own gets here:
// taken, it installed the older PSK, and (once a valid InitConf ended the
// peer's other exchanges) ended the one the initiator was confirming, so
// the two ends differed until the next exchange. Only the newest exchange
// answered is confirmed; the older InitConf ends its own and nothing else.
func TestHeldBackInitConfAheadOfTheNewerOne(t *testing.T) {
	var mu sync.Mutex
	clk := time.Now()
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clk }
	step := func(d time.Duration) { mu.Lock(); clk = clk.Add(d); mu.Unlock() }
	r, sr, kr := manager(t, now)
	i, si, _ := manager(t, now)
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public()}})
	from := netip.MustParseAddrPort("192.0.2.10:4000")

	sidX, confX := exchangeTo(t, i, si, r, sr, from) // its InitConf is held back
	step(1100 * time.Millisecond)
	sidY, confY := exchangeTo(t, i, si, r, sr, from)
	r.handle(confX, from, false, false)
	if _, n := kr.last(si.WG); n != 0 {
		t.Fatalf("an InitConf of an exchange older than the newest answered installed its PSK (installs: %d)", n)
	}
	r.mu.Lock()
	_, x := r.peers[si.WG].awaiting[sidX]
	_, y := r.peers[si.WG].awaiting[sidY]
	r.mu.Unlock()
	if x || !y {
		t.Fatalf("after the older InitConf: older exchange awaiting %v (want false), newer %v (want true)", x, y)
	}
	r.handle(confY, from, false, false)
	if _, n := kr.last(si.WG); n != 1 {
		t.Fatalf("the exchange the initiator is confirming did not install (installs: %d)", n)
	}
	r.handle(confX, from, false, false)
	if _, n := kr.last(si.WG); n != 1 {
		t.Fatalf("the older InitConf installed after all (installs: %d)", n)
	}
}

// An exchange that is not finished in time is over on both ends, whether or
// not the timer has had its turn: it doesn't run while the system sleeps. An
// InitConf or an Ack held back until the node it is for woke up used to
// install a PSK agreed before the sleep, as if it were new, which the other
// end had long given up.
func TestHeldBackConfirmationAfterASleep(t *testing.T) {
	for _, typ := range []byte{keyx.TypeConf, keyx.TypeAck} {
		for _, timerFirst := range []bool{false, true} {
			s := newSim(t)
			sleeper, other := s.hi, s.lo // an InitConf goes to the higher side
			if typ == keyx.TypeAck {
				sleeper, other = s.lo, s.hi
			}
			// The pair's first exchange, but for the message that ends it.
			// (The first: the sleep is logged at the real time, which the
			// simulated clocks must not have run ahead of; Elapsed.)
			var held []byte
			s.tick(s.lo)
			for range 6 {
				for _, x := range [][2]*simNode{{s.lo, s.hi}, {s.hi, s.lo}} {
					for _, f := range x[0].q.drain() {
						if x[1] == sleeper && frameType(f) == typ {
							held = f
							continue
						}
						x[1].arrive(f, x[0].addr)
					}
				}
			}
			if held == nil {
				t.Fatalf("no message of type %#x in the exchange", typ)
			}
			s.sleep(sleeper, 2*time.Hour)
			if timerFirst {
				sleeper.m.tick()
			}
			sleeper.arrive(held, other.addr)
			if _, n := sleeper.sink.last(other.st.WG); n != 0 {
				t.Errorf("type %#x, the timer pass first %v: a PSK agreed two hours ago was installed", typ, timerFirst)
			}
			sleeper.m.KickAll()
			if took, ok := s.run(time.Minute, s.agreed); !ok || took > RetryEvery {
				t.Errorf("type %#x, the timer pass first %v: the pair agreed %v after the sleep (%v)", typ, timerFirst, took, ok)
			}
		}
	}
}

// A node that has started over takes the first Inits it sees that are not
// too old, so old ones sent again get through one a second. They don't keep
// the peer waiting: an Init dated now is taken in the same second. Still at
// most two in one second, whatever their dates.
func TestRecordedInitsDoNotHoldUpTheNextOne(t *testing.T) {
	start := time.Now()
	var elapsed, off time.Duration
	r, sr, _ := manager(t, func() time.Time { return start.Add(elapsed) })
	i, si, _ := manager(t, func() time.Time { return start.Add(elapsed + off) })
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public()}})
	r.manual, i.manual = true, true
	from := netip.MustParseAddrPort("192.0.2.9:41821")
	take := func(dated time.Duration) bool {
		off = dated
		_, ok := r.openInit(sealedInit(t, i, sr), from, false, nil)
		return ok
	}
	for _, x := range []struct {
		at, dated time.Duration
		want      bool
		what      string
	}{
		{0, -50 * time.Minute, true, "an Init from before, first after a start"},
		{300 * time.Millisecond, -45 * time.Minute, false, "another in the same second"},
		{400 * time.Millisecond, 0, true, "one dated now in that second"},
		{500 * time.Millisecond, 0, false, "a second one dated now"},
		{600 * time.Millisecond, 3 * time.Minute, false, "one dated ahead"},
		{1500 * time.Millisecond, 3 * time.Minute, true, "one dated ahead, a second later"},
		{1600 * time.Millisecond, 0, true, "one dated now after it"},
		{1700 * time.Millisecond, 0, false, "a second one dated now after it"},
		{1800 * time.Millisecond, 4 * time.Minute, false, "one more dated ahead"},
		{2700 * time.Millisecond, 0, true, "one dated now, a second later"},
	} {
		elapsed = x.at
		if got := take(x.dated); got != x.want {
			t.Errorf("at %v, %s: taken %v, want %v", x.at, x.what, got, x.want)
		}
	}
}

// Round 11: a copy of the peer's genuine InitConf, sent first from an
// address of the sender's choosing, completed the exchange there, and the
// next rotation's one Init went to that address: five seconds lost each
// rotation, and a 3.5 kB datagram to whoever was named. A rotation goes to
// the last address alone only when the map lists the peer there or its
// WireGuard packets come from there; otherwise to every path.
func TestRotationGoesAloneOnlyToAVouchedAddress(t *testing.T) {
	var mu sync.Mutex
	clk := time.Now()
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clk }
	r, sr, _ := manager(t, now)
	i, si, _ := manager(t, now)
	genuine := netip.MustParseAddrPort("192.0.2.10:4000")
	spoofed := netip.MustParseAddrPort("203.0.113.66:9999")
	listed := netip.MustParseAddrPort("192.0.2.10:41821") // the map's endpoint: the peer's address, its own port
	// (The endpoint is listed after the exchange: with an address to send
	// to, r would start an exchange of its own and might refuse this one.)
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public()}})

	_, conf := exchangeTo(t, i, si, r, sr, genuine)
	r.handle(conf, spoofed, false, false) // the copy, first
	r.handle(conf, genuine, false, false) // the genuine one, later
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public(), Endpoints: []netip.AddrPort{listed}}})
	r.mu.Lock()
	if got := r.peers[si.WG].lastDirect; got != spoofed {
		r.mu.Unlock()
		t.Fatalf("the last address is %v, want the copy's (%v) for this test to say anything", got, spoofed)
	}
	r.mu.Unlock()
	targets := func() []netip.AddrPort {
		r.mu.Lock()
		defer r.mu.Unlock()
		st := r.peers[si.WG]
		st.sinceOK = 0 // the next attempt is a rotation's first
		return slices.Clone(r.targets(st))
	}
	if got := targets(); len(got) < 2 || !slices.Contains(got, listed) {
		t.Fatalf("after a raced copy the rotation goes to %v, want every path (the listed %v among them)", got, listed)
	}
	// The peer's WireGuard packets come from that address: it is the peer's.
	r.SetLive(map[wireguard.PublicKey]netip.Addr{si.WG: spoofed.Addr()})
	if got := targets(); !slices.Equal(got, []netip.AddrPort{spoofed}) {
		t.Fatalf("with the peer's WireGuard endpoint at the address: %v", got)
	}
	r.SetLive(nil)
	// And one at the listed address (another port: a NAT's mapping).
	r.mu.Lock()
	r.peers[si.WG].lastDirect = genuine
	r.mu.Unlock()
	if got := targets(); !slices.Equal(got, []netip.AddrPort{genuine}) {
		t.Fatalf("with the last address at a listed endpoint's: %v", got)
	}
}

// Round 11: fragments carry no authentication, and the first to come for a
// place was the only one kept. Whoever saw a message's id sent one forged
// fragment ahead of the real one; the message failed its check, the real
// fragment was dropped as a duplicate, and with that kept up no exchange
// completed. A second, different fragment for a place is kept beside the
// first, and every message the fragments make is handed on: the real one is
// among them whether the forged fragment came before the message was
// complete or was the one that completed it.
func TestForgedFragmentDoesNotDisplaceTheRealOne(t *testing.T) {
	msg := make([]byte, keyx.InitSize+initAuthExtra)
	msg[0] = TypeInitAuth
	for i := 1; i < len(msg); i++ {
		msg[i] = byte(i)
	}
	fr := frames(msg)
	if len(fr) < 3 {
		t.Fatalf("%d fragments", len(fr))
	}
	from := netip.MustParseAddrPort("192.0.2.1:5000")
	now := time.Now()
	forge := func(i int) []byte {
		f := bytes.Clone(fr[i])
		f[frameHeader] ^= 0xff
		return f
	}
	has := func(msgs [][]byte) bool {
		return slices.ContainsFunc(msgs, func(m []byte) bool { return bytes.Equal(m, msg) })
	}

	// Ahead of the real fragment, in the middle of the message.
	var ft fragTable
	ft.addAll(fr[0], from, false, now)
	ft.addAll(forge(1), from, false, now)
	var got [][]byte
	for _, f := range fr[1:] {
		msgs, _ := ft.addAll(f, from, false, now)
		got = append(got, msgs...)
	}
	if !has(got) || len(got) != 2 {
		t.Fatalf("a forged fragment ahead of the real one: %d messages, the real one among them %v", len(got), has(got))
	}

	// As the fragment that completes the message: the real one comes after.
	ft = fragTable{}
	last := len(fr) - 1
	for _, f := range fr[:last] {
		ft.addAll(f, from, false, now)
	}
	bad, _ := ft.addAll(forge(last), from, false, now)
	if len(bad) != 1 || has(bad) {
		t.Fatalf("the forged last fragment made %d messages", len(bad))
	}
	good, _ := ft.addAll(fr[last], from, false, now)
	if len(good) != 1 || !has(good) {
		t.Fatalf("the real last fragment after a forged one: %d messages, the real one among them %v", len(good), has(good))
	}
	// The same fragments again are nothing new, and what is kept beside
	// the first is bounded.
	if again, _ := ft.addAll(fr[last], from, false, now); len(again) != 0 {
		t.Fatal("a repeated fragment made a message again")
	}
	n := 0
	for i := 0; i < 20; i++ {
		f := bytes.Clone(fr[last])
		f[frameHeader+1] = byte(i + 1)
		msgs, _ := ft.addAll(f, from, false, now)
		n += len(msgs)
	}
	if n > maxCandidates {
		t.Fatalf("20 more fragments for one place made %d messages", n)
	}
	// One frame is still one message, and the first answer is the old one.
	one, _ := (&fragTable{}).add(frames([]byte{keyx.TypeAck, 1, 2, 3})[0], from, false, now)
	if len(one) != 4 {
		t.Fatalf("a message in one frame: %x", one)
	}
}

// With a forged fragment raced in, the exchange still completes: the
// message made with it fails its MAC and costs nothing more, and the real
// one is answered.
func TestExchangeSurvivesAForgedFragment(t *testing.T) {
	r, sr, _ := manager(t)
	i, si, _ := manager(t)
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public()}})
	from := netip.MustParseAddrPort("192.0.2.10:4000")
	init, pend, err := si.Initiate(sr.WG, sr.Public())
	if err != nil {
		t.Fatal(err)
	}
	i.mu.Lock()
	key := i.initKey(sr.WG)
	i.mu.Unlock()
	fr := frames(i.sealInit(key, init))
	forged := bytes.Clone(fr[len(fr)-1])
	forged[len(forged)-1] ^= 1
	deliver := func(f []byte) {
		msgs, large := r.frags.addAll(f, from, false, r.now())
		for _, m := range msgs {
			r.handle(m, from, false, large)
		}
	}
	for _, f := range fr[:len(fr)-1] {
		deliver(f)
	}
	deliver(forged)        // ahead of the real last fragment
	deliver(fr[len(fr)-1]) // the real one
	r.mu.Lock()
	a := r.peers[si.WG].awaiting[pend.SessionID]
	r.mu.Unlock()
	if a == nil {
		t.Fatal("the Init was not answered after a forged fragment was raced in")
	}
}
