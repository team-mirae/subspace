// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
)

// allTagged: the pairs the harnesses make (newSim, newNet, newCrossing) list
// each other with Peer.RespTag, as two current clients do under a master
// that passes the capability on. A test that sets it is not parallel; its
// subtests may be, since they are over before it is set back. So may tests
// that only read it: those run when all the others are over.
var allTagged bool

// tagPairs sets allTagged for the rest of the test.
func tagPairs(t *testing.T) {
	was := allTagged
	allTagged = true
	t.Cleanup(func() { allTagged = was })
}

// respType is the type of the responses the harnesses' pairs exchange.
func respType() byte {
	if allTagged {
		return keyx.TypeResp2
	}
	return keyx.TypeResp
}

// forgedResp2 is a well-formed Resp2 under sid that nobody made: its tag is
// random.
func forgedResp2(sid [8]byte) []byte {
	msg := make([]byte, keyx.Resp2Size)
	msg[0] = keyx.TypeResp2
	binary.BigEndian.PutUint16(msg[1:], uint16(keyx.DefaultSuite))
	copy(msg[3:], sid[:])
	rand.Read(msg[keyx.RespSize:])
	if got, ok := keyx.SessionOf(msg); !ok || got != sid {
		panic("forgedResp2: the session id is not where keyx reads it")
	}
	return msg
}

// What holds for a pair without the tag holds for one with it: the
// scenarios of the other tests, run again with both ends listing each other
// with Peer.RespTag (every exchange an Init2 and a Resp2).
func TestPairsWithTheResponseTag(t *testing.T) {
	tagPairs(t)
	runScenarios(t)
}

// runScenarios runs the tests of what a pair does, whatever its forms.
func runScenarios(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"CrossingExchangesAgree", TestCrossingExchangesAgree},
		{"LateOwnExchangeWins", TestLateOwnExchangeWins},
		{"OwnExchangeWaitsForTheOneBeingAnswered", TestOwnExchangeWaitsForTheOneBeingAnswered},
		{"HalfFinishedExchangeStartsTheBackoffOver", TestHalfFinishedExchangeStartsTheBackoffOver},
		{"CopiesFromElsewhereLeaveThePeersAddressesTheirPlace", TestCopiesFromElsewhereLeaveThePeersAddressesTheirPlace},
		{"AcksThroughARelayAreLimited", TestAcksThroughARelayAreLimited},
		{"RetransmissionAnswersAreBounded", TestRetransmissionAnswersAreBounded},
		{"WakeFromSleep", TestWakeFromSleep},
		{"ShortSleepKeepsThePSK", TestShortSleepKeepsThePSK},
		{"KickAndSeen", TestKickAndSeen},
		{"ScheduleMatchesTick", TestScheduleMatchesTick},
		{"RelayCannotKeepTheExchange", TestRelayCannotKeepTheExchange},
		{"RotationPrefersTheDirectPath", TestRotationPrefersTheDirectPath},
		{"RelayOnlyPeer", TestRelayOnlyPeer},
		{"RelayAddressLearned", TestRelayAddressLearned},
		{"RelayAnswersAreLimited", TestRelayAnswersAreLimited},
		{"RelayInitsAreLimited", TestRelayInitsAreLimited},
		{"RelayCannotMoveAPeersRelayAddress", TestRelayCannotMoveAPeersRelayAddress},
		{"RotationBehindAShortLivedNATMapping", TestRotationBehindAShortLivedNATMapping},
		{"RelayedRotationTriesOneAddressAtATime", TestRelayedRotationTriesOneAddressAtATime},
		{"TheSideThatReachesTheOtherStarts", TestTheSideThatReachesTheOtherStarts},
		{"OtherSideWaitsForTheDesignatedOne", TestOtherSideWaitsForTheDesignatedOne},
		{"LateStartCrossingsEndWithOnePSK", TestLateStartCrossingsEndWithOnePSK},
		{"LateStartCrossing", TestLateStartCrossing},
		{"RotationDue", TestRotationDue},
	} {
		t.Run(tc.name, tc.run)
	}
}

// A response to an Init2 is held against its tag before anything else: what
// nobody but the peer can have made takes nothing from the budgets that
// bound response checks, costs no decapsulation, and takes no place in the
// peer's lane of the worker queue, however much of it arrives and wherever
// from. The peer's own response, arriving after all of it and with no time
// for a budget to refill, completes the exchange.
func TestForgedResponsesTakeNothingFromATaggedExchange(t *testing.T) {
	tagPairs(t)
	c := newCrossing(t)
	c.hi.SetPeers([]Peer{{WG: c.sLo.WG, SPK: c.sLo.Public(), RespTag: true}}) // hi only answers
	c.lo.SetPeers([]Peer{c.peerHi})
	waitFor(t, func() bool { return c.qLo.n() == initFrags })
	init := c.qLo.drain()
	if init[0][frameHeader+initAuthExtra] != keyx.TypeInit2 {
		t.Fatalf("the Init for a peer with the tag is of type %#x", init[0][frameHeader+initAuthExtra])
	}
	c.lo.mu.Lock()
	sid := c.lo.peers[c.sHi.WG].pending.SessionID
	c.lo.mu.Unlock()
	resp := c.toHi(init) // hi's own response, held back for now
	if len(resp) != respFrags || frameType(resp[0]) != keyx.TypeResp2 {
		t.Fatalf("an Init2 drew %d frames of type %#x", len(resp), frameType(resp[0]))
	}
	var real []byte
	for _, f := range resp {
		real = append(real, f[frameHeader:]...)
	}

	relay := netip.MustParseAddrPort("[fd73:7562:7370::2]:2")
	sent := 0
	for _, from := range []struct {
		addr    netip.AddrPort
		relayed bool
	}{{netip.MustParseAddrPort("198.51.100.7:4444"), false}, {c.aHi, false}, {relay, true}} {
		for i := 0; i < 500; i++ {
			// The form without the tag, under the right session id.
			old := forgedResp(sid)
			old[100], old[101] = byte(i), byte(i>>8)
			// A Resp2 with a tag of the sender's making.
			made := forgedResp2(sid)
			// The peer's own Resp2 with one bit changed, somewhere else
			// each time: in a ciphertext, in confirm, in the tag.
			bent := bytes.Clone(real)
			bent[11+(i*7919)%(len(bent)-11)] ^= 1 << (i % 8)
			for _, msg := range [][]byte{old, made, bent} {
				sent++
				if from.relayed || i%2 == 0 {
					c.lo.handle(msg, from.addr, from.relayed, false)
				} else {
					c.lo.dispatch(msg, from.addr, false, form{}) // as the socket's reader would
				}
			}
		}
	}
	if n := c.lo.respChecks.Load(); n != 0 {
		t.Fatalf("%d of %d forged responses were checked with the KEM", n, sent)
	}
	if n := c.lo.respRefused.Load(); n != uint64(sent) {
		t.Fatalf("%d of %d forged responses were refused by their tag", n, sent)
	}
	c.lo.work.mu.Lock()
	queued := len(c.lo.work.lanes)
	c.lo.work.mu.Unlock()
	if queued != 0 || c.lo.work.dropped.Load() != 0 {
		t.Fatalf("forged responses reached the worker queue (%d lanes, %d dropped)", queued, c.lo.work.dropped.Load())
	}
	// The clock has not moved: nothing could have refilled.
	conf := c.toLo(resp)
	if len(conf) == 0 {
		t.Fatal("the peer's response drew no InitConf after the forged ones")
	}
	c.toLo(c.toHi(conf))
	c.agree(t)
	if n := c.lo.respChecks.Load(); n != 1 {
		t.Fatalf("%d responses checked for one exchange", n)
	}
}

// A tagged exchange takes its response through the socket's reader too: the
// worker's lane is for what passed the tag.
func TestTaggedResponseThroughTheReader(t *testing.T) {
	tagPairs(t)
	c := newCrossing(t)
	c.hi.SetPeers([]Peer{{WG: c.sLo.WG, SPK: c.sLo.Public(), RespTag: true}})
	c.lo.SetPeers([]Peer{c.peerHi})
	waitFor(t, func() bool { return c.qLo.n() == initFrags })
	var resp []byte
	for _, f := range c.toHi(c.qLo.drain()) {
		resp = append(resp, f[frameHeader:]...)
	}
	c.lo.dispatch(resp, c.aHi, false, form{})
	waitFor(t, func() bool { return c.qLo.n() > 0 })
	c.toLo(c.toHi(c.qLo.drain()))
	c.agree(t)
}

// A client from before the tag ignores an Init2, and a current one answers
// whichever form arrives in kind, whatever its map says of the sender.
func TestInitFormsAnswered(t *testing.T) {
	c := newCrossing(t)
	c.hi.SetPeers([]Peer{{WG: c.sLo.WG, SPK: c.sLo.Public()}}) // hi only answers, and lists lo without the tag
	c.lo.mu.Lock()
	key := c.lo.initKey(c.sHi.WG)
	c.lo.mu.Unlock()
	// answers delivers an Init of lo's making and returns the types of the
	// responses hi sent for it (hi may start an exchange of its own too).
	answers := func(initiate func() ([]byte, *keyx.Pending, error)) (types []byte) {
		t.Helper()
		c.advance(2 * minInitInterval)
		init, _, err := initiate()
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range c.toHi(frames(c.lo.sealInit(key, init))) {
			if typ := frameType(f); typ == keyx.TypeResp || typ == keyx.TypeResp2 {
				types = append(types, typ)
			}
		}
		return types
	}
	init1 := func() ([]byte, *keyx.Pending, error) { return c.sLo.Initiate(c.sHi.WG, c.sHi.Public()) }
	init2 := func() ([]byte, *keyx.Pending, error) { return c.sLo.Initiate2(c.sHi.WG, c.sHi.Public()) }
	if got := answers(init2); !bytes.Equal(got, []byte{keyx.TypeResp2}) {
		t.Fatalf("an Init2 drew responses of types %x, want one Resp2", got)
	}
	if got := answers(init1); !bytes.Equal(got, []byte{keyx.TypeResp}) {
		t.Fatalf("an Init drew responses of types %x, want one Resp", got)
	}
	c.hi.mu.Lock()
	c.hi.before = true
	c.hi.mu.Unlock()
	if got := answers(init2); len(got) != 0 {
		t.Fatalf("a client from before the tag sent responses of types %x for an Init2", got)
	}
	if got := answers(init1); !bytes.Equal(got, []byte{keyx.TypeResp}) {
		t.Fatalf("a client from before the tag sent responses of types %x for an Init, want one Resp", got)
	}
}

// pairForm is what the two ends of a simulated pair are: a client from
// before the tag (which neither sends nor takes an Init2, and as the
// designated side never makes way), or a current one; and whether the map
// names the capability for the current ones (a master that passes it on).
type pairForm struct {
	loBefore, hiBefore bool
	caps               bool
}

func (f pairForm) String() string {
	name := func(before bool) string {
		if before {
			return "before"
		}
		return "current"
	}
	s := "lower " + name(f.loBefore) + ", higher " + name(f.hiBefore)
	if !f.caps {
		s += ", capability not in the map"
	}
	return s
}

// set makes the pair of s what f says. Each end lists the other with the
// tag if the other is a current client and the map says so.
func (f pairForm) set(s *sim) {
	for _, x := range []struct {
		n, peer     *simNode
		before, tag bool
	}{{s.lo, s.hi, f.loBefore, f.caps && !f.hiBefore}, {s.hi, s.lo, f.hiBefore, f.caps && !f.loBefore}} {
		x.n.m.mu.Lock()
		x.n.m.before = x.before
		st := x.n.m.peers[x.peer.st.WG]
		p := st.Peer
		x.n.m.mu.Unlock()
		p.RespTag = x.tag
		x.n.m.SetPeers([]Peer{p})
	}
}

// forgeAt has responses nobody made arrive at node, by deliver, under the
// session id of the exchange it has in flight with peer: n in each of the
// two forms, so n in the form that exchange is answered in. It returns how
// many it sent.
func forgeAt(node, peer *simNode, n int, deliver func(frame []byte)) int {
	node.m.mu.Lock()
	st := node.m.peers[peer.st.WG]
	var sid [8]byte
	has := st != nil && st.pending != nil
	if has {
		sid = st.pending.SessionID
	}
	node.m.mu.Unlock()
	if !has {
		return 0
	}
	for i := 0; i < n; i++ {
		for _, msg := range [][]byte{forgedResp(sid), forgedResp2(sid)} {
			msg[100], msg[101] = byte(i), byte(i>>8)
			for _, f := range frames(msg) {
				deliver(f)
			}
		}
	}
	return 2 * n
}

// underForgery runs the pair for d. Every second, each of nodes gets
// perSecond forged responses from the peer's own address, after its Init of
// that second left and before anything can come back for it. It reports the
// oldest a PSK got at either end, for how long the two ends did not hold the
// same live PSK, and whether an end failed closed.
func (s *sim) underForgery(d time.Duration, perSecond int, nodes ...*simNode) (oldest, down time.Duration, failed bool) {
	for el := time.Duration(0); el < d; el += time.Second {
		s.tick()
		for _, v := range nodes {
			peer := s.hi
			if v == s.hi {
				peer = s.lo
			}
			forgeAt(v, peer, perSecond, func(f []byte) { v.arrive(f, peer.addr) })
		}
		s.pump()
		if !s.agreed() {
			down += time.Second
		}
		for _, x := range [][2]*simNode{{s.lo, s.hi}, {s.hi, s.lo}} {
			if x[0].m.FailedClosed(x[1].st.WG) {
				failed = true
			} else if at := x[0].m.Established(x[1].st.WG); !at.IsZero() {
				oldest = max(oldest, x[0].now().Sub(at))
			}
		}
		s.advance(time.Second)
	}
	return oldest, down, failed
}

// Responses that are not the peer's, under the session id of an exchange in
// flight and from the peer's own address, more each second than the budget
// for checking responses holds, must not cost the pair its PSK.
//
//   - Two current clients that list each other with the tag: nothing
//     happens at all. Such responses fail the tag, and the peer's own is
//     checked as if they had not come; whichever end, or both, gets them.
//   - Without the tag (the map doesn't name the capability, or the other
//     end is a client from before it), an exchange whose response found no
//     room in the budget is lost. The peer's exchange, the other way, is
//     not: a current client that holds the lower key makes way for it
//     (yield), and one that holds the higher key waits until the older
//     client's exchange has ended on its side (waitOut). The PSK is
//     replaced later than every Rotate, and long before MaxPSKAge.
func TestForgedResponsesDoNotStopThePair(t *testing.T) {
	const (
		span = 10 * time.Minute
		// The burst the budget for one peer holds, and what refills in a
		// second, and then some.
		rate = respListedBurst + respListedRate + 2
	)
	lo := func(s *sim) []*simNode { return []*simNode{s.lo} }
	hi := func(s *sim) []*simNode { return []*simNode{s.hi} }
	both := func(s *sim) []*simNode { return []*simNode{s.lo, s.hi} }
	for _, tc := range []struct {
		form  pairForm
		at    string
		nodes func(*sim) []*simNode
		// within: no PSK gets older than this, and no end fails closed.
		within time.Duration
	}{
		// With the tag: on time, as with no forged responses at all.
		{pairForm{caps: true}, "lower", lo, Rotate + time.Second},
		{pairForm{caps: true}, "higher", hi, Rotate + time.Second},
		{pairForm{caps: true}, "both", both, Rotate + time.Second},
		// Without it, one end getting them: the other end's exchange.
		{pairForm{}, "lower", lo, Rotate + lateStart + yieldWait},
		{pairForm{}, "higher", hi, Rotate + time.Second},
		{pairForm{hiBefore: true, caps: true}, "lower", lo, Rotate + lateStart + yieldWait},
		{pairForm{hiBefore: true, caps: true}, "higher", hi, Rotate + time.Second},
		{pairForm{loBefore: true, caps: true}, "lower", lo, MaxPSKAge - Rotate},
		{pairForm{loBefore: true, caps: true}, "higher", hi, Rotate + time.Second},
	} {
		t.Run(tc.form.String()+"; forged responses at the "+tc.at, func(t *testing.T) {
			t.Parallel()
			s := newSim(t)
			tc.form.set(s)
			s.establish()
			checked := s.lo.m.respChecks.Load() + s.hi.m.respChecks.Load()
			_, installs := s.lo.sink.last(s.hi.st.WG)
			oldest, down, failed := s.underForgery(span, rate, tc.nodes(s)...)
			_, after := s.lo.sink.last(s.hi.st.WG)
			checked = s.lo.m.respChecks.Load() + s.hi.m.respChecks.Load() - checked
			t.Logf("oldest PSK %v, %v of %v without a common PSK, failed closed: %v; %d PSKs installed, %d responses checked, %d refused unchecked",
				oldest, down, span, failed, after-installs, checked, s.lo.m.respRefused.Load()+s.hi.m.respRefused.Load())
			if failed || down != 0 {
				t.Fatalf("the pair was without a common PSK for %v of %v (failed closed: %v)", down, span, failed)
			}
			if oldest > tc.within {
				t.Fatalf("a PSK got %v old, want at most %v", oldest, tc.within)
			}
			if tc.form.caps && !tc.form.loBefore && !tc.form.hiBefore && checked > uint64(after-installs)+2 {
				t.Fatalf("%d responses were checked for %d exchanges: forged ones took from the budget", checked, after-installs)
			}
			// Starved, not broken: with the forged responses gone the pair
			// is back within one attempt.
			if _, ok := s.run(time.Minute, s.agreed); !ok {
				t.Fatal("the pair did not agree again once the forged responses stopped")
			}
		})
	}
}

// The same through a relay, which names the sender of what it delivers and
// sees the Init of every first exchange and every retry: a relay that
// delivers forged responses as the peer's can't keep a pair with a direct
// path from rotating its PSK.
func TestRelayForgingResponsesCannotStopThePair(t *testing.T) {
	for _, tag := range []bool{true, false} {
		name := "with the tag"
		within := Rotate + 2*RetryEvery
		if !tag {
			name = "without the tag"
			within = Rotate + lateStart + yieldWait
		}
		t.Run(name, func(t *testing.T) {
			if tag {
				tagPairs(t)
			}
			n := newNet(t, nil)
			n.establish()
			_, before := n.lo.sink.last(n.hi.st.WG)
			const span = 10 * time.Minute
			for el := time.Duration(0); el < span; el += time.Second {
				n.tick()
				// The relay, to the lower key's side, as from its peer.
				forgeAt(n.lo, n.hi, respListedBurst+respListedRate+2, func(f []byte) { inject(n.lo.m, f, n.virt[1]) })
				n.pump()
				for _, x := range [][2]*simNode{{n.lo, n.hi}, {n.hi, n.lo}} {
					if x[0].m.FailedClosed(x[1].st.WG) {
						t.Fatalf("failed closed after %v", el)
					}
					if age := x[0].now().Sub(x[0].m.Established(x[1].st.WG)); age > within {
						t.Fatalf("after %v a PSK is %v old", el, age)
					}
				}
				n.advance(time.Second)
			}
			if !n.agreed() {
				t.Fatal("the two ends hold different PSKs")
			}
			if _, after := n.lo.sink.last(n.hi.st.WG); after-before < minRotations(span, within) {
				t.Fatalf("%d rotations in %v", after-before, span)
			}
		})
	}
}

// Whatever the two ends of a pair are (a client from before the tag or a
// current one, the map naming the capability or not), exchanges complete as
// they did: both ends starting at once, rotations on time for minutes, and
// either end renewing on its own; over a direct path, with a relay path
// beside it, and through a relay alone.
func TestEveryMixOfClientsExchanges(t *testing.T) {
	var forms []pairForm
	for i := 0; i < 8; i++ {
		forms = append(forms, pairForm{loBefore: i&1 != 0, hiBefore: i&2 != 0, caps: i&4 != 0})
	}
	for _, form := range forms {
		for _, path := range []string{"direct", "relay and direct", "relay only"} {
			t.Run(form.String()+"; "+path, func(t *testing.T) {
				t.Parallel()
				var s *sim
				var pump func()
				switch path {
				case "direct":
					s = newSim(t)
					pump = s.pump
				case "relay and direct":
					n := newNet(t, nil)
					s, pump = n.sim, n.pump
				default:
					n := newNet(t, func(_, relay netip.AddrPort) []netip.AddrPort { return []netip.AddrPort{relay} })
					n.direct = func(int) bool { return false }
					s, pump = n.sim, n.pump
				}
				form.set(s)
				// step lets a second pass; it reports whether the two ends
				// hold the same live PSK, no older than within.
				const within = Rotate + RetryEvery
				step := func() bool {
					s.tick()
					pump()
					ok := s.agreed()
					for _, x := range [][2]*simNode{{s.lo, s.hi}, {s.hi, s.lo}} {
						ok = ok && x[0].now().Sub(x[0].m.Established(x[1].st.WG)) <= within
					}
					s.advance(time.Second)
					return ok
				}
				// Both ends start at once.
				for el := 0; !step(); el++ {
					if el == 30 {
						t.Fatal("no PSK established")
					}
				}
				installs := func(n, peer *simNode) int { _, c := n.sink.last(peer.st.WG); return c }
				before := installs(s.lo, s.hi)
				const span = 3 * time.Minute
				for el := time.Duration(0); el < span; el += time.Second {
					if !step() {
						t.Fatalf("after %v the two ends do not hold one PSK replaced on time", el)
					}
				}
				if got := installs(s.lo, s.hi) - before; got < minRotations(span, within) {
					t.Fatalf("%d rotations in %v", got, span)
				}
				// Either end replaces the PSK on its own.
				for _, x := range [][2]*simNode{{s.hi, s.lo}, {s.lo, s.hi}} {
					was := installs(x[0], x[1])
					x[0].m.Renew(x[1].st.WG)
					for el := 0; installs(x[0], x[1]) == was || !s.agreed(); el++ {
						if el == 2*int(RetryEvery/time.Second) {
							t.Fatalf("a renewal started by the %s key's side did not complete", map[bool]string{true: "lower", false: "higher"}[x[0] == s.lo])
						}
						step()
					}
				}
			})
		}
	}
}

// A map can name the tag for a peer that doesn't have it (a client put back
// to an older release, until its next report reaches this node's map). Its
// Init2s are then never answered; the pair keeps its PSK by the peer's own
// exchanges, which a current client answers in the form they come in.
func TestTagListedForAPeerWithoutIt(t *testing.T) {
	for _, olderIsLower := range []bool{false, true} {
		s := newSim(t)
		pairForm{loBefore: olderIsLower, hiBefore: !olderIsLower, caps: true}.set(s)
		current, older := s.lo, s.hi
		if olderIsLower {
			current, older = s.hi, s.lo
		}
		// The current client's map is wrong about the older one.
		current.m.mu.Lock()
		p := current.m.peers[older.st.WG].Peer
		current.m.mu.Unlock()
		p.RespTag = true
		current.m.SetPeers([]Peer{p})
		s.establish()
		oldest, down, failed := s.underForgery(10*time.Minute, 0)
		t.Logf("older client holds the lower key: %v; oldest PSK %v", olderIsLower, oldest)
		if failed || down != 0 || oldest > MaxPSKAge-Rotate {
			t.Fatalf("older client holds the lower key: %v; oldest PSK %v, down %v, failed closed %v", olderIsLower, oldest, down, failed)
		}
	}
}

// The lower key's exchange wins a crossing while it can still complete. One
// that drew no response by the time its retry is due, while the peer was
// starting its own, makes way: no retry follows, the peer's next Init is
// answered, and both ends end on the peer's exchange, whatever arrives late
// for the one that was dropped.
func TestUnfinishedExchangeMakesWay(t *testing.T) {
	for _, tag := range []bool{false, true} {
		func() {
			was := allTagged
			allTagged = tag
			defer func() { allTagged = was }()
			c := newCrossing(t)
			c.lo.SetPeers([]Peer{c.peerHi})
			c.hi.SetPeers([]Peer{c.peerLo})
			waitFor(t, func() bool { return c.qLo.n() == initFrags && c.qHi.n() == initFrags })
			initLo, initHi := c.qLo.drain(), c.qHi.drain()
			respLo := c.toHi(initLo) // hi answers lo's Init; the response is kept from lo
			if len(respLo) != respFrags {
				t.Fatalf("hi sent %d frames for lo's Init", len(respLo))
			}
			// hi's Init arrives at lo, whose own is in flight: not answered
			// (lo's Init goes to where it came from once more, which hi has
			// answered already).
			again := c.toLo(initHi)
			if len(again) != initFrags || frameType(again[0]) != TypeInitAuth {
				t.Fatalf("tag %v: the lower side sent %d frames for an Init while its own exchange was in flight, want its own Init again", tag, len(again))
			}
			if len(c.toHi(again)) != 0 {
				t.Fatalf("tag %v: hi answered a copy of lo's Init twice on one path", tag)
			}
			// lo's retry comes due with no response: it makes way.
			c.advance(RetryEvery)
			c.lo.tick()
			if n := c.qLo.n(); n != 0 {
				t.Fatalf("tag %v: the lower side started another exchange (%d frames) over the peer's", tag, n)
			}
			c.lo.mu.Lock()
			pending := c.lo.peers[c.sHi.WG].pending
			c.lo.mu.Unlock()
			if pending != nil {
				t.Fatalf("tag %v: the lower side kept its unanswered exchange in flight", tag)
			}
			// hi's retry is answered and completes.
			c.hi.tick()
			waitFor(t, func() bool { return c.qHi.n() == initFrags })
			respHi := c.toLo(c.qHi.drain())
			if len(respHi) != respFrags || frameType(respHi[0]) != respType() {
				t.Fatalf("tag %v: the lower side sent %d frames for the peer's next Init, want its response", tag, len(respHi))
			}
			// The response to lo's dropped exchange arrives now: nothing.
			if late := c.toLo(respLo); len(late) != 0 {
				t.Fatalf("tag %v: a response to the exchange that made way drew %d frames", tag, len(late))
			}
			ack := c.toLo(c.toHi(respHi))
			c.toHi(ack)
			c.agree(t)
			if _, n := c.kLo.last(c.sHi.WG); n != 1 {
				t.Fatalf("tag %v: %d PSKs installed at the lower side, want the one of the peer's exchange", tag, n)
			}
			// And lo starts none of its own until the wait is over.
			c.lo.tick()
			if n := c.qLo.n(); n != 0 {
				t.Fatalf("tag %v: the lower side started an exchange (%d frames) right after the peer's completed", tag, n)
			}
		}()
	}
}

// Making way never lets both exchanges complete. The lower side made way and
// answered the peer's Init; the peer's InitConf is slow, the wait runs out
// and the lower side starts an exchange of its own: that one is in flight
// now, and wins at both ends.
func TestMadeWayThenOwnExchangeWins(t *testing.T) {
	c := newCrossing(t)
	c.lo.SetPeers([]Peer{c.peerHi})
	c.hi.SetPeers([]Peer{c.peerLo})
	waitFor(t, func() bool { return c.qLo.n() == initFrags && c.qHi.n() == initFrags })
	initLo, initHi := c.qLo.drain(), c.qHi.drain()
	c.toHi(initLo) // answered; the response never reaches lo
	c.toLo(initHi) // refused
	c.advance(RetryEvery)
	c.lo.tick() // lo makes way
	c.hi.tick()
	waitFor(t, func() bool { return c.qHi.n() == initFrags })
	respHi := c.toLo(c.qHi.drain()) // lo answers hi's next Init
	if len(respHi) != respFrags {
		t.Fatalf("the lower side sent %d frames for the peer's Init after making way", len(respHi))
	}
	confHi := c.toHi(respHi) // hi's InitConf, slow in flight
	c.advance(yieldWait)
	c.lo.tick()
	waitFor(t, func() bool { return c.qLo.n() == initFrags })
	respLo := c.toHi(c.qLo.drain()) // lo's own exchange now
	confLo := c.toLo(respLo)
	ackHi := c.toLo(confHi) // hi's InitConf arrives: lo's own is in flight
	if len(ackHi) != 0 {
		t.Fatal("the lower side acknowledged the peer's exchange while its own was in flight")
	}
	ackLo := c.toHi(confLo)
	c.toLo(ackLo)
	c.agree(t)
	if _, n := c.kLo.last(c.sHi.WG); n != 1 {
		t.Fatalf("%d PSKs installed at the lower side, want one", n)
	}
}

// An exchange whose response came and whose InitConf went out is not one
// that drew no response: the peer may hold its PSK already, and then has no
// reason to start an exchange. If the Ack never arrives, the lower side tries
// again at once, whatever it left unanswered meanwhile.
func TestHalfFinishedExchangeIsTriedAgainAtOnce(t *testing.T) {
	c := newCrossing(t)
	c.lo.SetPeers([]Peer{c.peerHi})
	c.hi.SetPeers([]Peer{c.peerLo})
	waitFor(t, func() bool { return c.qLo.n() == initFrags && c.qHi.n() == initFrags })
	initLo, initHi := c.qLo.drain(), c.qHi.drain()
	respLo := c.toHi(initLo) // hi answers lo's Init
	c.toLo(initHi)           // hi's Init: not answered, lo's own is in flight
	confLo := c.toLo(respLo) // lo: response checked, InitConf sent
	if len(confLo) != 1 || frameType(confLo[0]) != keyx.TypeConf {
		t.Fatalf("the lower side sent %d frames for the response, want its InitConf", len(confLo))
	}
	c.toHi(confLo) // hi installs; its Acks are lost
	if c.hi.Established(c.sLo.WG).IsZero() {
		t.Fatal("the higher side did not take the InitConf")
	}
	for i := 1; i < confTries; i++ {
		c.advance(confResend)
		c.lo.tick()
		if fr := c.qLo.drain(); len(fr) != 1 || frameType(fr[0]) != keyx.TypeConf {
			t.Fatalf("resend %d: %d frames, want the InitConf again", i, len(fr))
		}
	}
	c.advance(confResend)
	c.lo.tick()
	waitFor(t, func() bool { return c.qLo.n() == initFrags })
	again := c.qLo.drain()
	if frameType(again[0]) != TypeInitAuth {
		t.Fatalf("the lower side sent a frame of type %#x once its InitConf went unacknowledged, want a new Init", frameType(again[0]))
	}
	// And that one completes: both ends on its PSK.
	ack := c.toHi(c.toLo(c.toHi(again)))
	c.toLo(ack)
	c.agree(t)
}

// A crossing that completes is not one that makes way: the lower side
// refused the peer's Init, its own exchange finished, and its next rotation
// goes out on time.
func TestCompletedCrossingDoesNotMakeWay(t *testing.T) {
	s := newSim(t)
	s.establish() // both start at once: a crossing, won by the lower key
	s.lo.m.mu.Lock()
	st := s.lo.m.peers[s.hi.st.WG]
	refused, yielded := st.refused, st.yieldedAt
	s.lo.m.mu.Unlock()
	if refused || !yielded.IsZero() {
		t.Fatalf("after a crossing that completed: refused %v, made way at %v", refused, yielded)
	}
	if oldest, down, failed := s.underForgery(5*time.Minute, 0); failed || down != 0 || oldest > Rotate+time.Second {
		t.Fatalf("oldest PSK %v, down %v, failed closed %v", oldest, down, failed)
	}
}

// Reassembly counts an address and port a peer is known at for itself. What
// arrives from other ports of that address (someone behind the same NAT)
// counts apart and can't push the peer's half-built message out; neither
// can any number of other sources.
func TestSameAddressCannotEvictAPeersMessage(t *testing.T) {
	now := time.Unix(1e9, 0)
	for _, peer := range []netip.AddrPort{netip.MustParseAddrPort("203.0.113.7:41821"), netip.MustParseAddrPort("[2001:db8:7::1]:41821")} {
		tab := fragTable{
			known: func(a netip.AddrPort, relayed bool) bool { return a == peer },
			near:  func(a netip.AddrPort, relayed bool) bool { return sourceOf(a, false) == sourceOf(peer, false) },
		}
		msg := make([]byte, keyx.Resp2Size)
		msg[0] = keyx.TypeResp2
		msg[200] = 9
		fr := frames(msg)
		if m, _ := tab.add(fr[0], peer, false, now); m != nil {
			t.Fatal("assembled from one fragment")
		}
		junk := func(i int, from netip.AddrPort) {
			f := append([]byte{'S', 'Q', 1}, binary.BigEndian.AppendUint32(nil, uint32(0x7000+i))...)
			tab.add(append(f, 1, 4, 0xaa), from, false, now)
		}
		// Other ports of the peer's address, many more than a source may
		// have in assembly and than their pool holds.
		for i := 0; i < 4*maxNearFrags; i++ {
			junk(i, netip.AddrPortFrom(peer.Addr(), uint16(20000+i)))
		}
		// And sources that are nowhere near a peer.
		for i := 0; i < 4*maxUnknownFrags; i++ {
			junk(1<<16+i, netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), 4000))
		}
		if total, ofAddr := tab.size(sourceOf(peer, false)); ofAddr > maxFragsPerSrc || total > 1+maxFragsPerSrc+maxUnknownFrags {
			t.Fatalf("%d messages in assembly, %d of them from other ports of the peer's address", total, ofAddr)
		}
		var got []byte
		for _, f := range fr[1:] {
			got, _ = tab.add(f, peer, false, now)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("%v: the peer's half-built message was pushed out by other senders", peer)
		}
	}
}

// The three kinds of source each have their pool, and a full pool gives up
// only its own oldest.
func TestReassemblyPools(t *testing.T) {
	now := time.Unix(1e9, 0)
	isPeer := func(a netip.AddrPort) bool { return a.Addr().As4()[0] == 192 && a.Port() == 41821 }
	tab := fragTable{
		known: func(a netip.AddrPort, relayed bool) bool { return relayed || isPeer(a) },
		near:  func(a netip.AddrPort, relayed bool) bool { return a.Addr().As4()[0] == 192 },
	}
	first := func(i int, from netip.AddrPort) {
		f := append([]byte{'S', 'Q', 1}, binary.BigEndian.AppendUint32(nil, uint32(i))...)
		tab.add(append(f, 1, 4, 0xaa), from, false, now)
	}
	count := func() (n [3]int) {
		tab.mu.Lock()
		defer tab.mu.Unlock()
		for p := range tab.pools {
			n[p] = tab.pools[p].n
		}
		return n
	}
	// One message from each of 100 peers (an address and port each).
	for i := 0; i < 100; i++ {
		first(i, netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 41821))
	}
	// Floods from other ports of 200 peers' addresses, and from 200 others.
	for i := 0; i < 200*maxFragsPerSrc; i++ {
		first(1000+i, netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i % 200)}), uint16(5000+i)))
		first(100000+i, netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i % 200)}), uint16(5000+i)))
	}
	if n := count(); n != [3]int{poolUnknown: maxUnknownFrags, poolNear: maxNearFrags, poolKnown: 100} {
		t.Fatalf("in assembly per pool (unknown, near, known): %v", n)
	}
	// A peer's own port is one source: at its limit it gives up its own.
	one := netip.MustParseAddrPort("192.0.2.1:41821")
	for i := 0; i < 5*maxFragsPerSrc; i++ {
		first(500000+i, one)
	}
	tab.mu.Lock()
	n := tab.bySrc[fragSrc{addr: one.Addr(), port: one.Port(), exact: true}].n
	tab.mu.Unlock()
	if n != maxFragsPerSrc || count()[poolKnown] != 99+maxFragsPerSrc {
		t.Fatalf("%d messages in assembly for one peer's address and port, %d for all peers", n, count()[poolKnown])
	}
}

// Where a peer's authenticated message came from is an address and port it
// is known at from then on, before the exchange has completed: a peer
// behind a NAT that gave the exchange a port of its own is counted for
// itself from its second message.
func TestHeardSourceIsKnown(t *testing.T) {
	c := newCrossing(t)
	c.hi.SetPeers([]Peer{{WG: c.sLo.WG, SPK: c.sLo.Public()}}) // hi only answers
	c.lo.SetPeers([]Peer{c.peerHi})
	waitFor(t, func() bool { return c.qLo.n() == initFrags })
	natted := netip.AddrPortFrom(c.aLo.Addr(), 61234) // not the port the map would have
	if c.hi.sourceKnown(natted, false) {
		t.Fatal("a source nothing came from is known")
	}
	for _, f := range c.qLo.drain() {
		inject(c.hi, f, natted)
	}
	// (Inject is how the harness delivers; the address is a direct one.)
	c.hi.mu.Lock()
	st := c.hi.peers[c.sLo.WG]
	st.heard = netip.AddrPort{}
	c.hi.heardAt(st, natted, false, false)
	c.hi.mu.Unlock()
	if !c.hi.sourceKnown(natted, false) {
		t.Fatal("the source of a peer's authenticated message is not known")
	}
	if c.hi.sourceKnown(netip.AddrPortFrom(natted.Addr(), 61235), false) {
		t.Fatal("another port of that address is known")
	}
}

// A response being checked, or held against its tag, while the timer wipes
// the exchange it is for (run with -race).
func TestTaggedPendingWipedWhileChecked(t *testing.T) {
	tagPairs(t)
	c := newCrossing(t)
	c.hi.SetPeers([]Peer{{WG: c.sLo.WG, SPK: c.sLo.Public(), RespTag: true}})
	c.lo.SetPeers([]Peer{c.peerHi})
	waitFor(t, func() bool { return c.qLo.n() == initFrags })
	var real []byte
	for _, f := range c.toHi(c.qLo.drain()) {
		real = append(real, f[frameHeader:]...)
	}
	c.lo.mu.Lock()
	sid := c.lo.peers[c.sHi.WG].pending.SessionID
	c.lo.mu.Unlock()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				c.lo.handle(forgedResp2(sid), c.aHi, false, false)
				c.lo.dispatch(forgedResp2(sid), c.aHi, false, form{})
			}
		}
	}()
	time.Sleep(20 * time.Millisecond)
	c.advance(pendingTTL + time.Second)
	c.lo.tick() // wipes the pending exchange the reader is using
	time.Sleep(20 * time.Millisecond)
	close(stop)
	<-done
	// The response to the wiped exchange is too late.
	c.qLo.drain()
	c.lo.handle(real, c.aHi, false, false)
	for _, f := range c.qLo.drain() {
		if frameType(f) == keyx.TypeConf {
			t.Fatal("a response to a wiped exchange drew an InitConf")
		}
	}
}
