// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"crypto/rand"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

// A wgNet is two managers with three ways between them: the exchange's own
// port, the path WireGuard has (from its own port), and a relay. It counts
// what each way carries.
type wgNet struct {
	*sim
	nodes [2]*simNode // lo, hi
	relay [2]netip.AddrPort
	wg    [2]netip.AddrPort
	sent  [2][]wire
	mu    sync.Mutex // for sent, while two handlers send at once

	ports func(from int) bool // whether the exchange's own port gets through (nil: no)
	path  [2]bool             // whether each node's WireGuard has a direct path
	lossy bool                // what is sent on that path is lost
	// slow: what goes directly is handled after all that a relay carries.
	slow  bool
	held  [2][]wire
	bytes map[string]int                 // UDP payload, by way
	watch func(way string, frame []byte) // sees each frame, if set
	inits map[string]int
}

// ways of a wgNet.
const (
	byPort  = "port"
	byWG    = "wireguard"
	byRelay = "relay"
)

func newWGNet(t *testing.T) *wgNet {
	n := &wgNet{sim: newSim(t), path: [2]bool{true, true}, bytes: map[string]int{}, inits: map[string]int{}}
	n.nodes = [2]*simNode{n.lo, n.hi}
	for i := range n.nodes {
		a := netip.MustParseAddr([]string{"fd73:7562:7370::1", "fd73:7562:7370::2"}[i])
		n.relay[i], n.wg[i] = netip.AddrPortFrom(a, 2), netip.AddrPortFrom(a, 3)
	}
	for i, node := range n.nodes {
		node.m.SetIsRelay(func(a netip.AddrPort) bool { return a == n.relay[0] || a == n.relay[1] })
		node.m.SetWGPath(func(a netip.AddrPort) bool { return a.Port() == 3 },
			func(k wireguard.PublicKey) bool { return n.path[i] })
		node.m.SetVia(func(to netip.AddrPort, frame []byte) bool {
			n.mu.Lock()
			defer n.mu.Unlock()
			n.sent[i] = append(n.sent[i], wire{to, bytes.Clone(frame)})
			return true
		})
	}
	n.list(true, true)
	return n
}

// list sets the peers: lo and hi say whether that node's client takes the
// exchange at its WireGuard port (one that does not has no such path).
func (n *wgNet) list(lo, hi bool) {
	has := [2]bool{lo, hi}
	for i, node := range n.nodes {
		peer := n.nodes[1-i]
		p := Peer{WG: peer.st.WG, SPK: peer.st.Public(), Endpoints: []netip.AddrPort{peer.addr, n.relay[1-i]}, RespTag: allTagged, Sealed: allSealed, LargeFragments: true}
		if has[i] {
			p.WGPath, p.WGPort = n.wg[1-i], has[1-i]
		}
		node.m.SetPeers([]Peer{p})
	}
}

// idle waits until the manager's worker has done what it was handed.
func idle(m *Manager) {
	for left := 1; left > 0; {
		var k lane
		rand.Read(k.peer[:])
		done := make(chan struct{})
		m.work.add(k, func() {
			m.work.mu.Lock()
			left = len(m.work.turn) // a lane with two jobs comes round again
			m.work.mu.Unlock()
			close(done)
		})
		<-done
	}
}

// inject is Inject, and waits until what came of the frame is done.
func inject(m *Manager, frame []byte, from netip.AddrPort) {
	m.Inject(frame, from)
	idle(m)
}

func (n *wgNet) pump() {
	for range 100 {
		sent, held := n.sent, false
		n.sent = [2][]wire{}
		if len(sent[0])+len(sent[1]) == 0 {
			sent, held = n.held, true
			n.held = [2][]wire{}
		}
		if len(sent[0])+len(sent[1]) == 0 {
			return
		}
		for from, ws := range sent {
			to, peer := n.nodes[1-from], n.nodes[from]
			for _, w := range ws {
				way := byPort
				switch w.to {
				case n.wg[1-from]:
					way = byWG
				case n.relay[1-from]:
					way = byRelay
				case to.addr:
				default:
					n.t.Fatalf("a frame to %v", w.to)
				}
				if n.slow && way != byRelay && !held {
					n.held[from] = append(n.held[from], w)
					continue
				}
				if n.watch != nil {
					n.watch(way, w.frame)
				}
				n.bytes[way] += len(w.frame)
				if way == byRelay {
					n.bytes["relay egress"] += relayproto.DeliverLen(len(w.frame), true) + 28
				}
				if frameType(w.frame) == TypeInitAuth {
					n.inits[way]++
				}
				switch {
				case way == byWG && !n.path[from]:
					n.t.Fatal("a frame on WireGuard's path while there is none")
				case way == byWG && n.path[1-from] && !n.lossy:
					// (The receiver takes it only from where its own
					// WireGuard has the peer.)
					to.m.InjectWG(peer.st.WG, w.frame)
					idle(to.m)
				case way == byRelay:
					inject(to.m, w.frame, n.relay[from])
				case way == byPort && n.ports != nil && n.ports(from):
					to.arrive(w.frame, peer.addr)
				}
			}
		}
	}
	n.t.Fatal("messages still in flight after 100 rounds")
}

// rotations runs for d and returns how many PSKs lo installed. No PSK may
// get older than within, and the pair must never fail closed.
func (n *wgNet) rotations(d, within time.Duration) int {
	n.t.Helper()
	_, before := n.lo.sink.last(n.hi.st.WG)
	for el := time.Duration(0); el < d; el += time.Second {
		n.tick()
		n.pump()
		for i, x := range n.nodes {
			k := n.nodes[1-i].st.WG
			if x.m.FailedClosed(k) {
				n.t.Fatalf("failed closed after %v", el)
			}
			if at := x.m.Established(k); el > 0 && x.now().Sub(at) > within {
				n.t.Fatalf("after %v a PSK is %v old, want no more than %v", el, x.now().Sub(at), within)
			}
		}
		n.advance(time.Second)
	}
	if !n.agreed() {
		n.t.Fatal("the two ends hold different PSKs")
	}
	_, after := n.lo.sink.last(n.hi.st.WG)
	return after - before
}

func (n *wgNet) reset() { clear(n.bytes); clear(n.inits) }

func (n *wgNet) wantPath(want string) {
	n.t.Helper()
	for i, x := range n.nodes {
		if got := x.m.Path(n.nodes[1-i].st.WG); got != want {
			n.t.Fatalf("node %d says its exchange went by %q, want %q", i, got, want)
		}
	}
}

// A pair that WireGuard connected directly where the exchange's own port
// gets through in neither direction (a hole punched for WireGuard's port, a
// firewall that opens that one alone) had every exchange carried by a relay,
// for as long as it was up. Now the exchange follows WireGuard: nothing of
// it goes through the relay, one Init is sent per rotation, and no rotation
// is later than before.
func TestExchangeFollowsWireGuardsPath(t *testing.T) {
	const run = 10 * time.Minute
	due := int(run / Rotate)
	n := newWGNet(t)
	n.list(false, false) // two clients from before
	n.rotations(2*time.Minute, Rotate)
	n.reset()
	before := n.rotations(run, Rotate)
	n.wantPath(PathRelay)
	was := n.bytes["relay egress"]
	if was < due*7000 {
		t.Fatalf("two older clients: %d bytes of relay egress in %v", was, run)
	}

	n = newWGNet(t)
	n.rotations(2*time.Minute, Rotate)
	n.reset()
	got := n.rotations(run, Rotate)
	n.wantPath(PathWireGuard)
	if n.bytes[byRelay] != 0 || n.bytes[byPort] != 0 {
		t.Fatalf("bytes by way: %v; want all of it on WireGuard's path", n.bytes)
	}
	if n.inits[byWG] > due+1 || got < before {
		t.Fatalf("%d Inits and %d PSKs in %v (%d before)", n.inits[byWG], got, run, before)
	}
	t.Logf("relay egress per rotation: %d bytes before, 0 now; %d bytes on WireGuard's path", was/before, n.bytes[byWG]/got)
}

// WireGuard's path is one that works: the first rotation after there is one
// goes there, whichever of the peer's other addresses has its turn.
func TestRelayedPairTakesWireGuardsPathAtOnce(t *testing.T) {
	for turns := range 3 {
		n := newWGNet(t)
		n.path = [2]bool{false, false}
		n.rotations(time.Duration(4+turns)*Rotate, Rotate)
		n.wantPath(PathRelay)
		for i, node := range n.nodes {
			node.m.mu.Lock()
			node.m.peers[n.nodes[1-i].st.WG].turn = turns
			node.m.mu.Unlock()
		}
		n.path = [2]bool{true, true}
		if got := n.rotations(Rotate, Rotate); got != 1 {
			t.Fatalf("%d rotations in %v", got, Rotate)
		}
		n.wantPath(PathWireGuard)
	}
}

// WireGuard's path can also carry its packets and nothing of the exchange: a
// daemon that sees two peers at one address doesn't know whose a frame from
// there is. The peer's other addresses have their turns beside it, so a pair
// whose exchange has a way of its own doesn't stay on the relay.
func TestOtherAddressesHaveTurnsBesideWireGuardsPath(t *testing.T) {
	n := newWGNet(t)
	n.lossy = true
	n.rotations(4*Rotate, Rotate+RetryEvery)
	n.wantPath(PathRelay)
	n.ports = func(int) bool { return true }
	n.rotations(6*Rotate, Rotate+RetryEvery)
	n.wantPath(PathDirect)
	n.reset()
	n.rotations(5*time.Minute, Rotate)
	if n.bytes[byRelay] != 0 {
		t.Fatalf("bytes by way: %v; want none through the relay", n.bytes)
	}
}

// A pair with an older client in it, on either side, goes on as it did: the
// exchange is never sent to the WireGuard port of a client that doesn't
// list it, and nothing is late.
func TestWireGuardsPathWithAnOlderClient(t *testing.T) {
	for _, has := range [][2]bool{{true, false}, {false, true}} {
		n := newWGNet(t)
		n.list(has[0], has[1])
		n.rotations(5*time.Minute, Rotate)
		n.wantPath(PathRelay)
		if n.bytes[byWG] != 0 {
			t.Fatalf("lists %v: %d bytes sent to the WireGuard port of a client that doesn't take them", has, n.bytes[byWG])
		}
	}
}

// The two sides may hear of each other's clients at different times (one
// map is newer): the side that isn't told learns it from what the other
// sends, and answers there.
func TestWireGuardsPathLearnedFromThePeer(t *testing.T) {
	n := newWGNet(t)
	hi := Peer{WG: n.lo.st.WG, SPK: n.lo.st.Public(), Endpoints: []netip.AddrPort{n.lo.addr, n.relay[0]}, RespTag: allTagged, Sealed: allSealed, WGPath: n.wg[0]}
	n.hi.m.SetPeers([]Peer{hi})
	n.rotations(2*time.Minute, Rotate)
	n.reset()
	n.rotations(5*time.Minute, Rotate)
	n.wantPath(PathWireGuard)
	if n.bytes[byRelay] != 0 {
		t.Fatalf("%d bytes still go through the relay", n.bytes[byRelay])
	}
}

// Where the exchange's own port works, it is used as before, and by itself.
func TestOwnPortStaysWhereItWorks(t *testing.T) {
	n := newWGNet(t)
	n.list(false, false)
	n.ports = func(int) bool { return true }
	n.rotations(2*time.Minute, Rotate)
	n.wantPath(PathDirect)
	n.list(true, true) // both are updated while the pair is up
	n.reset()
	n.rotations(5*time.Minute, Rotate)
	n.wantPath(PathDirect)
	if n.bytes[byWG] != 0 || n.bytes[byRelay] != 0 {
		t.Fatalf("bytes by way: %v", n.bytes)
	}
}

// The relay's copies of an exchange can all be handled before the direct ones.
// The exchange is then finished through the relay every time, and the
// initiator used to look for the direct way in vain for as long as it went on
// like this. The response's direct copy says that the way works when it is
// handled after the exchange, too.
func TestDirectWayIsFoundBehindAFasterRelay(t *testing.T) {
	for _, way := range []string{PathWireGuard, PathDirect} {
		n := newWGNet(t)
		n.slow, n.path = true, [2]bool{false, false}
		n.rotations(2*time.Minute, Rotate) // before there is a direct way
		n.wantPath(PathRelay)
		if way == PathDirect {
			n.ports = func(int) bool { return true }
		} else {
			n.path = [2]bool{true, true}
		}
		n.rotations(2*time.Minute, Rotate)
		n.reset()
		n.rotations(5*time.Minute, Rotate)
		n.wantPath(way)
		if n.bytes[byRelay] != 0 {
			t.Fatalf("%s: %d bytes still go through the relay", way, n.bytes[byRelay])
		}
	}
}

// Nor does it matter how closely the two meet: a direct copy of the response
// gets as far as finding its exchange, and then a relay's copy finishes it, or
// is being checked. The direct one says that the way works then, too: the next
// rotation goes there alone. It used to be dropped, and pairs whose copies met
// like this in every rotation stayed on the relay.
func TestDirectWayIsFoundBesideARelaysCopy(t *testing.T) {
	setup := func() (n *wgNet, resp []byte, how form) {
		n = newWGNet(t)
		n.path = [2]bool{false, false}
		n.rotations(time.Minute, Rotate)
		n.wantPath(PathRelay)
		n.path = [2]bool{true, true}
		// The next rotation, up to the response.
		n.lo.m.mu.Lock()
		st := n.lo.m.peers[n.hi.st.WG]
		n.lo.m.mu.Unlock()
		for range int(2 * Rotate / time.Second) {
			n.advance(time.Second)
			n.lo.m.tick()
			n.lo.m.mu.Lock()
			begun := st.pending != nil
			n.lo.m.mu.Unlock()
			if begun {
				break
			}
		}
		for _, w := range n.sent[0] {
			if w.to == n.relay[1] {
				inject(n.hi.m, w.frame, n.relay[0])
			}
		}
		n.sent = [2][]wire{}
		n.hi.m.mu.Lock()
		p := n.hi.m.peers[n.lo.st.WG]
		resp, how = bytes.Clone(p.lastResp), p.respForm
		n.hi.m.mu.Unlock()
		how.keys = st.frames
		if resp == nil {
			t.Fatal("no response was made")
		}
		return n, resp, how
	}
	learned := func(n *wgNet, what string) {
		t.Helper()
		n.pump() // what the two copies drew: the InitConf, and its Ack
		n.lo.m.mu.Lock()
		got := n.lo.m.peers[n.hi.st.WG].lastDirect
		n.lo.m.mu.Unlock()
		if got != n.wg[1] {
			t.Fatalf("%s: the next rotation's first address is %v, want %v", what, got, n.wg[1])
		}
		n.reset()
		n.rotations(5*time.Minute, Rotate)
		n.wantPath(PathWireGuard)
		if n.bytes[byRelay] != 0 {
			t.Fatalf("%s: %d bytes still go through the relay", what, n.bytes[byRelay])
		}
	}

	// The relay's copy is taken whole after the direct one found the
	// exchange: when that one reads the clock.
	n, resp, how := setup()
	clock, met := n.lo.m.now, false
	n.lo.m.now = func() time.Time {
		if !met {
			met = true
			n.lo.m.handleResp(resp, n.relay[1], true, how)
		}
		return clock()
	}
	n.lo.m.handleResp(resp, n.wg[1], false, how)
	n.lo.m.now = clock
	learned(n, "finished meanwhile")

	// And both at once.
	for range 20 {
		n, resp, how := setup()
		var wg sync.WaitGroup
		for _, from := range []netip.AddrPort{n.relay[1], n.wg[1]} {
			wg.Go(func() { n.lo.m.handleResp(resp, from, from == n.relay[1], how) })
		}
		wg.Wait()
		learned(n, "at once")
	}
}

// Only the response of the exchange that finished last says so, for a few
// seconds, from an address the peer is known at, and only while no direct way
// is known. Anyone can send a copy of it, from anywhere.
func TestLateResponseTeachesLittle(t *testing.T) {
	stranger := netip.MustParseAddrPort("198.51.100.77:41821")
	for _, tc := range []struct {
		what  string
		from  func(n *wgNet) netip.AddrPort
		wait  time.Duration
		spoil bool
		want  bool
	}{
		{"from the peer's address", func(n *wgNet) netip.AddrPort { return n.hi.addr }, 0, false, true},
		{"on WireGuard's path", func(n *wgNet) netip.AddrPort { return n.wg[1] }, 0, false, true},
		{"from a stranger's address", func(n *wgNet) netip.AddrPort { return stranger }, 0, false, false},
		{"through a relay", func(n *wgNet) netip.AddrPort { return n.relay[1] }, 0, false, false},
		{"another message under its id", func(n *wgNet) netip.AddrPort { return n.hi.addr }, 0, true, false},
		{"long after", func(n *wgNet) netip.AddrPort { return n.hi.addr }, 2 * lateResp, false, false},
	} {
		n := newWGNet(t)
		n.path = [2]bool{false, false}
		n.rotations(time.Minute, Rotate) // through the relay
		n.wantPath(PathRelay)
		n.hi.m.mu.Lock()
		resp := bytes.Clone(n.hi.m.peers[n.lo.st.WG].lastResp)
		n.hi.m.mu.Unlock()
		if tc.spoil {
			resp[len(resp)-1] ^= 1
		}
		st := func() (at netip.AddrPort) {
			n.lo.m.mu.Lock()
			defer n.lo.m.mu.Unlock()
			return n.lo.m.peers[n.hi.st.WG].lastDirect
		}
		n.lo.m.mu.Lock()
		n.lo.m.peers[n.hi.st.WG].pskAt = n.lo.now().Add(-tc.wait)
		n.lo.m.mu.Unlock()
		if st().IsValid() {
			t.Fatal("a direct way is known already: the test shows nothing")
		}
		from := tc.from(n)
		n.lo.m.dispatch(resp, from, false, form{})
		idle(n.lo.m)
		if got := st(); got.IsValid() != tc.want || tc.want && got != from {
			t.Errorf("%s: the next rotation's first address is %v, want it learned: %v", tc.what, got, tc.want)
		}
	}
}

// All of this holds for pairs that seal their frames, and nothing of an
// exchange on WireGuard's path is in the clear then: what arrives there is
// opened as at the exchange's own port and answered in the form it came in.
func TestWireGuardsPathWithSealedFrames(t *testing.T) {
	sealPairs(t)
	for _, tc := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"ExchangeFollowsWireGuardsPath", TestExchangeFollowsWireGuardsPath},
		{"WireGuardsPathWithAnOlderClient", TestWireGuardsPathWithAnOlderClient},
		{"WireGuardsPathLearnedFromThePeer", TestWireGuardsPathLearnedFromThePeer},
		{"OwnPortStaysWhereItWorks", TestOwnPortStaysWhereItWorks},
		{"DirectWayIsFoundBehindAFasterRelay", TestDirectWayIsFoundBehindAFasterRelay},
		{"LateResponseTeachesLittle", TestLateResponseTeachesLittle},
		{"PathSaysWhatFinishedTheExchange", TestPathSaysWhatFinishedTheExchange},
		{"WireGuardsPathEnds", TestWireGuardsPathEnds},
		{"WireGuardsPathAfterANetworkChange", TestWireGuardsPathAfterANetworkChange},
		{"ForgedConfirmationsTakeNoPlace", TestForgedConfirmationsTakeNoPlace},
	} {
		t.Run(tc.name, tc.run)
	}
	n := newWGNet(t)
	n.watch = func(way string, f []byte) {
		if !isSealed(f) {
			t.Fatalf("a frame by %s in the clear", way)
		}
	}
	n.rotations(5*time.Minute, Rotate)
	n.wantPath(PathWireGuard)
}

// A pair in which only one side seals (the other's client is older, or its
// map doesn't say yet that this one does) agrees on WireGuard's path as well:
// each exchange goes in the form of the side that started it.
func TestWireGuardsPathWithOneSideThatSeals(t *testing.T) {
	tagPairs(t)
	for i := range 2 {
		n := newWGNet(t)
		old, other := n.nodes[i], n.nodes[1-i]
		old.m.mu.Lock()
		old.m.unsealed = true
		old.m.peers[other.st.WG].Sealed = true // not that it could
		old.m.mu.Unlock()
		n.watch = func(way string, f []byte) {
			if isSealed(f) {
				t.Fatalf("a sealed frame by %s, to or from a client that has none", way)
			}
		}
		n.rotations(5*time.Minute, Rotate)
		n.wantPath(PathWireGuard)
	}
}

// What is kept for that is one exchange per peer, and goes with the peer.
func TestFinishedExchangesAreForgotten(t *testing.T) {
	n := newWGNet(t)
	n.rotations(10*time.Minute, Rotate)
	n.lo.m.mu.Lock()
	kept := len(n.lo.m.done)
	n.lo.m.mu.Unlock()
	if kept != 1 {
		t.Fatalf("%d finished exchanges are kept for one peer", kept)
	}
	n.lo.m.SetPeers(nil)
	n.lo.m.mu.Lock()
	defer n.lo.m.mu.Unlock()
	if len(n.lo.m.done) != 0 {
		t.Fatal("the exchange of a peer that is gone is kept")
	}
}

// A way that carries one direction only finishes no exchange, and neither end
// says it did: the peer's Init arrives there, and a relay carries the rest.
func TestPathSaysWhatFinishedTheExchange(t *testing.T) {
	n := newWGNet(t)
	n.list(false, false)
	n.ports = func(from int) bool { return from == 0 } // only from lo to hi
	n.rotations(5*time.Minute, Rotate)
	n.wantPath(PathRelay)
	n.ports = func(int) bool { return true }
	n.rotations(2*time.Minute, Rotate)
	n.wantPath(PathDirect)
}

// WireGuard's path ends. When it knows (the peer is on a relay again) the
// next rotation goes every other way at once and is no later than any. When
// it doesn't know yet, or when the peer doesn't, the first Init is lost, and
// the retry goes every way: one RetryEvery, as for any address that stopped
// answering.
func TestWireGuardsPathEnds(t *testing.T) {
	n := newWGNet(t)
	n.rotations(2*time.Minute, Rotate)
	n.wantPath(PathWireGuard)
	n.path = [2]bool{false, false}
	n.rotations(5*time.Minute, Rotate)
	n.wantPath(PathRelay)

	n.path = [2]bool{true, true}
	n.rotations(2*time.Minute, Rotate)
	n.wantPath(PathWireGuard)
	n.lossy = true // broken, and neither side has noticed
	n.rotations(5*time.Minute, Rotate+RetryEvery)
	n.wantPath(PathRelay)
	n.lossy = false
	n.rotations(2*time.Minute, Rotate)
	n.wantPath(PathWireGuard)

	for i := range n.path {
		n.path = [2]bool{true, true}
		n.path[i] = false // only the other side still has it
		n.rotations(5*time.Minute, Rotate+RetryEvery)
		n.path = [2]bool{true, true}
		n.rotations(2*time.Minute, Rotate+RetryEvery)
		n.wantPath(PathWireGuard)
	}
}

// After a change of network the peer may not take what comes on WireGuard's
// path until its own WireGuard has this node's new address: the next
// rotation goes every way, and is on time.
func TestWireGuardsPathAfterANetworkChange(t *testing.T) {
	n := newWGNet(t)
	n.rotations(2*time.Minute, Rotate)
	n.wantPath(PathWireGuard)
	n.lossy = true
	n.lo.m.KickAll()
	n.hi.m.KickAll()
	n.rotations(2*Rotate, Rotate)
	n.wantPath(PathRelay)
	n.lossy = false
	n.rotations(2*time.Minute, Rotate)
	n.wantPath(PathWireGuard)
	// And one that changed nothing costs one attempt on every way.
	n.lo.m.KickAll()
	n.hi.m.KickAll()
	n.rotations(2*Rotate, Rotate)
	n.reset()
	n.rotations(2*time.Minute, Rotate)
	n.wantPath(PathWireGuard)
	if n.bytes[byRelay] != 0 {
		t.Fatalf("%d bytes still go through the relay", n.bytes[byRelay])
	}
}

// Confirmations nobody made, under the id of an exchange in progress, take
// no place in the worker's lane, which holds two: the peer's own is not
// dropped for them.
func TestForgedConfirmationsTakeNoPlace(t *testing.T) {
	n := newWGNet(t)
	n.list(true, true)
	forged := 0
	for range 2000 {
		n.tick()
		sent := n.sent
		n.sent = [2][]wire{}
		for from, ws := range sent {
			to, k := n.nodes[1-from], n.nodes[from].st.WG
			for _, w := range ws {
				if w.to != n.wg[1-from] {
					continue
				}
				if typ := frameType(w.frame); typ == keyx.TypeConf || typ == keyx.TypeAck {
					// The worker is busy with something else, and the
					// forged ones come first.
					hold, held := make(chan struct{}), make(chan struct{})
					to.m.work.add(lane{peer: wireguard.PublicKey{9}}, func() { close(held); <-hold })
					<-held
					for i := range 8 {
						f := bytes.Clone(w.frame)
						f[len(f)-1] ^= byte(i + 1)
						f[4] ^= byte(i + 1) // a message of its own to put together
						to.m.InjectWG(k, f)
						forged++
					}
					to.m.work.mu.Lock()
					waiting := len(to.m.work.lanes[lane{peer: k}])
					to.m.work.mu.Unlock()
					if waiting != 0 {
						t.Fatalf("%d forged confirmations wait in the peer's lane", waiting)
					}
					to.m.InjectWG(k, w.frame)
					close(hold)
				} else {
					to.m.InjectWG(k, w.frame)
				}
				idle(to.m)
			}
		}
		if at := n.lo.m.Established(n.hi.st.WG); !at.IsZero() && forged >= 16 {
			break
		}
		n.advance(100 * time.Millisecond)
	}
	if forged < 16 || !n.agreed() {
		t.Fatalf("%d forged confirmations, PSKs agreed: %v", forged, n.agreed())
	}
	for i, x := range n.nodes {
		if d := x.m.work.dropped.Load(); d != 0 {
			t.Fatalf("node %d dropped %d messages", i, d)
		}
	}
}

// What arrives as if on WireGuard's path to one peer and is another's own
// message says nothing of where that other one is. (An address changed
// hands, or somebody wrote it as the source of a message seen elsewhere.)
func TestAnotherPeersPathIsNotLearned(t *testing.T) {
	n := newWGNet(t)
	_, third, _ := manager(t, n.lo.now)
	other := netip.MustParseAddrPort("[fd73:7562:7370::3]:3")
	n.hi.m.SetPeers([]Peer{
		{WG: n.lo.st.WG, SPK: n.lo.st.Public(), Endpoints: []netip.AddrPort{n.relay[0]}, WGPath: n.wg[0]},
		{WG: third.WG, SPK: third.Public(), WGPath: other}})
	for _, f := range frames(sealedInit(t, n.lo.m, n.hi.st)) {
		n.hi.m.InjectWG(third.WG, f)
	}
	idle(n.hi.m)
	n.hi.m.mu.Lock()
	defer n.hi.m.mu.Unlock()
	st := n.hi.m.peers[n.lo.st.WG]
	if st.lastInit.IsZero() {
		t.Fatal("the Init was not taken at all: the test shows nothing")
	}
	if st.heard.IsValid() || st.lastDirect.IsValid() || st.listed(other) {
		t.Fatalf("another peer's path was learned: heard %v, last %v", st.heard, st.lastDirect)
	}
}

// A frame said to be on the path to nobody, or to a peer without one, is
// dropped before anything is kept of it.
func TestInjectWGWithoutAPath(t *testing.T) {
	n := newWGNet(t)
	n.list(true, false) // hi's datapath has no such path
	f := frames(sealedInit(t, n.lo.m, n.hi.st))[0]
	n.hi.m.InjectWG(n.lo.st.WG, f)
	n.hi.m.InjectWG(wireguard.PublicKey{1}, f)
	if total, _ := n.hi.m.frags.size(netip.Addr{}); total != 0 {
		t.Fatalf("%d messages in assembly", total)
	}
}

// Each path is a source of its own, however many peers there are: all the
// virtual addresses are in one /64, and an Init from an address nobody is
// known at costs a scan over every peer, of which a source has four a second.
func TestWireGuardsPathsAreSourcesOfTheirOwn(t *testing.T) {
	hi, his, _ := manager(t)
	is := func(a netip.AddrPort) bool { return a.Port() == 3 }
	hi.SetWGPath(is, func(wireguard.PublicKey) bool { return true })
	const peers = 24
	var ms []*Manager
	var ps []Peer
	for i := range peers {
		m, st, _ := manager(t)
		a := netip.MustParseAddr("fd73:7562:7370::").As16()
		a[15] = byte(i + 1)
		ms = append(ms, m)
		ps = append(ps, Peer{WG: st.WG, SPK: st.Public(), WGPath: netip.AddrPortFrom(netip.AddrFrom16(a), 3)})
	}
	hi.SetPeers(ps)
	for i, m := range ms {
		for _, f := range frames(sealedInit(t, m, his)) {
			hi.InjectWG(ps[i].WG, f)
		}
	}
	hi.mu.Lock()
	defer hi.mu.Unlock()
	for i, p := range ps {
		if hi.peers[p.WG].lastInit.IsZero() {
			t.Fatalf("the Init of peer %d of %d was refused", i+1, peers)
		}
	}
	if len(hi.trials.sources) != 0 {
		t.Fatal("an Init on a peer's own path was looked for among all peers")
	}
}
