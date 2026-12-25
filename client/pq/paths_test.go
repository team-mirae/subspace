// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// A net is two managers joined by a direct path and a relay, each of which
// a test can break. lo holds the lower WireGuard key.
type net2 struct {
	*sim
	virt [2]netip.AddrPort // each node's relay address, as the other sees it (lo, hi)
	mu   sync.Mutex
	sent [2][]wire // what each node handed over, in order

	// direct and relay decide whether a frame arrives: by sender (0 lo,
	// 1 hi) and, for the relay, the message type when the frame shows it
	// (0 otherwise). nil: it arrives.
	direct func(from int) bool
	relay  func(from int, typ byte) bool
	// late: what goes directly arrives after all the relay has to deliver.
	late bool
	// log of what was handed to each path, by message type (first
	// fragments only).
	toDirect, toRelay map[byte]int
}

type wire struct {
	to    netip.AddrPort
	frame []byte
}

func newNet(t *testing.T, endpoints func(direct, relay netip.AddrPort) []netip.AddrPort) *net2 {
	s := newSim(t)
	n := &net2{sim: s, toDirect: map[byte]int{}, toRelay: map[byte]int{},
		virt: [2]netip.AddrPort{netip.MustParseAddrPort("[fd73:7562:7370::1]:2"), netip.MustParseAddrPort("[fd73:7562:7370::2]:2")}}
	isRelay := func(a netip.AddrPort) bool { return a == n.virt[0] || a == n.virt[1] }
	for i, node := range []*simNode{s.lo, s.hi} {
		node.m.SetIsRelay(isRelay)
		node.m.SetVia(func(to netip.AddrPort, frame []byte) bool {
			n.mu.Lock()
			n.sent[i] = append(n.sent[i], wire{to, bytes.Clone(frame)})
			n.mu.Unlock()
			return true
		})
	}
	if endpoints == nil {
		// The relay path first, as the daemon lists them.
		endpoints = func(direct, relay netip.AddrPort) []netip.AddrPort { return []netip.AddrPort{relay, direct} }
	}
	s.lo.m.SetPeers([]Peer{{WG: s.hi.st.WG, SPK: s.hi.st.Public(), Endpoints: endpoints(s.hi.addr, n.virt[1]), RespTag: allTagged, Sealed: allSealed}})
	s.hi.m.SetPeers([]Peer{{WG: s.lo.st.WG, SPK: s.lo.st.Public(), Endpoints: endpoints(s.lo.addr, n.virt[0]), RespTag: allTagged, Sealed: allSealed}})
	return n
}

// frameType is the message type a frame shows: that of single-fragment
// messages and of first fragments, 0 for the rest.
func frameType(f []byte) byte {
	f = inTheClear(f)
	if len(f) > frameHeader && f[7] == 0 {
		return f[frameHeader]
	}
	return 0
}

// pump delivers what was handed over until nothing is in flight.
func (n *net2) pump() {
	nodes := [2]*simNode{n.lo, n.hi}
	var held []func()
	for range 100 {
		n.mu.Lock()
		sent := n.sent
		n.sent = [2][]wire{}
		n.mu.Unlock()
		if len(sent[0]) == 0 && len(sent[1]) == 0 {
			if len(held) == 0 {
				return
			}
			for _, arrive := range held {
				arrive()
			}
			held = nil
			continue
		}
		for from, ws := range sent {
			to := nodes[1-from]
			for _, w := range ws {
				typ := frameType(w.frame)
				switch w.to {
				case to.addr:
					if typ != 0 {
						n.toDirect[typ]++
					}
					if n.direct != nil && !n.direct(from) {
						break
					}
					arrive := func() { to.arrive(w.frame, nodes[from].addr) }
					if n.late {
						held = append(held, arrive)
					} else {
						arrive()
					}
				case n.virt[1-from]:
					if typ != 0 {
						n.toRelay[typ]++
					}
					if n.relay == nil || n.relay(from, typ) {
						inject(to.m, w.frame, n.virt[from])
					}
				}
			}
		}
	}
	n.t.Fatal("messages still in flight after 100 rounds")
}

// run is sim.run on this net's paths.
func (n *net2) run(d time.Duration, cond func() bool) (time.Duration, bool) {
	for el := time.Duration(0); ; el += time.Second {
		n.tick()
		n.pump()
		if cond != nil && cond() {
			return el, true
		}
		if el >= d {
			return d, cond == nil
		}
		n.advance(time.Second)
	}
}

func (n *net2) establish() {
	n.t.Helper()
	if _, ok := n.run(30*time.Second, n.agreed); !ok {
		n.t.Fatal("no PSK established")
	}
}

// What a relay delivers can come in on the socket that has the tunnel's
// packets to read, like what comes on WireGuard's path. Whoever read it goes
// on at once: making an answer, checking one and installing a PSK are left to
// the worker, whichever message of the exchange it is.
func TestRelayedExchangeIsLeftToTheWorker(t *testing.T) {
	t.Parallel()
	n := newNet(t, nil)
	nodes, seen := [2]*simNode{n.lo, n.hi}, map[byte]int{}
	for range 30 {
		n.tick()
		for {
			n.mu.Lock()
			sent := n.sent
			n.sent = [2][]wire{}
			n.mu.Unlock()
			if len(sent[0]) == 0 && len(sent[1]) == 0 {
				break
			}
			for from, ws := range sent {
				to, peer := nodes[1-from], nodes[from].st.WG
				// The worker is busy while the frames come in.
				hold, held := make(chan struct{}), make(chan struct{})
				to.m.work.add(lane{}, func() { close(held); <-hold })
				<-held
				_, before := to.sink.last(peer)
				for _, w := range ws {
					if w.to == n.virt[1-from] { // (no direct path)
						seen[frameType(w.frame)]++
						to.m.Inject(w.frame, n.virt[from])
					}
				}
				n.mu.Lock()
				answers := len(n.sent[1-from])
				n.mu.Unlock()
				_, after := to.sink.last(peer)
				close(hold)
				if answers != 0 || after != before {
					t.Fatalf("whoever brought the relay's frames sent %d frames and installed %d PSKs", answers, after-before)
				}
				idle(to.m)
			}
		}
		if n.agreed() {
			break
		}
		n.advance(time.Second)
	}
	if !n.agreed() {
		t.Fatal("no PSK established")
	}
	for _, typ := range []byte{TypeInitAuth, respType(), keyx.TypeConf, keyx.TypeAck} {
		if seen[typ] == 0 {
			t.Errorf("no message of type %d came through the relay", typ)
		}
	}
}

// minRotations is the fewest PSKs a pair installs in d when no PSK gets
// older than within.
func minRotations(d, within time.Duration) int { return int(d/within) - 1 }

// rotations runs for d and checks that the pair never fails closed and the
// PSK is replaced on time throughout. It returns the number of PSKs
// installed on lo.
func (n *net2) rotations(d time.Duration, within time.Duration) int {
	n.t.Helper()
	_, before := n.lo.sink.last(n.hi.st.WG)
	for el := time.Duration(0); el < d; el += time.Second {
		n.tick()
		n.pump()
		for _, x := range [][2]*simNode{{n.lo, n.hi}, {n.hi, n.lo}} {
			if x[0].m.FailedClosed(x[1].st.WG) {
				n.t.Fatalf("failed closed after %v", el)
			}
			if age := x[0].now().Sub(x[0].m.Established(x[1].st.WG)); age > within {
				n.t.Fatalf("after %v a PSK is %v old: the rotation is %v late", el, age, age-Rotate)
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

// Findings #97: a relay that carried one exchange got every later attempt
// to itself (a rotation went only to where the peer last answered, the
// relay's address, and each response set the retry count back). A relay
// that then passed Init and Resp2 and dropped InitConf or Ack kept the
// pair from agreeing until it failed closed, although the direct path
// worked: none of 98 attempts went to it.
func TestRelayCannotKeepTheExchange(t *testing.T) {
	t.Parallel()
	n := newNet(t, nil)
	// At first only the relay works, and it is honest.
	n.direct = func(int) bool { return false }
	n.establish()
	if n.rotations(5*time.Minute, Rotate+RetryEvery) < minRotations(5*time.Minute, Rotate+RetryEvery) {
		t.Fatal("no rotation through the relay")
	}
	// The direct path comes up. The relay turns: it passes Inits and
	// responses and drops the confirmations.
	n.direct = nil
	n.relay = func(_ int, typ byte) bool { return typ != keyx.TypeConf && typ != keyx.TypeAck }
	clear(n.toDirect)
	// The rotation that is due must complete over the direct path, and
	// every one after it.
	if got := n.rotations(30*time.Minute, Rotate+2*RetryEvery); got < minRotations(30*time.Minute, Rotate+2*RetryEvery) {
		t.Fatalf("%d rotations in 30 minutes with a working direct path", got)
	}
	if n.toDirect[TypeInitAuth] == 0 {
		t.Fatal("no Init went to the peer's direct address")
	}
	// Once the peer has answered directly, the relay is left out.
	clear(n.toRelay)
	n.rotations(10*time.Minute, Rotate+2*RetryEvery)
	if n.toRelay[TypeInitAuth] != 0 || n.toRelay[respType()] != 0 {
		t.Fatalf("the relay still got %d Inits and %d responses of a pair that answers directly", n.toRelay[TypeInitAuth], n.toRelay[respType()])
	}
}

// With both paths working from the start the relay's copy may be the first
// to arrive: the exchange still learns the direct path, and rotations use
// it alone.
func TestRotationPrefersTheDirectPath(t *testing.T) {
	t.Parallel()
	n := newNet(t, nil)
	n.establish()
	clear(n.toRelay)
	clear(n.toDirect)
	if got := n.rotations(10*time.Minute, Rotate+RetryEvery); got < minRotations(10*time.Minute, Rotate+RetryEvery) {
		t.Fatalf("%d rotations in 10 minutes", got)
	}
	if n.toRelay[TypeInitAuth]+n.toRelay[respType()]+n.toRelay[keyx.TypeConf]+n.toRelay[keyx.TypeAck] != 0 {
		t.Fatalf("rotations of a pair with a working direct path went through the relay: %v", n.toRelay)
	}
	if due := int(10 * time.Minute / Rotate); n.toDirect[TypeInitAuth] > due+1 {
		t.Fatalf("%d Inits for %d rotations: a rotation's first attempt goes to one address", n.toDirect[TypeInitAuth], due)
	}
	// The direct path dies: the first attempt of the next rotation is
	// lost, and the retry goes to every path, the relay among them.
	n.direct = func(int) bool { return false }
	if got := n.rotations(10*time.Minute, Rotate+2*RetryEvery); got < minRotations(10*time.Minute, Rotate+2*RetryEvery) {
		t.Fatalf("%d rotations in 10 minutes after the direct path died", got)
	}
	// From then on a rotation goes to the relay and the direct addresses
	// together: never to the relay alone while the peer has others.
	clear(n.toRelay)
	clear(n.toDirect)
	n.rotations(10*time.Minute, Rotate+RetryEvery)
	if n.toRelay[TypeInitAuth] == 0 || n.toDirect[TypeInitAuth] < n.toRelay[TypeInitAuth] {
		t.Fatalf("Inits by path: %d to the relay, %d to the direct address", n.toRelay[TypeInitAuth], n.toDirect[TypeInitAuth])
	}
}

// A rotation with a peer that only the relay reaches goes to the relay and to
// one of the peer's addresses, each of them in turn: an Init is several
// kilobytes at every address, and there is a rotation every 30 s for as long
// as the two are relayed. An address that begins to work is found when its
// turn comes, wherever in the list it is.
func TestRelayedRotationTriesOneAddressAtATime(t *testing.T) {
	t.Parallel()
	dead := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.71:41821"), netip.MustParseAddrPort("192.0.2.72:41821"), netip.MustParseAddrPort("192.0.2.73:41821")}
	n := newNet(t, func(direct, relay netip.AddrPort) []netip.AddrPort {
		return append(slices.Clone(dead), direct, relay)
	})
	inits := map[netip.AddrPort]int{}
	for i, node := range []*simNode{n.lo, n.hi} {
		node.m.SetVia(func(to netip.AddrPort, frame []byte) bool {
			n.mu.Lock()
			defer n.mu.Unlock()
			if frameType(frame) == TypeInitAuth {
				inits[to]++
			}
			n.sent[i] = append(n.sent[i], wire{to, bytes.Clone(frame)})
			return true
		})
	}
	n.direct = func(int) bool { return false }
	n.establish()
	clear(inits)
	got := n.rotations(20*time.Minute, Rotate+RetryEvery)
	if got < minRotations(20*time.Minute, Rotate+RetryEvery) {
		t.Fatalf("%d rotations in 20 minutes", got)
	}
	each, sum := append(slices.Clone(dead), n.hi.addr), 0
	for _, a := range each {
		if sum += inits[a]; inits[a] < got/len(each)-1 {
			t.Errorf("%d Inits to %v in %d rotations: it doesn't get its turn", inits[a], a, got)
		}
	}
	if via := inits[n.virt[1]]; via < got || sum > via {
		t.Fatalf("%d rotations: %d Inits through the relay, %d to the peer's %d addresses", got, via, sum, len(each))
	}
	// After a change of network the first attempt goes to several at once, and
	// so does a retry.
	clear(inits)
	n.lo.m.KickAll()
	n.rotations(RetryEvery, Rotate+RetryEvery)
	if inits[n.virt[1]] != 1 || len(inits) != maxTargets {
		t.Fatalf("Inits after a change of network: %v, want one to each of %d places", inits, maxTargets)
	}
	clear(inits)
	n.relay = func(int, byte) bool { return false }
	n.run(Rotate+RetryEvery, func() bool { return inits[n.virt[1]] == 2 })
	n.relay = nil
	if len(inits) < maxTargets {
		t.Fatalf("Inits of a rotation and its first retry: %v, want them to go to %d places", inits, maxTargets)
	}
	n.run(RetryEvery, nil)
	// The last one begins to work.
	n.direct = nil
	n.rotations(time.Duration(len(each)+1)*Rotate, Rotate+RetryEvery)
	clear(inits)
	got = n.rotations(10*time.Minute, Rotate+RetryEvery)
	if inits[n.hi.addr] < got || len(inits) != 1 {
		t.Fatalf("Inits in %d rotations after an address began to work: %v, want all of them there", got, inits)
	}
}

// Two nodes behind NATs that WireGuard has connected: an Init gets in only
// where the other side sent one, to the right address, less than half a minute
// before. WireGuard's packets say which address that is. If each side only went
// through its own list, the two could try the right ones at different times for
// good: with four addresses each, three pairs in four did. Whatever each of
// them did before, they meet.
func TestRelayedPairBehindTwoNATsGoesDirect(t *testing.T) {
	dead := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.71:41821"), netip.MustParseAddrPort("192.0.2.72:41821"), netip.MustParseAddrPort("192.0.2.73:41821")}
	for ahead := range 3 * (len(dead) + 1) {
		n := newNet(t, func(direct, relay netip.AddrPort) []netip.AddrPort {
			return append(slices.Clone(dead), direct, relay)
		})
		n.direct = func(int) bool { return false }
		n.establish()
		n.rotations(3*Rotate, Rotate+RetryEvery)
		n.hi.m.mu.Lock()
		st := n.hi.m.peers[n.lo.st.WG]
		st.turn, st.likely = st.turn+ahead/3, ahead%3
		n.hi.m.mu.Unlock()
		// WireGuard gets through first. The two take turns in starting the
		// exchanges from then on: if one started all of them, the other would
		// send nothing that opens its own NAT.
		nodes := [2]*simNode{n.lo, n.hi}
		for i, node := range nodes {
			peer := nodes[1-i]
			node.m.SetLive(map[wireguard.PublicKey]netip.Addr{peer.st.WG: peer.addr.Addr()})
		}
		n.rotations(3*Rotate, Rotate+RetryEvery)
		lastOut := [2]time.Time{}
		n.direct = func(from int) bool {
			now := n.lo.now()
			lastOut[from] = now
			return !lastOut[1-from].IsZero() && now.Sub(lastOut[1-from]) < 30*time.Second
		}
		n.rotations(6*Rotate, Rotate+RetryEvery)
		clear(n.toRelay)
		n.rotations(10*time.Minute, Rotate+RetryEvery)
		if len(n.toRelay) > 0 {
			t.Errorf("one side %d turns ahead: messages through the relay in 10 minutes, by type: %v", ahead, n.toRelay)
		}
	}
}

// A peer with no address of its own is reached through the relay alone.
func TestRelayOnlyPeer(t *testing.T) {
	t.Parallel()
	n := newNet(t, func(_, relay netip.AddrPort) []netip.AddrPort { return []netip.AddrPort{relay} })
	n.direct = func(int) bool { return false }
	n.establish()
	if got := n.rotations(10*time.Minute, Rotate+RetryEvery); got < minRotations(10*time.Minute, Rotate+RetryEvery) {
		t.Fatalf("%d rotations in 10 minutes through the relay", got)
	}
	if len(n.toDirect) != 0 {
		t.Fatalf("frames to a direct address nobody listed: %v", n.toDirect)
	}
}

// Without SetIsRelay the manager learns a relay address from what arrives
// through it, and still doesn't leave a rotation to the relay alone.
func TestRelayAddressLearned(t *testing.T) {
	t.Parallel()
	n := newNet(t, nil)
	n.lo.m.SetIsRelay(nil)
	n.hi.m.SetIsRelay(nil)
	n.direct = func(int) bool { return false }
	n.establish()
	n.rotations(5*time.Minute, Rotate+2*RetryEvery)
	n.direct = nil
	n.relay = func(_ int, typ byte) bool { return typ != keyx.TypeConf && typ != keyx.TypeAck }
	if got := n.rotations(20*time.Minute, Rotate+2*RetryEvery); got < minRotations(20*time.Minute, Rotate+2*RetryEvery) {
		t.Fatalf("%d rotations in 20 minutes", got)
	}
}

// Findings #101: what a node sends through a relay is charged to its share
// of the relay's daily cap, and a peer could draw a response a second. Per
// peer, responses through a relay are a burst of three and then one in ten
// seconds; over a direct path every Init is still answered.
func TestRelayAnswersAreLimited(t *testing.T) {
	t.Parallel()
	n := newNet(t, nil)
	n.establish()
	// hi's peer lo misbehaves: a fresh, valid Init a second, never
	// confirmed, by both paths.
	clear(n.toRelay)
	clear(n.toDirect)
	const seconds = 120
	for range seconds {
		n.advance(time.Second)
		init := sealedInit(t, n.lo.m, n.hi.st)
		for _, f := range frames(init) {
			inject(n.hi.m, f, n.virt[0])
		}
		for _, f := range frames(init) {
			n.hi.arrive(f, n.lo.addr)
		}
		n.mu.Lock()
		sent := n.sent[1]
		n.sent[1] = nil
		n.mu.Unlock()
		for _, w := range sent {
			if typ := frameType(w.frame); typ == respType() {
				if w.to == n.virt[0] {
					n.toRelay[typ]++
				} else {
					n.toDirect[typ]++
				}
			}
		}
	}
	if got, most := n.toRelay[respType()], relayRespBurst+seconds/int(relayEvery/time.Second)+1; got > most {
		t.Fatalf("%d responses through the relay in %d s, want %d at most", got, seconds, most)
	}
	if got := n.toRelay[respType()]; got < relayRespBurst+seconds/int(relayEvery/time.Second)-2 {
		t.Fatalf("only %d responses through the relay in %d s: an honest retry would starve", got, seconds)
	}
	if got := n.toDirect[respType()]; got < seconds-1 {
		t.Fatalf("%d of %d Inits answered over the direct path, which no limit applies to", got, seconds)
	}
}

// Our own Inits through a relay are limited too: a peer's messages bring
// attempts forward (they set the backoff back), so it decides how often we
// try.
func TestRelayInitsAreLimited(t *testing.T) {
	n := newNet(t, func(_, relay netip.AddrPort) []netip.AddrPort { return []netip.AddrPort{relay} })
	n.direct = func(int) bool { return false }
	n.relay = func(int, byte) bool { return false } // nothing gets through: lo keeps trying
	const seconds = 300
	for range seconds {
		n.lo.m.Seen(n.hi.st.WG) // "the peer is there", every second
		n.tick(n.lo)
		n.pump()
		n.advance(time.Second)
	}
	if got, most := n.toRelay[TypeInitAuth], relayInitBurst+seconds/int(relayEvery/time.Second)+1; got > most {
		t.Fatalf("%d Inits through the relay in %d s, want %d at most", got, seconds, most)
	}
	if n.toRelay[TypeInitAuth] < seconds/int(relayEvery/time.Second)-2 {
		t.Fatalf("only %d Inits through the relay in %d s", n.toRelay[TypeInitAuth], seconds)
	}
}

// Findings P2: only the lower-key side started a rotation. When it sits on
// a public address and the peer behind a NAT that forgets the PQ port's
// mapping between two rotations, its Init goes nowhere; the pair failed
// closed at every MaxPSKAge, when both start over and the NAT'd side's
// Init opens the way. Now the other side starts the rotation when it is a
// few seconds late, and the lower-key side sends its own Init down the
// path that Init just opened.
func TestRotationBehindAShortLivedNATMapping(t *testing.T) {
	for _, mapping := range []time.Duration{Rotate / 4, Rotate / 2, Rotate - time.Second} {
		t.Run(mapping.String(), func(t *testing.T) {
			t.Parallel()
			n := newNet(t, func(direct, _ netip.AddrPort) []netip.AddrPort { return []netip.AddrPort{direct} })
			// hi is behind the NAT: what lo sends arrives only if hi sent
			// something within the mapping's lifetime.
			var lastOut time.Time
			n.direct = func(from int) bool {
				if from == 1 {
					lastOut = n.hi.now()
					return true
				}
				return !lastOut.IsZero() && n.hi.now().Sub(lastOut) < mapping
			}
			n.establish()
			within := Rotate + lateStart + 3*time.Second
			if got := n.rotations(40*time.Minute, within); got < minRotations(40*time.Minute, within) {
				t.Fatalf("mapping kept %v: %d rotations in 40 minutes", mapping, got)
			}
		})
	}
}

// With a mapping that outlives the rotation interval the lower-key side's
// Init arrives, and the other side never has to start.
func TestOtherSideWaitsForTheDesignatedOne(t *testing.T) {
	t.Parallel()
	n := newNet(t, func(direct, _ netip.AddrPort) []netip.AddrPort { return []netip.AddrPort{direct} })
	n.establish()
	n.hi.m.mu.Lock()
	n.hi.m.peers[n.lo.st.WG].lastAttempt = time.Time{}
	n.hi.m.mu.Unlock()
	n.rotations(20*time.Minute, Rotate+RetryEvery)
	n.hi.m.mu.Lock()
	started := !n.hi.m.peers[n.lo.st.WG].lastAttempt.IsZero()
	n.hi.m.mu.Unlock()
	if started {
		t.Fatal("the side that doesn't hold the lower key started a rotation the other made on time")
	}
}

// Of two nodes often only one can reach the other: one has a public address,
// and the other is behind a NAT. Where the one that can't holds the lower key,
// every exchange needed the relay, although WireGuard's packets went directly.
// Now the other one starts them, and the relay sees none. Where neither can,
// it carries about as many as before; and where the lower-key side can, or
// WireGuard needs the relay too, the other starts none.
func TestTheSideThatReachesTheOtherStarts(t *testing.T) {
	const span = 20 * time.Minute
	for _, c := range []struct {
		name                 string
		loReaches, hiReaches bool // the other's exchange port, unasked
		wg, late             bool // WireGuard's path is direct; the relay is faster
		relayed, hiStarts    bool // what is to be
	}{
		{"hi behind a NAT", false, true, true, false, false, true},
		{"hi behind a NAT, faster relay", false, true, true, true, false, true},
		{"lo behind a NAT", true, false, true, false, false, false},
		{"neither", false, false, true, false, true, true},
		{"WireGuard relayed", false, true, false, false, true, false},
	} {
		// One end at the most is on the userspace datapath (two would have their
		// exchanges on WireGuard's path). As the daemon has it, that end has such
		// a path for every peer, also for one that takes no exchange there.
		for user, datapath := range []string{"lo userspace", "hi userspace", "kernel"} {
			t.Run(c.name+"/"+datapath, func(t *testing.T) {
				t.Parallel()
				n := newNet(t, nil)
				n.late = c.late
				nodes := [2]*simNode{n.lo, n.hi}
				for i, node := range nodes {
					peer := nodes[1-i]
					if c.wg {
						node.m.SetLive(map[wireguard.PublicKey]netip.Addr{peer.st.WG: peer.addr.Addr()})
					}
					if i == user {
						onWG := func(a netip.AddrPort) bool { return a.Port() == 3 }
						node.m.SetWGPath(onWG, func(wireguard.PublicKey) bool { return c.wg })
						node.m.SetPeers([]Peer{{WG: peer.st.WG, SPK: peer.st.Public(), Endpoints: []netip.AddrPort{n.virt[1-i], peer.addr},
							WGPath: netip.AddrPortFrom(n.virt[1-i].Addr(), 3), RespTag: allTagged, Sealed: allSealed}})
					}
				}
				// What a node sends to one it can't reach arrives only as an answer:
				// within 20 s of something the other sent there.
				reaches, lastOut := [2]bool{c.loReaches, c.hiReaches}, [2]time.Time{}
				n.direct = func(from int) bool {
					now := n.lo.now()
					lastOut[from] = now
					return reaches[from] || reaches[1-from] && !lastOut[1-from].IsZero() && now.Sub(lastOut[1-from]) < 20*time.Second
				}
				n.establish()
				n.rotations(3*Rotate, Rotate+RetryEvery) // to find out
				clear(n.toRelay)
				clear(n.toDirect)
				n.hi.m.mu.Lock()
				n.hi.m.peers[n.lo.st.WG].lastAttempt = time.Time{}
				n.hi.m.mu.Unlock()
				got := n.rotations(span, Rotate+RetryEvery)
				if most := int(span/(Rotate-leadBy)) + 1; got < minRotations(span, Rotate+time.Second) || got > most {
					t.Errorf("%d rotations in %v, want about one every %v", got, span, Rotate)
				}
				n.hi.m.mu.Lock()
				started := !n.hi.m.peers[n.lo.st.WG].lastAttempt.IsZero()
				n.hi.m.mu.Unlock()
				if started != c.hiStarts {
					t.Errorf("the side with the higher key started exchanges: %v, want %v", started, c.hiStarts)
				}
				via := 0
				for _, k := range n.toRelay {
					via += k
				}
				if c.relayed && n.toRelay[TypeInitAuth] < got || !c.relayed && via > 0 {
					t.Errorf("%d rotations: %d messages through the relay (%v)", got, via, n.toRelay)
				}
			})
		}
	}
}

// The tie-break of crossing exchanges with the late start in play: under
// loss on every message, and whichever side starts, the two ends never stay
// on different PSKs once messages get through again.
func TestLateStartCrossingsEndWithOnePSK(t *testing.T) {
	seeds := uint64(12)
	if allSealed {
		seeds = 3 // the same course of events as without; it only takes long
	}
	for seed := uint64(1); seed <= seeds; seed++ {
		t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewPCG(seed, 7))
			n := newNet(t, func(direct, _ netip.AddrPort) []netip.AddrPort { return []netip.AddrPort{direct} })
			n.establish()
			lossy := true
			loss := 0.1 + 0.05*float64(seed%8)
			n.direct = func(int) bool { return !lossy || rng.Float64() >= loss }
			mismatches := 0
			for el := 0; el < 45*60; el++ {
				// The second half hour, messages get through.
				if el == 30*60 {
					lossy = false
				}
				n.tick()
				n.pump()
				pl, _ := n.lo.sink.last(n.hi.st.WG)
				ph, _ := n.hi.sink.last(n.lo.st.WG)
				estL, estH := !n.lo.m.Established(n.hi.st.WG).IsZero(), !n.hi.m.Established(n.lo.st.WG).IsZero()
				if estL && estH && pl != ph {
					mismatches++
				} else {
					mismatches = 0
				}
				// With no loss a difference can't outlast the retries of
				// whoever holds the older PSK.
				if !lossy && mismatches > int(maxRetryEvery/time.Second)+30 {
					t.Fatalf("the two ends are established with different PSKs for %d s with no loss", mismatches)
				}
				n.advance(time.Second)
			}
			if !n.agreed() {
				t.Fatalf("loss %.0f%%: no common PSK 15 minutes after the loss ended", loss*100)
			}
		})
	}
}

// The crossing that the late start adds, message by message: the lower
// side's Init is lost (or went to an address the peer has left), the
// higher side starts late, and its Init reaches the lower side while that
// side's own exchange is in flight. The lower side doesn't answer it; it
// sends its own Init to where the peer's came from, and that exchange is
// the one both ends finish.
func TestLateStartCrossing(t *testing.T) {
	c := newCrossing(t)
	c.lo.SetPeers([]Peer{c.peerHi})
	c.hi.SetPeers([]Peer{c.peerLo})
	waitFor(t, func() bool { return c.qLo.n() == initFrags && c.qHi.n() == initFrags })
	c.qLo.drain() // lo's Init is lost
	initHi := c.qHi.drain()
	// hi's Init arrives from an address lo didn't know (a new NAT mapping).
	moved := netip.MustParseAddrPort("192.0.2.2:7777")
	for _, f := range initHi {
		inject(c.lo, f, moved)
	}
	again := c.qLo.drain()
	if len(again) != initFrags || frameType(again[0]) != TypeInitAuth {
		t.Fatalf("the lower side sent %d frames on the peer's Init, want its own Init again", len(again))
	}
	respHi := c.toHi(again) // hi answers lo's Init
	if len(respHi) == 0 || frameType(respHi[0]) != respType() {
		t.Fatal("the higher side didn't answer the lower side's Init")
	}
	confLo := c.toLo(respHi)
	ackHi := c.toHi(confLo)
	c.toLo(ackHi)
	c.agree(t)
	// hi's own exchange is over: a response to it changes nothing.
	c.hi.mu.Lock()
	pending := c.hi.peers[c.sLo.WG].pending
	c.hi.mu.Unlock()
	if pending != nil {
		t.Fatal("the higher side's own exchange is still pending after it took the lower side's")
	}
	// The same copy of the peer's Init again doesn't draw another.
	for _, f := range initHi {
		inject(c.lo, f, moved)
	}
	if n := c.qLo.n(); n != 0 {
		t.Fatalf("a second copy of the peer's Init drew %d more frames", n)
	}
}

// Findings #46: a PSK that ends without a successor only changed the next
// handshake; the sessions agreed under it ran on for up to three minutes.
// The manager says when it failed closed, so the caller can drop them.
func TestFailClosedIsReported(t *testing.T) {
	s := newSim(t)
	var mu sync.Mutex
	var order []string
	note := func(what string) { mu.Lock(); order = append(order, what); mu.Unlock() }
	peer := s.hi.st.WG
	s.lo.m.SetOnFailClosed(func(k wireguard.PublicKey) {
		if k != peer {
			t.Errorf("fail-closed reported for another peer")
		}
		if psk, _ := s.lo.sink.last(peer); psk.IsZero() {
			t.Errorf("fail-closed reported before a PSK was installed")
		}
		note("dropped")
	})
	s.establish()
	s.run(5*time.Minute, nil)
	mu.Lock()
	if len(order) != 0 {
		t.Fatalf("fail-closed reported while PSKs rotate: %v", order)
	}
	mu.Unlock()
	good, n0 := s.lo.sink.last(peer)

	// The peer goes silent: at MaxPSKAge the PSK is replaced and the
	// caller told, once.
	s.lost = [2]bool{true, true}
	s.run(MaxPSKAge+time.Minute, nil, s.lo)
	psk, n1 := s.lo.sink.last(peer)
	mu.Lock()
	if len(order) != 1 || n1 != n0+1 || psk == good {
		t.Fatalf("after the PSK expired: %d reports, %d installs", len(order), n1-n0)
	}
	mu.Unlock()

	// The peer comes back, then its static key changes: again.
	s.lost = [2]bool{}
	s.lo.m.KickAll()
	if _, ok := s.run(time.Minute, s.agreed); !ok {
		t.Fatal("no PSK after the peer came back")
	}
	mu.Lock()
	if len(order) != 1 {
		t.Fatalf("an ordinary install was reported as failing closed: %v", order)
	}
	mu.Unlock()
	other, _ := keyx.GenerateStatic(peer)
	s.lo.m.SetPeers([]Peer{{WG: peer, SPK: other.Public()}})
	s.tick(s.lo)
	mu.Lock()
	defer mu.Unlock()
	if len(order) != 2 {
		t.Fatalf("a changed static key: %d reports in all, want 2", len(order))
	}
}

// RotationDue is when the datapath can expect the next install.
func TestRotationDue(t *testing.T) {
	s := newSim(t)
	if !s.lo.m.RotationDue(s.hi.st.WG).IsZero() {
		t.Fatal("a rotation is due before there is a PSK")
	}
	s.establish()
	into := Rotate / 2
	s.run(into, nil)
	for _, n := range []*simNode{s.lo, s.hi} {
		other := s.hi
		if n == s.hi {
			other = s.lo
		}
		due := n.m.RotationDue(other.st.WG)
		if d := due.Sub(n.now()); d < Rotate-into-2*time.Second || d > Rotate-into+2*time.Second {
			t.Fatalf("%v into a PSK the rotation is due in %v", into, d)
		}
	}
	var unknown wireguard.PublicKey
	if !s.lo.m.RotationDue(unknown).IsZero() {
		t.Fatal("a rotation is due for a peer nobody knows")
	}
}
