// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

var (
	lanAP, cableAP = ap("192.168.1.2:41820"), ap("10.0.9.2:41820")
	lanIP, cableIP = lanAP.Addr(), cableAP.Addr()
)

// orderSim is a sim whose routes answer probes as up says.
type orderSim struct {
	*sim
	up     map[netip.AddrPort]bool
	probed map[netip.AddrPort]int
}

func newOrderSim(t *testing.T) *orderSim {
	s := &orderSim{newSim(t, []netip.AddrPort{lanAP, cableAP}, "aws"), map[netip.AddrPort]bool{lanAP: true, cableAP: true}, map[netip.AddrPort]int{}}
	s.p.punches = true
	s.handshake()
	return s
}

// step is one second with data in it, answered if the route in use works.
func (s *orderSim) step(n int) {
	for range n {
		s.tick(true, s.up[s.st.Endpoint])
		for _, r := range s.p.RouteRounds(s.now)[s.k] {
			s.probed[r]++
			s.p.asked(s.k, r, s.now)
			if s.up[r] {
				s.p.answered(s.k, r, time.Millisecond, s.now.Add(time.Millisecond))
			}
		}
	}
}

func (s *orderSim) order(a ...netip.Addr) {
	s.p.SetOrders(map[Key][]netip.Addr{s.k: a}, s.now)
}

func TestNoOrderMovesNothing(t *testing.T) {
	s := newOrderSim(t)
	s.step(300)
	if len(s.moves) != 0 || s.st.Endpoint != lanAP {
		t.Fatalf("moved to %v", s.moves)
	}
	if n := s.probed[cableAP]; n < 4 || n > 6 {
		t.Errorf("the other route was asked %d times in five minutes, want once a minute", n)
	}
	if !s.mayRoam(s.k, cableAP) || !s.mayRoam(s.k, s.virt()) {
		t.Error("a peer without an order is held")
	}
	// Nothing is asked of a peer nothing is said to.
	s.probed = map[netip.AddrPort]int{}
	for range 300 {
		s.tick(false, false)
		if r := s.p.RouteRounds(s.now); s.now.Sub(s.pp().lastTx) > idleAfter && len(r) > 0 {
			t.Fatalf("an idle peer is asked: %v", r)
		}
	}
}

func TestOrderIsTakenAtOnce(t *testing.T) {
	s := newOrderSim(t)
	s.step(5)
	s.order(cableIP, lanIP)
	s.step(2)
	if s.st.Endpoint != cableAP {
		t.Fatalf("at %v two seconds after the order", s.st.Endpoint)
	}
	s.step(120)
	if len(s.moves) != 1 {
		t.Fatalf("moves: %v", s.moves)
	}
	r := s.p.Routes(s.k, s.st.Endpoint, s.now)
	if len(r) != 2 || r[0].Addr != cableAP || r[0].Order != 1 || !r[0].InUse || !r[0].Answers || r[1].Order != 2 || r[1].InUse {
		t.Fatalf("routes: %+v", r)
	}
	// An address the peer doesn't have changes nothing.
	s.order(netip.MustParseAddr("10.9.9.9"), cableIP)
	s.step(10)
	if len(s.moves) != 1 {
		t.Fatalf("moves: %v", s.moves)
	}
}

func TestOrderLeavesARouteThatFailsAndReturns(t *testing.T) {
	s := newOrderSim(t)
	s.order(cableIP, lanIP)
	s.step(10)
	s.up[cableAP] = false
	s.step(8)
	if s.st.Endpoint != lanAP {
		t.Fatalf("at %v eight seconds after the cable was cut", s.st.Endpoint)
	}
	for _, m := range s.moves {
		if IsVirtual(m) {
			t.Fatal("went to the relay with a direct route that works")
		}
	}
	// Back, but not before it has answered for a while, and later each time.
	var took []int
	for range 3 {
		s.up[cableAP] = true
		n := 0
		for ; s.st.Endpoint != cableAP && n < 400; n++ {
			s.step(1)
		}
		took = append(took, n)
		s.up[cableAP] = false
		s.step(10)
		if s.st.Endpoint != lanAP {
			t.Fatalf("at %v", s.st.Endpoint)
		}
	}
	if took[0] < 9 || took[1] < took[0]*3/2 || took[2] < took[1]*3/2 || took[2] == 400 {
		t.Fatalf("back on the cable after %v seconds", took)
	}
}

// One lost probe is no reason to leave, nor are several while the peer is
// still heard.
func TestOrderBearsLoss(t *testing.T) {
	s := newOrderSim(t)
	s.order(cableIP, lanIP)
	s.step(10)
	n := len(s.moves)
	for range 200 {
		s.tick(true, true)
		for i, r := range s.p.RouteRounds(s.now)[s.k] {
			s.p.asked(s.k, r, s.now)
			if (s.now.Unix()/4)%3 != 0 || i > 0 {
				s.p.answered(s.k, r, time.Millisecond, s.now)
			}
		}
	}
	if len(s.moves) != n || s.st.Endpoint != cableAP {
		t.Fatalf("moves: %v", s.moves)
	}
}

// What takes a route further down doesn't take this node there while its own
// works; with the route gone, it does.
func TestOrderHoldsAgainstRoaming(t *testing.T) {
	s := newOrderSim(t)
	s.order(cableIP, lanIP)
	s.step(5)
	other := ap("203.0.113.9:1000")
	if s.mayRoam(s.k, lanAP) || s.mayRoam(s.k, s.virt()) || s.mayRoam(s.k, other) {
		t.Error("roams off the cable")
	}
	if !s.mayRoam(s.k, cableAP) || !s.mayRoam(s.k, netip.AddrPortFrom(netip.AddrFrom16(cableIP.As16()), 9)) {
		t.Error("the cable itself is refused")
	}
	if !s.mayRoam(Key{77}, lanAP) || !(*Paths)(nil).MayRoam(s.k, lanAP) {
		t.Error("another peer is held")
	}
	s.up[cableAP] = false
	s.step(8)
	s.order(cableIP) // on the LAN, which is not in it
	s.step(1)
	if s.st.Endpoint != lanAP || !s.mayRoam(s.k, other) {
		t.Errorf("at %v, held there", s.st.Endpoint)
	}
}

func TestOrderedAddresses(t *testing.T) {
	pp := &pathPeer{raw: aps("10.0.0.1:1", "10.0.0.2:1", "[fd00::1]:1"), order: []netip.Addr{netip.MustParseAddr("fd00::1"), netip.MustParseAddr("10.0.0.2")}}
	// (arrange left the IPv6 one out.)
	use, all := pp.ordered(aps("10.0.0.1:1", "10.0.0.2:1"))
	if want := aps("10.0.0.2:1", "10.0.0.1:1"); !slices.Equal(use, want) {
		t.Errorf("tried: %v, want %v", use, want)
	}
	if want := aps("[fd00::1]:1", "10.0.0.2:1", "10.0.0.1:1"); !slices.Equal(all, want) {
		t.Errorf("asked: %v, want %v", all, want)
	}
}

func (s *orderSim) mayRoam(k Key, from netip.AddrPort) bool { return s.p.mayRoam(k, from, s.now) }

// hear is a packet of the peer's that came from from: the device goes there if
// it may.
func (s *orderSim) hear(from netip.AddrPort) {
	s.st.RxBytes += 92
	if s.mayRoam(s.k, from) {
		s.st.Endpoint = from
	}
}

// look is a second in which this node sends or doesn't, and nothing comes.
func (s *orderSim) look(send bool) {
	s.tick(send, false)
	for _, r := range s.p.RouteRounds(s.now)[s.k] {
		s.probed[r]++
		s.p.asked(s.k, r, s.now)
		if s.up[r] {
			s.p.answered(s.k, r, time.Millisecond, s.now.Add(time.Millisecond))
		}
	}
}

// onCable is a sim whose peer is on the first route of its order.
func onCable(t *testing.T) *orderSim {
	s := newOrderSim(t)
	s.order(cableIP, lanIP)
	s.step(20)
	if s.st.Endpoint != cableAP {
		t.Fatalf("at %v", s.st.Endpoint)
	}
	return s
}

// Too little is said for the routes to be asked: the cable is pulled, and the
// peer's questions come over the LAN. They used to be answered on the cable for
// good.
func TestOrderDoesNotHoldAQuietPeer(t *testing.T) {
	for _, every := range []int{2, 10, 30} {
		s := onCable(t)
		for range 60 {
			s.look(false)
		}
		s.up[cableAP] = false
		lost := 0
		for i := range 1800 {
			if i%every == 0 {
				s.hear(lanAP)
				if s.st.Endpoint == cableAP {
					lost++
				}
			}
			s.look(i%every == 0)
		}
		if lost > 5 {
			t.Errorf("a question every %d s: %d answers went to the dead cable", every, lost)
		}
	}
}

// An answer from a while ago doesn't say that a route answers.
func TestOrderWantsAnAnswerFromNow(t *testing.T) {
	s := newOrderSim(t)
	s.up[cableAP] = false
	s.order(cableIP, lanIP)
	s.step(20)
	s.p.answered(s.k, cableAP, time.Millisecond, s.now) // its only one
	for range 60 {
		s.look(false)
	}
	if s.st.Endpoint != lanAP {
		t.Fatalf("at %v", s.st.Endpoint)
	}
}

// Somebody on the way of the first route lets probes through and nothing else.
// Without an order the peer leaves it for good; with one it must not be back at
// every answer.
func TestOrderLeavesARouteThatOnlyAnswersProbes(t *testing.T) {
	s := onCable(t)
	bad, n := 0, len(s.moves)
	for range 1800 {
		if s.st.Endpoint == cableAP {
			bad++
		}
		s.tick(true, s.st.Endpoint != cableAP)
		for _, r := range s.p.RouteRounds(s.now)[s.k] {
			s.p.asked(s.k, r, s.now)
			s.p.answered(s.k, r, time.Millisecond, s.now)
		}
		for i, r := range s.p.rounds(s.now)[s.k].Probe {
			s.p.confirmed(s.k, r, s.p.rankOf(s.k, r, i))
		}
	}
	if bad > 300 || len(s.moves)-n > 60 {
		t.Errorf("%d of 1800 s on it, %d moves", bad, len(s.moves)-n)
	}
}

// The same, and the peer is heard over the LAN all along. That is also how a
// peer with an order of its own looks; only it can say that packets arrive.
func TestOrderAsksWhetherPacketsArrive(t *testing.T) {
	for _, arrive := range []bool{false, true} {
		s := onCable(t)
		bad, asked := 0, 0
		for range 600 {
			s.hear(lanAP)
			if s.st.Endpoint == cableAP {
				bad++
			}
			s.look(true)
			if to, ok := s.p.Doubts(s.now)[s.k]; ok {
				asked++
				if arrive {
					s.p.arrives(s.k, to, s.now)
				}
			}
		}
		if arrive && (bad != 600 || asked < 150 || asked > 210) || !arrive && bad > 150 {
			t.Errorf("packets arrive: %v; %d of 600 s on the first route, asked %d times", arrive, bad, asked)
		}
	}
}

// What the asked peer goes by: it follows this node, or its order keeps it.
func TestPacketsArrived(t *testing.T) {
	s := onCable(t)
	s.tick(true, true)
	if !s.p.arrived(s.k, cableAP, s.now) || s.p.arrived(s.k, lanAP, s.now) {
		t.Error("on the cable, and that isn't where packets came from")
	}
	s.hear(lanAP)
	if !s.p.arrived(s.k, lanAP, s.now) {
		t.Error("a packet over the LAN didn't arrive")
	}
	if s.p.arrived(s.k, lanAP, s.now.Add(arrivedFor)) || s.p.arrived(Key{5}, lanAP, s.now) {
		t.Error("nothing arrived")
	}
}

// Away from the network the order was made on, its addresses are asked now and
// then, and no handshake is tried there before the address that works.
func TestOrderAwayFromItsNetwork(t *testing.T) {
	pub := ap("203.0.113.7:41820")
	s := &orderSim{newSim(t, []netip.AddrPort{cableAP, lanAP, pub}, "aws"), map[netip.AddrPort]bool{pub: true}, map[netip.AddrPort]int{}}
	s.p.punches = true
	s.p.SetLocal(Local{Public: []netip.Addr{netip.MustParseAddr("198.51.100.1")}, Subnets: []netip.Prefix{netip.MustParsePrefix("172.20.0.0/16")}})
	s.order(cableIP, lanIP)
	if c := s.pp().cands; !slices.Equal(c, []netip.AddrPort{pub}) {
		t.Errorf("tried: %v", c)
	}
	s.st.Endpoint = pub
	s.handshake()
	s.step(3600)
	if n := s.probed[cableAP]; n == 0 || n > 80 {
		t.Errorf("asked %d times in an hour", n)
	}
}
