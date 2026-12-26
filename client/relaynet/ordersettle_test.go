// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"
)

// A route that was barred is not gone back to because the peer uses it.
func TestBarredRouteIsNotRoamedBackTo(t *testing.T) {
	s := onCable(t)
	for i := 0; s.st.Endpoint == cableAP && i < 60; i++ {
		s.hear(lanAP) // and never says that packets arrive on the cable
		s.look(true)
	}
	if s.st.Endpoint != lanAP {
		t.Fatalf("at %v", s.st.Endpoint)
	}
	r, back := s.pp().routes[cableAP], 0
	for s.now.Before(r.barred) {
		s.hear(cableAP) // the peer has the same order, and is on the cable
		if s.st.Endpoint == cableAP {
			back++
		}
		s.look(true)
		if to, ok := s.p.Doubts(s.now)[s.k]; ok {
			s.p.arrives(s.k, to, s.now) // on the LAN they do
		}
	}
	if back > 0 {
		t.Errorf("back on the barred route %d times", back)
	}
}

// pair is two nodes with the same order, each a second out of step.
type pairSim struct {
	s    [2]*orderSim
	drop bool // the cable drops WireGuard, and lets probes through
	both bool // ... both ways, not only from the first node
	r    *rand.Rand
}

// second is ten packets each way, and a look of each node half a second apart.
func (p *pairSim) second() {
	for i, s := range p.s {
		o := p.s[1-i]
		s.now = s.now.Add(time.Second / 2)
		o.now = o.now.Add(time.Second / 2)
		for range 5 {
			for j := range 2 {
				if p.r.IntN(2) == 0 { // one packet or none each
					continue
				}
				from, to := p.s[j], p.s[1-j]
				from.st.TxBytes += 100
				if a := from.st.Endpoint; a != cableAP || !p.drop || j == 1 && !p.both {
					to.st.RxBytes += 100
					if to.mayRoam(to.k, a) { // (both have the same two addresses)
						to.st.Endpoint = a
					}
				}
			}
		}
		if ep, ok := s.p.Evaluate(map[Key]PeerStats{s.k: s.st}, s.now)[s.k]; ok {
			s.st.Endpoint = ep
			s.moves = append(s.moves, ep)
		}
		if to, ok := s.p.Doubts(s.now)[s.k]; ok && o.p.arrived(o.k, to, o.now) {
			s.p.arrives(s.k, to, s.now)
		}
		for _, r := range s.p.RouteRounds(s.now)[s.k] {
			s.p.asked(s.k, r, s.now)
			s.p.answered(s.k, r, time.Millisecond, s.now.Add(time.Millisecond))
		}
	}
}

// Two nodes with the same order and a healthy net; the first has the cable barred
// from a fault that is over, the second doesn't. They end up on it, and stay.
func TestSameOrderSettles(t *testing.T) {
	for _, settle := range []time.Duration{10 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second} {
		p := &pairSim{s: [2]*orderSim{onCable(t), onCable(t)}, r: rand.New(rand.NewPCG(1, 1))}
		r := p.s[0].pp().routes[cableAP]
		r.settle = settle / 2
		r.bar(p.s[0].now)
		for range 3600 {
			p.second()
		}
		a, b, on := len(p.s[0].moves), len(p.s[1].moves), 0
		for range 3600 {
			p.second()
			if p.s[0].st.Endpoint == cableAP {
				on++
			}
		}
		if on < 3500 {
			t.Errorf("barred for %v: in the second hour after it %d%% on the cable, %d and %d moves", settle, on/36, len(p.s[0].moves)-a, len(p.s[1].moves)-b)
		}
	}
}

// Most of what is said goes one way: the peer answers with a keepalive every
// 10 s. Every route is healthy, and the peer answers as many probes as it does.
func TestOneWayTrafficStaysOnAHealthyRoute(t *testing.T) {
	third, fourth := ap("10.0.10.2:41820"), ap("10.0.11.2:41820")
	for _, routes := range [][]netip.AddrPort{{lanAP, cableAP}, {lanAP, cableAP, third}, {lanAP, cableAP, third, fourth}} {
		s := &orderSim{newSim(t, routes, "aws"), map[netip.AddrPort]bool{}, map[netip.AddrPort]int{}}
		s.p.punches = true
		s.handshake()
		s.order(cableIP, lanIP)
		acks := tokens{n: ackPeerBurst, at: s.now}
		off, unanswered := 0, 0
		cut := map[int]bool{} // the first route is cut for half a minute, once
		for i := 100; i < 130; i++ {
			cut[i] = true
		}
		n := 0
		for i := range 3600 {
			s.tick(true, i%10 == 9)
			for _, r := range s.p.RouteRounds(s.now)[s.k] {
				s.p.asked(s.k, r, s.now)
				if cut[i] && r == cableAP {
					continue
				}
				if acks.take(s.now, ackPeerRate, ackPeerBurst) {
					s.p.answered(s.k, r, time.Millisecond, s.now.Add(time.Millisecond))
				} else {
					unanswered++
				}
			}
			if i == 600 {
				n = len(s.moves)
			}
			if i > 600 && s.st.Endpoint != cableAP {
				off++
			}
		}
		if off > 0 || unanswered > 0 {
			t.Errorf("%d routes: off the first %d of 3000 s, %d moves, %d probes over what the peer answers", len(routes), off, len(s.moves)-n, unanswered)
		}
	}
}

// Nothing is sent to the peer but keepalives, and what it sends on the first
// route is dropped: it is heard through the relay each time it gives up. The
// node with the order takes it back there without a wait.
func TestQuietReceiverBacksOff(t *testing.T) {
	s := onCable(t)
	back := 0
	for i := range 1800 {
		if i%25 == 0 && s.st.Endpoint == cableAP {
			s.hear(s.virt())
			if s.st.Endpoint == s.virt() {
				back++
			}
		}
		s.look(i%25 < 2)
	}
	if back > 12 {
		t.Errorf("taken back to it %d times in 30 min; wait still %v", back, s.pp().routes[cableAP].settle)
	}
}

// The user changes the order: what was held against a route before is no
// reason to pass it over now.
func TestNewOrderForgetsBars(t *testing.T) {
	s := onCable(t)
	s.pp().routes[cableAP].settle = maxSettle / 2
	s.pp().routes[cableAP].bar(s.now)
	s.step(5)
	s.order(lanIP)
	s.step(20)
	s.order(cableIP, lanIP)
	s.step(5)
	if s.st.Endpoint != cableAP {
		t.Errorf("5 s after the order at %v; the route answers: %v, barred for %v more", s.st.Endpoint, s.p.Routes(s.k, s.st.Endpoint, s.now)[0].Answers, s.pp().routes[cableAP].barred.Sub(s.now))
	}
	s.order() // auto, and relayed
	s.st.Endpoint = s.virt()
	s.look(false)
	s.p.confirmed(s.k, cableAP, 0)
}

// The first route that works is the fifth, and the four before it are on this
// node's networks and dead.
func TestFifthRouteIsAsked(t *testing.T) {
	r := aps("10.0.1.2:1", "10.0.2.2:1", "10.0.3.2:1", "10.0.4.2:1", "10.0.5.2:1", "10.0.6.2:1")
	s := &orderSim{newSim(t, r, "aws"), map[netip.AddrPort]bool{r[4]: true, r[5]: true}, map[netip.AddrPort]int{}}
	s.p.punches = true
	var subs []netip.Prefix
	for _, a := range r {
		subs = append(subs, netip.PrefixFrom(a.Addr(), 24).Masked())
	}
	s.p.SetLocal(Local{Subnets: subs})
	s.st.Endpoint = r[5]
	s.handshake()
	s.order(r[0].Addr(), r[1].Addr(), r[2].Addr(), r[3].Addr(), r[4].Addr())
	s.step(1800)
	if s.st.Endpoint != r[4] {
		t.Errorf("after half an hour at %v; the fifth was asked %d times", s.st.Endpoint, s.probed[r[4]])
	}
}

// A doubt about one route is not held against another.
func TestDoubtStaysWithItsRoute(t *testing.T) {
	s := onCable(t)
	s.order(cableIP, lanIP)
	s.up[cableAP] = false
	s.step(12)
	if s.st.Endpoint != lanAP {
		t.Fatal("not on the LAN")
	}
	for range 11 { // on the LAN, heard through the relay
		s.hear(s.virt())
		s.look(true)
	}
	s.up[cableAP] = true
	s.step(1)
	s.hear(s.virt())
	s.hear(cableAP) // the peer is back on the cable, and this node follows
	s.p.answered(s.k, cableAP, time.Millisecond, s.now)
	for range 3 {
		s.look(true)
		if now := s.pp().routes[cableAP].barred; s.now.Before(now) {
			t.Fatalf("the cable is barred %v after the first packet on it", 3*time.Second)
		}
	}
}

// A route that was barred is given up within seconds when it still carries
// nothing: its trial costs little.
func TestTrialOfABarredRouteIsShort(t *testing.T) {
	s := onCable(t)
	lost, longest, run := 0, 0, 0
	for i := range 3600 {
		ok := s.st.Endpoint != cableAP
		if !ok {
			if run++; i > 300 {
				lost++
				longest = max(longest, run)
			}
		} else {
			run = 0
		}
		s.tick(true, ok)
		for _, r := range s.p.RouteRounds(s.now)[s.k] {
			s.p.asked(s.k, r, s.now)
			s.p.answered(s.k, r, time.Millisecond, s.now)
		}
		for i, r := range s.p.rounds(s.now)[s.k].Probe {
			s.p.confirmed(s.k, r, s.p.rankOf(s.k, r, i))
		}
	}
	if longest > 8 || lost > 3300/20 {
		t.Errorf("%d of 3300 s on it, up to %d at a time", lost, longest)
	}
}
