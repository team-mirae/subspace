// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// While another relay carries a pair, the one where the peer has no
// registration is tried again once a minute, not whenever its answer's five
// seconds are over: each try loses what is sent until the answer is here.
func TestRelayWithoutThePeerComesLast(t *testing.T) {
	peer, now := Key{1}, time.Now()
	m := managerWith(t, "aws", "cafe24")
	r, other := m.relays["aws"], m.relays["cafe24"]
	says := func(code byte, at time.Time) {
		r.sent(peer, at)
		r.status(code, peer, time.Time{}, at)
	}
	is := func(after time.Duration, want string) {
		t.Helper()
		if got, _ := m.choose(peer, nil, now.Add(after)); got != want {
			t.Errorf("after %v: relay %q, want %q", after, got, want)
		}
	}
	tries := 0
	for at := time.Duration(0); at < 5*time.Minute; at += 200 * time.Millisecond {
		if name, _ := m.choose(peer, nil, now.Add(at)); name == "aws" {
			tries++
			says(relayproto.StatusNotRegistered, now.Add(at))
		}
	}
	if tries != 5 {
		t.Errorf("%d frames in 5 minutes went to the relay where the peer isn't, want 5", tries)
	}

	// Without another relay it is tried as soon as the five seconds are over.
	now = now.Add(time.Hour)
	says(relayproto.StatusNotRegistered, now)
	delete(m.relays, "cafe24")
	is(time.Second, "")
	is(unreachableFor+time.Second, "aws")
	m.relays["cafe24"] = other
	is(unreachableFor+time.Second, "cafe24")

	// When it delivers something from the peer, the peer is back.
	r.hears(peer, now.Add(2*time.Second))
	is(2*time.Second, "aws")

	// That this node may not send to the peer there says nothing of where the
	// peer is.
	says(relayproto.StatusNotRegistered, now)
	says(relayproto.StatusDenied, now)
	is(time.Second, "cafe24")
	is(unreachableFor+time.Second, "aws")

	now = now.Add(time.Hour)
	r.prune(now)
	if len(r.away) != 0 {
		t.Errorf("%d marks kept that are over", len(r.away))
	}
}

// A peer that comes back at a relay which is passed over because it didn't have
// the peer is found there as soon as the others don't have it either, also by a
// pair with little to say. What it says is a message of several frames.
func TestPeerIsBackWhereItWasMissing(t *testing.T) {
	peer, now := Key{1}, time.Now()
	m := managerWith(t, "first", "second")
	m.relays["second"].prio = m.relays["first"].prio + 1
	p := NewPaths(m, func(Key) netip.AddrPort { return netip.AddrPortFrom(netip.IPv6Loopback(), 1) })
	p.SetPeers(map[Key][]netip.AddrPort{peer: nil})
	at, heard := "second", now
	say := func(frames int) (arrived bool) {
		t.Helper()
		to := map[string]int{}
		for range frames {
			relay, _, ok := p.relayFor(peer, true, now)
			if !ok {
				t.Fatal("no relay for a frame")
			}
			m.relays[relay].sent(peer, now)
			to[relay]++
		}
		for relay := range to {
			if relay == at {
				m.relays[relay].hears(peer, now)
				heard = now
			} else {
				m.relays[relay].status(relayproto.StatusNotRegistered, peer, time.Time{}, now)
			}
		}
		p.Evaluate(map[Key]PeerStats{peer: {LastRx: heard}}, now)
		return to[at] == frames
	}
	for range 40 * 60 {
		say(1)
		now = now.Add(time.Second)
	}
	if mk := p.peers[peer].avoid["first"]; mk.until.Sub(now) < 5*time.Minute {
		t.Fatalf("the relay without the peer is passed over for another %v; the rest of the test needs longer", mk.until.Sub(now))
	}
	at = "first"
	for try := 1; !say(4); try++ {
		if try == 2 {
			t.Fatal("two messages, and none has reached the peer")
		}
		now = now.Add(5200 * time.Millisecond)
	}
}

// turns lets a test's loop and what it put off run one at a time: the loop
// holds the lock but while it sleeps.
type turns struct{ sync.Mutex }

func (t *turns) after(d time.Duration, f func()) {
	time.AfterFunc(d, func() {
		t.Lock()
		defer t.Unlock()
		f()
	})
}

func (t *turns) sleep(d time.Duration) {
	t.Unlock()
	time.Sleep(d)
	t.Lock()
}

// pairNode is one of two nodes that send each other ten frames a second.
type pairNode struct {
	*turns
	other *pairNode
	key   Key
	m     *Manager
	p     *Paths
	away  bool      // it isn't running: the relays have no registration of it
	relay string    // where its last frame went
	since time.Time // since when they go there (first: or since the relay's last answer)

	sent, got, moves int
	heard            time.Time // when a frame of the other's last arrived
}

// says, delivers: the relay's answer to n, and a frame from the other node
// (real: the datapath authenticates it).
func (n *pairNode) says(relay string, code byte) {
	n.m.relays[relay].status(code, n.other.key, time.Time{}, time.Now())
}

func (n *pairNode) delivers(relay string, real bool) {
	n.m.relays[relay].hears(n.other.key, time.Now())
	if real {
		n.got++
		n.heard = time.Now()
	}
}

// carries is what a relay that does its work does with a frame of n's.
func (n *pairNode) carries(relay string) {
	n.after(20*time.Millisecond, func() {
		if n.other.away {
			n.says(relay, relayproto.StatusNotRegistered)
		} else {
			n.other.delivers(relay, true)
		}
	})
}

// A relay's word on where a peer is, and on what comes from it, moves a pair
// only as far as the datapath bears it out. For an hour one of two relays
// doesn't do its work, whatever it says; the other one carries the pair.
func TestRelaysWordOnThePeer(t *testing.T) {
	// answers drops a node's frames for a while, then says that the other
	// node isn't there and, a little later, delivers junk as that node's.
	answers := func(after, junk time.Duration) func(n *pairNode) {
		return func(n *pairNode) {
			if time.Since(n.since) < after {
				return
			}
			n.since = time.Now()
			n.after(20*time.Millisecond, func() { n.says("first", relayproto.StatusNotRegistered) })
			if junk > 0 {
				n.after(20*time.Millisecond+junk, func() { n.delivers("first", false) })
			}
		}
	}
	junk := func(relay string, x, y *pairNode) {
		x.delivers(relay, false)
		y.delivers(relay, false)
	}
	for _, tc := range []struct {
		name          string
		first, second func(n *pairNode)                      // what the relay does with a frame (nil: its work)
		every         func(x, y *pairNode, at time.Duration) // ... and each second
		carried       float64                                // at least
		least, moves  int                                    // changes of relay at least and at most, for a node
	}{
		{name: "says it after 43 s", first: answers(43*time.Second, 0), carried: 0.91, least: 10, moves: 16},
		{name: "and that the peer is back at once", first: answers(43*time.Second, time.Millisecond), carried: 0.91, moves: 16},
		{name: "and that it is back a moment later", first: answers(43*time.Second, 150*time.Millisecond), carried: 0.91, least: 10, moves: 16},
		{name: "says both to every frame", first: answers(0, 150*time.Millisecond), carried: 0.99, moves: 30},
		{name: "says both to every frame, and the second loses a node now and then", first: answers(0, 150*time.Millisecond), carried: 0.97, moves: 100,
			every: func(_, y *pairNode, at time.Duration) { y.away = at%(90*time.Second) > 87*time.Second }},
		{name: "says it after 43 s, and always that the peer is there", first: answers(43*time.Second, 0), carried: 0.5, moves: 80,
			every: func(x, y *pairNode, _ time.Duration) { junk("first", x, y) }},
		// The second relay takes no pair from the first when the first says,
		// rightly, that a node is away for a moment.
		{name: "the second always says that the peer is there", second: func(*pairNode) {}, carried: 0.99, moves: 30,
			every: func(x, y *pairNode, at time.Duration) {
				junk("second", x, y)
				y.away = at%(6*time.Minute) > 6*time.Minute-3*time.Second
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				loop := &turns{}
				loop.Lock()
				defer loop.Unlock()
				nodes := [2]*pairNode{{key: Key{1}}, {key: Key{2}}}
				for i, n := range nodes {
					n.turns, n.other, n.m = loop, nodes[1-i], managerWith(t, "first", "second")
					n.p = NewPaths(n.m, func(k Key) netip.AddrPort { return n.p.Virtual(k, VirtualWGPort) })
					n.p.SetPeers(map[Key][]netip.AddrPort{n.other.key: nil})
				}
				send := func(n *pairNode) {
					if n.away {
						return
					}
					now := time.Now()
					n.sent++
					relay, _, ok := n.p.relayFor(n.other.key, true, now)
					if !ok {
						return
					}
					if relay != n.relay {
						n.relay, n.since = relay, now
						n.moves++
					}
					r := n.m.relays[relay]
					r.mu.Lock()
					r.sent(n.other.key, now)
					r.mu.Unlock()
					if does := map[string]func(*pairNode){"first": tc.first, "second": tc.second}[relay]; does != nil {
						does(n)
					} else {
						n.carries(relay)
					}
				}
				for at := time.Duration(0); at < time.Hour; at += time.Second {
					if tc.every != nil {
						tc.every(nodes[0], nodes[1], at)
					}
					for range 10 {
						for _, n := range nodes {
							send(n)
							loop.sleep(50 * time.Millisecond)
						}
					}
					for _, n := range nodes {
						n.p.Evaluate(map[Key]PeerStats{n.other.key: {Endpoint: n.p.Virtual(n.other.key, VirtualWGPort), LastRx: n.heard}}, time.Now())
					}
				}
				loop.sleep(time.Second)
				for i, n := range nodes {
					if share := float64(n.other.got) / float64(n.sent); share < tc.carried || n.moves < tc.least || n.moves > tc.moves {
						t.Errorf("node %d: %.1f %% of its frames arrived, with %d changes of relay; want %.0f %%, and %d to %d", i, 100*share, n.moves, 100*tc.carried, tc.least, tc.moves)
					}
				}
			})
		})
	}
}

// The nodes that a relay's restart cut off come back one after the other. The
// first of a pair is told that the relay has no registration of the other yet;
// it asks again a second later, and not five, for the relay may be the only one.
func TestPeerRegistersAMomentLater(t *testing.T) {
	peer := Key{1}
	m, r, addr, key, _ := relayFrames(t, func(k Key) bool { return k == peer })
	m.cfg.SendUDP = func([]byte, netip.AddrPort) error { return nil }
	r.udpOK = time.Now()
	usableIn := func(d time.Duration) bool {
		_, ok := r.candidate(peer, "", relayMark{}, time.Now().Add(d))
		return ok
	}
	for i, c := range []struct {
		code       byte
		registered time.Duration // how long ago
		again      time.Duration // when it is asked again
	}{
		{relayproto.StatusNotRegistered, 2 * time.Second, time.Second},
		{relayproto.StatusNotRegistered, maxBackoff, unreachableFor},
		{relayproto.StatusDenied, 2 * time.Second, unreachableFor},
	} {
		clear(r.unreachable)
		r.registered = time.Now().Add(-c.registered)
		if err := m.Send("r", peer, relayproto.ChannelWG, []byte("x")); err != nil {
			t.Fatal(err)
		}
		m.HandleUDP(relayproto.Status(key, uint64(i+1), c.code, peer, time.Time{}), addr)
		if usableIn(c.again-100*time.Millisecond) || !usableIn(c.again+100*time.Millisecond) {
			t.Errorf("status %d, registered %v ago: want the relay asked again after %v", c.code, c.registered, c.again)
		}
	}
}
