// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

// One connection in each of enough /24s, each closed and reopened before
// it is Idle/3 old, used to hold every general pending slot: a tied
// newcomer was refused, so browsers, enrollment and (after a restart, with
// no node address remembered) every node stayed out (round-8 #209).
// Networks that tie on what they hold are now judged by how many pending
// connections each opened lately, and redialling builds that up.
func TestListenerPendingSpreadRedial(t *testing.T) {
	for _, k := range []int{192, 256} {
		p := newPools(t, reserveLimits()) // just restarted: no node address known
		addr := func(i int) string { return fmt.Sprintf("10.%d.%d.1:%d", (i%k)/250, (i%k)%250, 1000+i%60000) }
		held := map[int]conn{}
		next := 0
		redial := func() {
			j := next % k
			if c, ok := held[j]; ok && c.server != nil {
				c.server.Close()
			}
			c := p.dial(addr(next))
			heard(c)
			held[j] = c
			next++
		}
		for range k {
			redial()
		}
		perStep := 4 * time.Second / time.Duration(k)
		// A minute of the hold, then nodes and a browser arrive, each
		// trying once.
		for range 15 * k {
			redial()
			p.advance(perStep)
		}
		in := 0
		for i := range 20 {
			c := p.dial(fmt.Sprintf("203.0.113.%d:4242", i+1))
			if c.server == nil {
				t.Logf("node %d refused at the door: %+v", i, p.stats())
				continue
			}
			heard(c)
			for range k / 4 { // the hold goes on during the handshake
				redial()
				p.advance(perStep)
			}
			p.request(c, true)
			if !isClosed(c.fake) {
				in++
			} else {
				t.Logf("node %d closed in its handshake: %+v", i, p.stats())
			}
		}
		if in != 20 {
			t.Errorf("%d /24s redialling every 4 s: %d of 20 nodes got in after a restart", k, in)
		}
		if b := p.dial("192.0.2.200:5555"); b.server == nil {
			t.Errorf("%d /24s redialling every 4 s: a browser was refused", k)
		}
	}
	// What a network has opened lately decides only between networks that
	// hold as many, and only one that opened fewer wins: two networks new
	// to the pool still tie, and the newcomer is refused.
	// That holds between allocations, and between the networks of one.
	p := newPools(t, coordLimits())
	for i := range 256 {
		heard(p.dial(fmt.Sprintf("10.%d.0.1:1", i))) // an allocation each
	}
	if c := p.dial("192.0.2.1:1"); c.server != nil {
		t.Fatal("a newcomer displaced an allocation's only pending connection, both allocations new")
	}
	p = newPools(t, coordLimits())
	for i := range 256 {
		heard(p.dial(fmt.Sprintf("[2001:db8:%x::1]:1", i))) // a /48 each, of one allocation
	}
	if c := p.dial("[2001:db8:ffff::1]:1"); c.server != nil {
		t.Fatal("a newcomer displaced a network's only pending connection, both networks new and of one allocation")
	}
}

// A node's certificate presented from many addresses makes only the last
// few of them node addresses: an insider with one node could otherwise
// have held the whole reserve (round-8 #209).
func TestListenerNodeAddrsPerNode(t *testing.T) {
	lim := reserveLimits()
	lim.Node = certNode
	p := newPools(t, lim)
	for i := range 64 {
		c := p.dial(fmt.Sprintf("10.%d.0.1:1", i))
		p.requestAs(c, "n1")
		c.server.Close()
		p.advance(time.Millisecond)
	}
	honest := p.dial("203.0.113.5:1")
	p.requestAs(honest, "n2")
	honest.server.Close()
	if got := len(p.l.NodeAddrs()); got != nodeAddrsPerNode+1 {
		t.Fatalf("%d node addresses remembered; want %d for n1 and 1 for n2", got, nodeAddrsPerNode)
	}
	for i := range 64 - nodeAddrsPerNode {
		if c := p.dial(fmt.Sprintf("10.%d.0.1:2", i)); c.server != nil && c.server.(*limitedConn).nodeAddr {
			t.Fatalf("address %d of n1's 64, not one of its last %d, may take a reserved slot", i, nodeAddrsPerNode)
		}
	}
	if c := p.dial("10.63.0.1:2"); c.server == nil || !c.server.(*limitedConn).nodeAddr {
		t.Fatal("n1's latest address lost its reserved slots")
	}
	if c := p.dial("203.0.113.5:2"); c.server == nil || !c.server.(*limitedConn).nodeAddr {
		t.Fatal("another node's address lost its reserved slots")
	}
}

// The addresses nodes connected from outlive a restart: saved from one
// listener (NodeAddrs) and given to the next (RestoreNodeAddrs), they take
// the reserved slots at once, until NodeRecent has passed (round-8 #209).
func TestListenerRestoreNodeAddrs(t *testing.T) {
	lim := reserveLimits()
	lim.Node = certNode
	p := newPools(t, lim)
	live := p.dial("203.0.113.5:1")
	p.requestAs(live, "n1") // still connected at the restart
	gone := p.dial("203.0.113.6:1")
	p.requestAs(gone, "n2")
	gone.server.Close()
	saved := p.l.NodeAddrs()
	if len(saved) != 2 {
		t.Fatalf("saved %+v", saved)
	}

	p2 := newPools(t, lim)
	p2.now = p.clock().Add(time.Minute)
	saved = append(saved, NodeAddr{Addr: "203.0.113.7", Node: "n3", Seen: p2.clock().Add(-2 * time.Hour)},
		NodeAddr{Addr: "203.0.113.8", Node: "n4", Seen: p2.clock().Add(time.Hour)})
	p2.l.RestoreNodeAddrs(saved)
	for i := range 1000 {
		heard(p2.dial(fmt.Sprintf("10.%d.%d.1:%d", i/250, i%250, 1000+i)))
		p2.advance(time.Millisecond)
	}
	for _, a := range []string{"203.0.113.5", "203.0.113.6"} {
		if c := p2.dial(a + ":2"); c.server == nil || !c.server.(*limitedConn).nodeAddr {
			t.Fatalf("%s: a node address saved before the restart got no reserved slot", a)
		}
	}
	for _, a := range []string{"203.0.113.7", "203.0.113.8"} {
		if c := p2.dial(a + ":2"); c.server != nil && c.server.(*limitedConn).nodeAddr {
			t.Fatalf("%s: a saved address too old (or dated in the future) took a reserved slot", a)
		}
	}
}

// A connection pending past Idle/3 gives way to anyone, also while young
// connections from networks not counted yet keep arriving: those rank
// first as victims and tie with a newcomer, which used to end the search
// there (one young connection kept every aged one in place).
func TestListenerPendingAgedGivesWay(t *testing.T) {
	lim := reserveLimits()
	p := newPools(t, lim)
	general := lim.Pending - lim.NodeReserve
	for i := range general {
		heard(p.dial(fmt.Sprintf("10.8.%d.1:%d", i, 1000+i))) // one /24 each
	}
	p.advance(lim.Idle/3 + time.Second)
	// Each newcomer admitted is itself young and from a network not
	// counted yet: the next one ties with it.
	ok := 0
	for j := range 20 {
		if c := p.dial(fmt.Sprintf("198.18.%d.1:%d", j, 5000+j)); c.server != nil { // one /24 each
			heard(c)
			ok++
		}
	}
	if ok != 20 {
		t.Fatalf("newcomers admitted %d/20 with the pool full of connections past Idle/3", ok)
	}
}
