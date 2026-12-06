// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"fmt"
	"math"
	"net"
	"testing"
	"time"
)

// What a connection added to its network's history is taken back when it
// leaves the pending pool by its first request, and only by as much as it
// was quicker than handshakeTime: taking it all back at the first byte of
// a request let a network send one byte on each connection it held, close
// it, and keep its count near nothing, and the tie refusal was back
// (round-8 #209). Where it goes from there makes no difference: waiting
// for an idle moment after the answer counted a client that closes after
// its answer ("Connection: close") in full.
func TestListenerPendingRefund(t *testing.T) {
	const network = "198.51.100.0/24"
	answer := func(p *pools, c conn) { p.request(c, false); p.idle(c) }
	cases := []struct {
		name string
		wait time.Duration
		act  func(p *pools, c conn)
		want float64
	}{
		{"closed unused", 0, func(p *pools, c conn) {}, 1},
		{"closed unused after holding its slot", 2 * handshakeTime, func(p *pools, c conn) {}, 1},
		{"one byte of a request at once, unanswered", 0, func(p *pools, c conn) { p.request(c, false) }, 0},
		{"one byte of a request after holding its slot", 2 * handshakeTime, func(p *pools, c conn) { p.request(c, false) }, 1},
		{"answered at once", 0, answer, 0},
		{"answered at once and closed (Connection: close)", 0, func(p *pools, c conn) { p.request(c, false) }, 0},
		{"answered after half of handshakeTime", handshakeTime / 2, answer, 0.5},
		{"answered after holding its slot", 2 * handshakeTime, answer, 1},
		{"node pool at once", 0, func(p *pools, c conn) { p.request(c, true) }, 0},
		{"node pool after holding its slot", 2 * handshakeTime, func(p *pools, c conn) { p.request(c, true) }, 1},
	}
	for _, tc := range cases {
		p := newPools(t, coordLimits())
		c := p.dial("198.51.100.1:1")
		p.advance(tc.wait)
		tc.act(p, c)
		if tc.want == 0 {
			p.request(c, false) // a later answer takes back nothing more
			p.idle(c)
		}
		c.server.Close()
		p.l.mu.Lock()
		got := p.l.historyLocked(network, p.clock())
		p.l.mu.Unlock()
		if math.Abs(got-tc.want) > 0.01 {
			t.Errorf("%s: history %.3f, want %v", tc.name, got, tc.want)
		}
	}
}

// The hold of TestListenerPendingSpreadRedial, with each held connection
// used before it is replaced: one byte of a request, or a whole request
// answered, after holding its slot for 4 s, 1 s or a quarter of one.
// However a network uses its connections, it can't hold slots while
// counted less than a plain hold of the same slots (round-8 #209).
func TestListenerPendingSpreadRedialUsed(t *testing.T) {
	const k = 192
	uses := []struct {
		name string
		use  func(p *pools, c conn)
	}{
		{"one byte", func(p *pools, c conn) { p.request(c, false) }},
		{"answered", func(p *pools, c conn) { p.request(c, false); p.idle(c) }},
	}
	for _, u := range uses {
		for _, hold := range []time.Duration{4 * time.Second, time.Second, time.Second / 4} {
			p := newPools(t, reserveLimits()) // just restarted: no node address known
			addr := func(i int) string { return fmt.Sprintf("10.%d.%d.1:%d", (i%k)/250, (i%k)%250, 1000+i%60000) }
			held := map[int]conn{}
			next := 0
			redial := func() {
				j := next % k
				if c, ok := held[j]; ok && c.server != nil {
					if !isClosed(c.fake) {
						u.use(p, c)
					}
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
			perStep := hold / k
			for range int(time.Minute / perStep) {
				redial()
				p.advance(perStep)
			}
			in := 0
			for i := range 20 {
				c := p.dial(fmt.Sprintf("203.0.113.%d:4242", i+1))
				if c.server == nil {
					continue
				}
				heard(c)
				for range k / 8 { // the hold goes on during the handshake
					redial()
					p.advance(perStep)
				}
				p.request(c, true)
				if !isClosed(c.fake) {
					in++
				}
			}
			if in != 20 {
				t.Errorf("%s every %v: %d of 20 nodes got in after a restart; %+v", u.name, hold, in, p.stats())
			}
			if b := p.dial("192.0.2.200:5555"); b.server == nil {
				t.Errorf("%s every %v: a browser was refused; %+v", u.name, hold, p.stats())
			}
		}
	}
}

// One owner's nodes keep at most addrsPerOwner node addresses between
// them, connected or not: a user with sixteen nodes, four addresses each,
// had the whole reserve (round-8 #209). Other owners' addresses are kept,
// and with the insider's addresses and 192 other /24s held, the
// remembered nodes of others still get back in.
func TestListenerNodeAddrsPerOwner(t *testing.T) {
	lim := reserveLimits()
	lim.Node = certNode
	p := newPools(t, lim)
	for i := range 20 { // honest nodes, one owner each, remembered
		c := p.dial(fmt.Sprintf("203.0.113.%d:4242", i+1))
		p.requestAs(c, fmt.Sprintf("h%d/u%d", i, i))
		c.server.Close()
	}
	var evil []conn
	for n := range 16 {
		for a := range 4 {
			c := p.dial(fmt.Sprintf("10.%d.0.1:1", n*4+a))
			p.requestAs(c, fmt.Sprintf("evil%d/insider", n))
			evil = append(evil, c) // kept connected
			p.advance(time.Millisecond)
		}
	}
	perOwner := map[string]int{}
	for _, a := range p.l.NodeAddrs() {
		perOwner[a.Owner]++
	}
	if perOwner["insider"] != p.l.addrsPerOwner() || len(perOwner) != 21 {
		t.Fatalf("node addresses per owner %v; want %d for the insider and one for each other", perOwner, p.l.addrsPerOwner())
	}
	if c := p.dial("10.0.0.1:2"); c.server == nil || c.server.(*limitedConn).nodeAddr {
		t.Fatal("an insider's address beyond its owner's cap took a reserved slot while connected")
	}
	if c := p.dial("10.63.0.1:2"); c.server == nil || !c.server.(*limitedConn).nodeAddr {
		t.Fatal("the insider's latest address lost its reserved slots")
	}
	for _, c := range evil {
		c.server.Close()
	}

	// The insider holds every slot it can: its node addresses and 192
	// other /24s, redialling, each connection used before it goes.
	var addrs []string
	for _, a := range p.l.NodeAddrs() {
		if a.Owner == "insider" {
			addrs = append(addrs, a.Addr)
		}
	}
	for i := range 192 {
		addrs = append(addrs, fmt.Sprintf("10.%d.%d.2", 100+i/250, i%250))
	}
	k := len(addrs)
	held := map[int]conn{}
	next := 0
	redial := func() {
		j := next % k
		if c, ok := held[j]; ok && c.server != nil {
			if !isClosed(c.fake) {
				p.request(c, false)
			}
			c.server.Close()
		}
		c := p.dial(fmt.Sprintf("%s:%d", addrs[j], 1000+next%60000))
		heard(c)
		held[j] = c
		next++
	}
	perStep := 4 * time.Second / time.Duration(k)
	for range 30 * k { // 2 minutes
		redial()
		p.advance(perStep)
	}
	in := 0
	for i := range 20 {
		c := p.dial(fmt.Sprintf("203.0.113.%d:4243", i+1))
		if c.server != nil {
			heard(c)
			redial()
			p.requestAs(c, fmt.Sprintf("h%d/u%d", i, i))
			if !isClosed(c.fake) {
				in++
			}
		}
	}
	if in != 20 {
		t.Errorf("%d of 20 remembered nodes of other owners got back in; %+v", in, p.stats())
	}
}

// With the history table full, a new network takes the place of the one
// counted least recently, in constant time: the whole table was scanned
// under the listener's lock, so fresh networks slowed every accept
// (round-8 #209).
func TestListenerHistoryFull(t *testing.T) {
	p := newPools(t, coordLimits())
	now := p.clock()
	key := func(i int) string { return fmt.Sprintf("2001:db8:%x::/48", i) }
	p.l.mu.Lock()
	defer p.l.mu.Unlock()
	for i := range historyKeys {
		p.l.addHistoryLocked(key(i), now)
	}
	p.l.addHistoryLocked(key(0), now.Add(time.Second)) // counted again: most recent
	p.l.addHistoryLocked(key(historyKeys), now.Add(2*time.Second))
	if n := p.l.history.len(); n != historyKeys || len(p.l.history.index) != historyKeys {
		t.Fatalf("%d networks counted (%d indexed); want %d", n, len(p.l.history.index), historyKeys)
	}
	n := 0
	for i := p.l.history.head; i >= 0; i = p.l.history.ents[i].next {
		n++
	}
	if n != historyKeys {
		t.Fatalf("%d networks in order; want %d", n, historyKeys)
	}
	h := func(i int) float64 { return p.l.historyLocked(key(i), now) }
	if h(0) < 1.9 || h(1) != 0 || h(historyKeys) != 1 {
		t.Fatalf("the network counted least recently should have made room: %v %v %v", h(0), h(1), h(historyKeys))
	}
}

func BenchmarkHistoryFull(b *testing.B) {
	l := newListener(&fakeListener{conns: make(chan net.Conn)}, coordLimits(), time.Now)
	defer l.Close()
	now := time.Unix(1e9, 0)
	for i := range historyKeys {
		l.addHistoryLocked(fmt.Sprintf("2001:db8:%x::/48", i), now)
	}
	b.ResetTimer()
	for i := range b.N {
		l.addHistoryLocked(fmt.Sprintf("2001:db9:%x::/48", i), now.Add(time.Duration(i)))
	}
}
