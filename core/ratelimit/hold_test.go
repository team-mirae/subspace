// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

// use is what a client holding pending slots does with each connection
// before it closes it and opens the next.
type use int

const (
	usePlain    use = iota // nothing: closed while pending
	useOneByte             // the first byte of a request, then closed (or: answered and closed, "Connection: close")
	useAnswered            // a request answered and the connection kept (as HTTP/2 reports right after its preface)
)

func (u use) String() string { return [...]string{"plain", "one byte", "answered"}[u] }

// hold is a client holding k pending slots, from addr(i) for its i-th
// connection, each replaced after every (holdFor), used as use says.
type hold struct {
	k       int
	every   time.Duration
	use     use
	addr    func(i int) string
	lim     Limits
	prime   func(p *pools) // before the hold, on the first listener
	restart bool           // after prime: a new listener given the first one's NodeAddrs
	warm    time.Duration  // the hold alone, before anyone else comes
	run     time.Duration  // then with nodes (and a browser every 10 s) trying
	nodes   int            // 20 if 0
	nodeAt  func(i int) string
	node    func(p *pools, i int, c conn) // the node's first request (p.request(c, true) if nil)
	// browserAt is where the n-th browser comes from (a /24 of browsers
	// in 192.0.2.0/24 if nil).
	browserAt func(n int) string
}

type holdResult struct {
	in, browsers, browserTries int
	st                         Stats
}

// run plays the hold. Each node tries until it is in, backing off from 1 s
// to a minute; a browser makes one request every 10 s from a /24 of
// browsers, kept alive after its answer.
func (h hold) play(t *testing.T) holdResult {
	t.Helper()
	p := newPools(t, h.lim)
	if h.prime != nil {
		h.prime(p)
	}
	if h.restart {
		saved := p.l.NodeAddrs()
		p2 := newPools(t, h.lim)
		p2.now = p.clock().Add(10 * time.Second)
		p2.l.RestoreNodeAddrs(saved)
		p = p2
	}
	held := map[int]conn{}
	next := 0
	step := func() {
		j := next % h.k
		if c, ok := held[j]; ok && c.server != nil {
			if !isClosed(c.fake) {
				switch h.use {
				case useOneByte:
					p.request(c, false)
				case useAnswered:
					p.request(c, false)
					p.idle(c)
				}
			}
			c.server.Close()
		}
		c := p.dial(h.addr(next))
		heard(c)
		held[j] = c
		next++
	}
	for range h.k {
		step()
	}
	perStep := h.every / time.Duration(h.k)
	for el := time.Duration(0); el < h.warm; el += perStep {
		step()
		p.advance(perStep)
	}
	n := h.nodes
	if n == 0 {
		n = 20
	}
	type try struct {
		at, wait time.Duration
		in       bool
	}
	tries := make([]try, n)
	for i := range tries {
		tries[i].wait = time.Second
	}
	var r holdResult
	nextBrowser := 10 * time.Second
	for el := time.Duration(0); el < h.run; el += perStep {
		step()
		p.advance(perStep)
		for i := range tries {
			if tries[i].in || el < tries[i].at {
				continue
			}
			at := fmt.Sprintf("203.0.113.%d:4242", i+1)
			if h.nodeAt != nil {
				at = h.nodeAt(i)
			}
			if c := p.dial(at); c.server != nil {
				heard(c)
				if h.node != nil {
					h.node(p, i, c)
				} else {
					p.request(c, true)
				}
				if !isClosed(c.fake) {
					tries[i].in = true
					r.in++
					continue
				}
			}
			tries[i].at = el + tries[i].wait
			tries[i].wait = min(2*tries[i].wait, time.Minute)
		}
		if el >= nextBrowser {
			nextBrowser += 10 * time.Second
			r.browserTries++
			at := fmt.Sprintf("192.0.2.%d:%d", 1+r.browserTries%200, 5000+r.browserTries)
			if h.browserAt != nil {
				at = h.browserAt(r.browserTries)
			}
			if b := p.dial(at); b.server != nil {
				heard(b)
				p.request(b, false)
				if !isClosed(b.fake) {
					r.browsers++
					p.idle(b)
				}
				b.server.Close()
			}
		}
	}
	r.st = p.stats()
	return r
}

// v4Nets is one address in each of k /24s, of one or two allocations.
func v4Nets(k int) func(int) string {
	return func(i int) string { return fmt.Sprintf("10.%d.%d.1:%d", (i%k)/250, (i%k)%250, 1000+i%60000) }
}

// v4Allocs is one address in each of k allocations (/16s).
func v4Allocs(k int) func(int) string {
	return func(i int) string { return fmt.Sprintf("%d.%d.0.1:%d", 11+(i%k)/250, (i%k)%250, 1000+i%60000) }
}

// v6Nets is one address in each of n /48s, used in turn.
func v6Nets(n int) func(int) string {
	return func(i int) string {
		j := i % n
		return fmt.Sprintf("[2001:%x:%x::1]:%d", 0xdb8+(j>>16), j&0xffff, 1000+i%60000)
	}
}

// However the held connections are used before they are replaced, and
// however quickly, nodes that come after a restart (no node address
// known) and browsers get in (round-8 #209 and its follow-ups): whether
// the holder's /24s are in an allocation that is not theirs (it holds the
// most, and gives way), each in an allocation of its own (they are told
// apart by what each allocation opened lately), or in the same allocation
// as the nodes and browsers (by what each network did).
func TestListenerHoldVariants(t *testing.T) {
	shapes := []struct {
		name string
		hold func(k int) hold
	}{
		{"in another allocation", func(k int) hold { return hold{addr: v4Nets(k)} }},
		{"an allocation each", func(k int) hold { return hold{addr: v4Allocs(k)} }},
		{"in the nodes' allocation", func(k int) hold {
			return hold{
				addr:      func(i int) string { return fmt.Sprintf("[2001:db8:%x::1]:%d", i%k, 1000+i%60000) },
				nodeAt:    func(i int) string { return fmt.Sprintf("[2001:db8:f000:%x::1]:4242", i) },
				browserAt: func(n int) string { return fmt.Sprintf("[2001:db8:f001:%x::1]:%d", n%200, 5000+n) },
			}
		}},
	}
	for _, shape := range shapes {
		for _, k := range []int{192, 256} {
			for _, u := range []use{usePlain, useOneByte, useAnswered} {
				for _, every := range []time.Duration{4900 * time.Millisecond, time.Second, time.Second / 4} {
					h := shape.hold(k)
					h.k, h.every, h.use, h.lim, h.run = k, every, u, reserveLimits(), 2*time.Minute
					if r := h.play(t); r.in != 20 || r.browsers != r.browserTries {
						t.Errorf("%d /24s %s, %s, every %v: nodes %d/20, browsers %d/%d; %+v", k, shape.name, u, every, r.in, r.browsers, r.browserTries, r.st)
					}
				}
			}
		}
	}
}

// A client that closes its connection after one answer (HTTP/1
// "Connection: close", a health checker) is no slot holder: while 192
// /24s hold the general pending slots, one such client a second from one
// /24 gets every answer, as a client that keeps its connection does. Its
// count was taken back only at an idle moment, which such a connection
// never has, so it counted in full and was refused most of the time.
func TestListenerCloseAfterAnswer(t *testing.T) {
	for _, keep := range []bool{false, true} {
		p := newPools(t, reserveLimits())
		const k = 192
		const rate = 500 // dials a second
		step := time.Second / rate
		ok, tries := 0, 0
		var since time.Duration
		for i, el := 0, time.Duration(0); el < time.Minute; i, el = i+1, el+step {
			heard(p.dial(fmt.Sprintf("10.%d.%d.%d:%d", (i%k)/250, (i%k)%250, 1+(i/k)%200, 1000+i%60000)))
			p.advance(step)
			if since += step; since < time.Second || el < 10*time.Second {
				continue
			}
			since = 0
			tries++
			c := p.dial(fmt.Sprintf("203.0.113.%d:%d", 1+tries%250, 4000+tries))
			if c.server == nil {
				continue
			}
			heard(c)
			p.request(c, false)
			if !isClosed(c.fake) {
				ok++
				if keep {
					p.idle(c)
				}
			}
			c.server.Close()
		}
		if ok != tries {
			t.Errorf("keep-alive %v: %d of %d answered; %+v", keep, ok, tries, p.stats())
		}
	}
}

// A connection refused at a full anonymous pool left the pending pool by
// its first request, at once: its network is not counted for it.
func TestListenerRefusedAnonymousNotCounted(t *testing.T) {
	p := newPools(t, Limits{Pending: 64, Total: 8, PerClient: 4, Idle: 15 * time.Second, MaxAge: time.Minute, HardAge: 5 * time.Minute})
	for i := range 8 {
		p.request(p.dial(fmt.Sprintf("10.%d.0.1:1", 100+i)), false) // an allocation each, kept busy
	}
	c := p.dial("192.0.2.1:1")
	p.request(c, false)
	p.l.mu.Lock()
	h := p.l.historyLocked("192.0.2.0/24", p.clock())
	p.l.mu.Unlock()
	if !isClosed(c.fake) || h != 0 {
		t.Fatalf("refused %v, its network counted %v; want refused and not counted", isClosed(c.fake), h)
	}
}

// One owner's nodes keep a node address each, up to half of the reserve:
// with a flat quarter, an operator with 30 servers had 16 of them back
// after a restart under networks the history can't tell apart (round-8
// #209 follow-up). Past half, the rest wait their turn like anyone.
func TestListenerBigOwnerAfterRestart(t *testing.T) {
	for _, nodes := range []int{30, 40} {
		lim := reserveLimits()
		lim.Node = certNode
		name := func(i int) string { return fmt.Sprintf("srv%d/operator", i) }
		at := func(i int) string { return fmt.Sprintf("198.51.100.%d:4242", i+1) }
		var kept int
		r := hold{k: 256, every: 4 * time.Second, addr: v6Nets(65536), lim: lim, run: 3 * time.Minute, restart: true,
			nodes: nodes, nodeAt: at, node: func(p *pools, i int, c conn) { p.requestAs(c, name(i)) },
			prime: func(p *pools) {
				for i := range nodes {
					c := p.dial(at(i))
					p.requestAs(c, name(i))
					c.server.Close()
					p.advance(time.Second)
				}
				kept = len(p.l.NodeAddrs())
			}}.play(t)
		want := min(nodes, lim.NodeReserve/2)
		if kept != want || r.in < want {
			t.Errorf("one owner with %d nodes: %d addresses kept (want %d), %d back after a restart under 65,536 fresh /48s (want at least %d); %+v",
				nodes, kept, want, r.in, want, r.st)
		}
	}
}

// An insider whose own nodes hold all the node addresses their owner may
// keep, and who holds every slot it can besides (from 192 /24s, or from
// fresh networks the history can't tell apart), still leaves the
// remembered nodes of other owners room to get back in, with or without a
// restart.
func TestListenerInsiderHold(t *testing.T) {
	honest := func(p *pools, i int, c conn) { p.requestAs(c, fmt.Sprintf("h%d/u%d", i, i)) }
	prime := func(p *pools, nodes, addrsEach int) []string {
		for i := range 20 {
			c := p.dial(fmt.Sprintf("203.0.113.%d:4242", i+1))
			honest(p, i, c)
			c.server.Close()
		}
		for n := range nodes {
			for a := range addrsEach {
				c := p.dial(fmt.Sprintf("10.%d.%d.1:1", 200+(n*addrsEach+a)/250, (n*addrsEach+a)%250))
				p.requestAs(c, fmt.Sprintf("evil%d/insider", n))
				c.server.Close()
				p.advance(time.Millisecond)
			}
		}
		var addrs []string
		for _, a := range p.l.NodeAddrs() {
			if a.Owner == "insider" {
				addrs = append(addrs, a.Addr)
			}
		}
		return addrs
	}
	lim := reserveLimits()
	lim.Node = certNode
	// 16 nodes with 4 addresses each, and 192 /24s.
	for _, u := range []use{usePlain, useOneByte, useAnswered} {
		for _, restart := range []bool{false, true} {
			var addrs []string
			h := hold{k: 16 + 192, every: 4 * time.Second, use: u, lim: lim, warm: 2 * time.Minute, run: 3 * time.Minute, restart: restart, node: honest}
			h.prime = func(p *pools) {
				addrs = prime(p, 16, 4)
				for i := range 192 {
					addrs = append(addrs, fmt.Sprintf("10.%d.%d.2", 100+i/250, i%250))
				}
			}
			h.addr = func(i int) string { return fmt.Sprintf("%s:%d", addrs[i%len(addrs)], 1000+i%60000) }
			if r := h.play(t); r.in != 20 {
				t.Errorf("insider, 16 nodes, %s, restart %v: %d of 20 other nodes back; %+v", u, restart, r.in, r.st)
			}
		}
	}
	// 64 nodes with an address each (their owner keeps half the reserve),
	// four connections from each, and fresh /48s, after a restart.
	var addrs []string
	h := hold{every: 4 * time.Second, lim: lim, warm: 2 * time.Minute, run: 3 * time.Minute, restart: true, node: honest}
	h.prime = func(p *pools) { addrs = prime(p, 64, 1) }
	fresh := v6Nets(65536)
	h.k = 4*lim.NodeReserve/2 + 256
	h.addr = func(i int) string {
		if j := i % h.k; j < 4*len(addrs) {
			return fmt.Sprintf("%s:%d", addrs[j%len(addrs)], 1000+i%60000)
		}
		return fresh(i)
	}
	if r := h.play(t); r.in != 20 || len(addrs) != lim.NodeReserve/2 {
		t.Errorf("insider, 64 nodes (%d addresses kept) and fresh /48s after a restart: %d of 20 other nodes back; %+v", len(addrs), r.in, r.st)
	}
}

// Networks the history counts are told apart from newcomers from their
// second connection on: 65,536 /48s, each used in turn, hold the general
// slots against nodes and browsers only until each has been used once.
// (The table keeps historyKeys networks; it kept 16,384, and 20,000 /48s
// held the slots for as long as they kept it up.)
func TestListenerFreshNetworksCounted(t *testing.T) {
	const nets = 65536
	every := 4 * time.Second
	warm := time.Duration(nets/256)*every + time.Minute // each network used once, and some again
	r := hold{k: 256, every: every, addr: v6Nets(nets), lim: reserveLimits(), warm: warm, run: 2 * time.Minute}.play(t)
	if r.in != 20 || r.browsers != r.browserTries {
		t.Errorf("%d /48s in turn: nodes %d/20, browsers %d/%d; %+v", nets, r.in, r.browsers, r.browserTries, r.st)
	}
}

// A full anonymous pool, none of it idle or past MaxAge, makes room from
// the network holding the most of it for a newcomer whose network holds
// fewer: with connections kept active (a response the client never takes)
// and replaced before MaxAge, 32 /24s held every slot and browsers were
// refused. A newcomer that ties with every network is still refused.
func TestListenerAnonymousCrowd(t *testing.T) {
	p := newPools(t, reserveLimits())
	var held []conn
	for n := range 32 {
		for a := range 4 {
			for range 8 {
				c := p.dial(fmt.Sprintf("10.9.%d.%d:%d", n, a+1, 1000+len(held)))
				p.request(c, false) // and the response never taken
				held = append(held, c)
			}
		}
	}
	if st := p.stats(); st.Anonymous != 1024 {
		t.Fatalf("the hold: %+v", st)
	}
	p.advance(5 * time.Second)
	for i := range 20 {
		b := p.dial(fmt.Sprintf("192.0.2.%d:5555", i+1))
		p.request(b, false)
		if isClosed(b.fake) {
			t.Fatalf("browser %d refused with the anonymous pool held by 32 /24s; %+v", i, p.stats())
		}
	}
	if st := p.stats(); st.Anonymous != 1024 || st.Evicted != 20 {
		t.Fatalf("stats %+v", st)
	}
	// Our own: no room from the address's own busy connections.
	if c := p.dial("10.9.0.1:9"); func() bool { p.request(c, false); return !isClosed(c.fake) }() {
		t.Fatal("a crowded network's newcomer displaced another busy connection")
	}

	// One busy connection in each of 1,024 allocations; and in each of
	// 1,024 /48s of one allocation, for a newcomer of that allocation.
	for _, shape := range []struct{ at, newcomer string }{
		{"[2001:%x:0::1]:1", "[2001:db8::1]:1"},
		{"[2001:db8:%x::1]:1", "[2001:db8:ffff::1]:1"},
	} {
		p2 := newPools(t, reserveLimits())
		for n := range 1024 {
			p2.request(p2.dial(fmt.Sprintf(shape.at, n+1)), false)
		}
		b := p2.dial(shape.newcomer)
		p2.request(b, false)
		if !isClosed(b.fake) {
			t.Fatalf("a newcomer displaced a busy connection that was the only one of %s", shape.at)
		}
	}
}
