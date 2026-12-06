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
			if b := p.dial(fmt.Sprintf("192.0.2.%d:%d", 1+r.browserTries%200, 5000+r.browserTries)); b.server != nil {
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

// v4Nets is one address in each of k /24s.
func v4Nets(k int) func(int) string {
	return func(i int) string { return fmt.Sprintf("10.%d.%d.1:%d", (i%k)/250, (i%k)%250, 1000+i%60000) }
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
// known) and browsers get in (round-8 #209 and its follow-ups).
func TestListenerHoldVariants(t *testing.T) {
	for _, k := range []int{192, 256} {
		for _, u := range []use{usePlain, useOneByte, useAnswered} {
			for _, every := range []time.Duration{4900 * time.Millisecond, time.Second, time.Second / 4} {
				r := hold{k: k, every: every, use: u, addr: v4Nets(k), lim: reserveLimits(), run: 2 * time.Minute}.play(t)
				if r.in != 20 || r.browsers != r.browserTries {
					t.Errorf("%d /24s, %s, every %v: nodes %d/20, browsers %d/%d; %+v", k, u, every, r.in, r.browsers, r.browserTries, r.st)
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
		p.request(p.dial(fmt.Sprintf("198.51.%d.1:1", 100+i)), false) // a /24 each, kept busy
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
