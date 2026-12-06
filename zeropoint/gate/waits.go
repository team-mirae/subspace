// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"net/netip"
	"sync"
	"time"
)

// LongWaitAfter is how long any request may wait for its upstream to
// start an answer. Past it, a request waits on (up to the upstream header
// timeout) only while its site has fewer than its share of such long waits
// (DefaultMaxLongWaitsPerSite); others end with 504. Long polls keep
// working, a few per site at a time, and a site that sends requests to an
// upstream path that hangs holds its connections for a minute, as before
// round 7, not for the whole header timeout.
const LongWaitAfter = time.Minute

// DefaultMaxLongWaitsPerSite is how many requests of one site (an IPv4 /24
// or an IPv6 /48) may wait longer than LongWaitAfter for their upstream's
// headers at once.
const DefaultMaxLongWaitsPerSite = 64

// siteCount counts something per site.
type siteCount struct {
	mu     sync.Mutex
	bySite map[netip.Addr]int
}

// take counts one in for site unless it holds max already.
func (s *siteCount) take(site netip.Addr, max int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bySite[site] >= max {
		return false
	}
	if s.bySite == nil {
		s.bySite = map[netip.Addr]int{}
	}
	s.bySite[site]++
	return true
}

func (s *siteCount) give(site netip.Addr) {
	s.mu.Lock()
	if s.bySite[site]--; s.bySite[site] <= 0 {
		delete(s.bySite, site)
	}
	s.mu.Unlock()
}

func (s *siteCount) held(site netip.Addr) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bySite[site]
}

// Wait states of an exchange (exchange.wait).
const (
	waitHeaders = iota // the upstream hasn't answered yet
	waitLong           // ... and the request holds one of its site's long waits
	waitOver           // the upstream answered, or the request is over
)

// watchWait starts the clock on the upstream's answer; stop ends it. When
// the clock runs out the request takes one of its site's long waits, or is
// cancelled.
func (x *exchange) watchWait() {
	g := x.g
	if g.longWaitsPerSite <= 0 || g.headerWait <= g.waitAfter {
		return
	}
	x.waitTimer = time.AfterFunc(g.waitAfter, func() {
		x.waitMu.Lock()
		defer x.waitMu.Unlock()
		if x.wait != waitHeaders {
			return
		}
		site := siteOf(x.ip)
		if g.longWaits.take(site, g.longWaitsPerSite) {
			x.wait = waitLong
			return
		}
		x.wait = waitOver
		x.waitCut.Store(true)
		x.cancel()
	})
}

// stopWait marks the upstream's answer as in (or the request as over) and
// gives back the long wait the request held.
func (x *exchange) stopWait() {
	x.waitMu.Lock()
	defer x.waitMu.Unlock()
	if x.waitTimer != nil {
		x.waitTimer.Stop()
	}
	if x.wait == waitLong {
		x.g.longWaits.give(siteOf(x.ip))
	}
	x.wait = waitOver
}
