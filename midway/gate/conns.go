// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// Connection limits for the public listeners. Every connection holds a
// descriptor and buffers whether or not a request ever comes, so without a
// bound one client could take every descriptor the process has, and the
// gate would refuse everyone.
const (
	// DefaultMaxConns bounds the connections a listener holds;
	// DefaultMaxPerSource those of one client (an IPv4 address or an IPv6
	// /64) and DefaultMaxPerSite those of an IPv4 /24 or an IPv6 /48 (one
	// party's addresses, usually).
	DefaultMaxConns     = 4096
	DefaultMaxPerSource = 64
	DefaultMaxPerSite   = 256
	// DefaultMaxUpgradesPerSite bounds the WebSockets of a site, which no
	// rate rule ends (see Gate.SetMaxUpgradesPerSite).
	DefaultMaxUpgradesPerSite = 64
)

// ConnLimiter bounds the connections of a listener, per client, per site
// and in all. A client or a site that holds its share makes room for its
// next connection with its own longest-idle one; only when none of them is
// idle is the newcomer closed on arrival. (It used to be refused whatever
// the others were doing, and an address is often many people's: one of
// them holding its share of idle connections kept the rest of a carrier's
// NAT off every route; round 11.) When the listener is full, a new
// connection is not refused:
// the longest-idle connection of whoever holds the most is closed to make
// room (or, if they have none idle, the longest-idle one of anyone), so
// that holding connections open can't lock everyone else out; a browser
// whose idle connection goes opens another when it next needs one.
//
// When no connection is idle, a busy one is closed instead if the site
// holding the most holds more than its fair share (the cap divided by the
// number of sites, the newcomer's counted) and the newcomer's site holds
// fewer: the one of that site that has been busy longest goes. Requests
// may last as long as they like (a slow download, a long poll, a
// WebSocket), so without this a few sites holding slow requests open
// could fill the listener and keep everyone else out (round-6 #180).
// Only a newcomer from a site that already holds as much as anyone is
// refused.
//
// Set the server's ConnState to the limiter's, so it knows which
// connections are idle.
type ConnLimiter struct {
	max, perSource, perSite int
	now                     func() time.Time

	mu     sync.Mutex
	conns  map[*limitedConn]struct{}
	bySrc  map[netip.Addr]int
	bySite map[netip.Addr]int
}

// NewConnLimiter returns a limiter (values below 1 take the defaults).
func NewConnLimiter(max, perSource, perSite int) *ConnLimiter {
	if max < 1 {
		max = DefaultMaxConns
	}
	if perSource < 1 {
		perSource = DefaultMaxPerSource
	}
	if perSite < 1 {
		perSite = DefaultMaxPerSite
	}
	return &ConnLimiter{max: max, perSource: perSource, perSite: perSite, now: time.Now,
		conns: map[*limitedConn]struct{}{}, bySrc: map[netip.Addr]int{}, bySite: map[netip.Addr]int{}}
}

// Listener wraps ln (a TCP listener, under any TLS layer).
func (l *ConnLimiter) Listener(ln net.Listener) net.Listener {
	return &limitedListener{Listener: ln, l: l}
}

// ConnState is for http.Server.ConnState: a connection is idle while it is
// new (no request yet) or between requests.
func (l *ConnLimiter) ConnState(c net.Conn, s http.ConnState) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	lc, ok := c.(*limitedConn)
	if !ok {
		return
	}
	l.mu.Lock()
	lc.idle, lc.since = s == http.StateNew || s == http.StateIdle, l.now()
	l.mu.Unlock()
}

// Conns returns how many connections the limiter holds.
func (l *ConnLimiter) Conns() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.conns)
}

// sourceOf is a client's unit (the IPv4 address or the IPv6 /64) and its
// site's (the IPv4 /24 or the IPv6 /48). A 6to4 or NAT64 address counts
// as the IPv4 address it carries (embeddedIPv4).
func sourceOf(a net.Addr) (src, site netip.Addr) {
	ta, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.Addr{}, netip.Addr{}
	}
	return prefixes(ta.AddrPort().Addr().Unmap())
}

// siteOf is the site of an address in text (clientIP's form).
func siteOf(ip string) netip.Addr {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}
	}
	_, site := prefixes(a.Unmap())
	return site
}

func prefixes(ip netip.Addr) (src, site netip.Addr) {
	ip = embeddedIPv4(ip.Unmap().WithZone(""))
	bits, siteBits := 32, 24
	if ip.Is6() {
		bits, siteBits = 64, 48
	}
	p, _ := ip.Prefix(bits)
	s, _ := ip.Prefix(siteBits)
	return p.Addr(), s.Addr()
}

// nat64 is the well-known NAT64 prefix (RFC 6052).
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// embeddedIPv4 returns the IPv4 address a 6to4 (2002::/16, the address in
// bits 16-47) or NAT64 (64:ff9b::/96, the last 32 bits) address stands
// for, and any other address as it is. Each IPv4 address has a /48 of
// 6to4 space of its own: counted as IPv6, one IPv4 address would be a
// site with 65,536 clients, and 16 IPv4 /24s would be 4,096 sites. The
// coordinator counts them the same way (server/ratelimit).
func embeddedIPv4(a netip.Addr) netip.Addr {
	if !a.Is6() {
		return a
	}
	b := a.As16()
	switch {
	case b[0] == 0x20 && b[1] == 0x02:
		return netip.AddrFrom4([4]byte(b[2:6]))
	case nat64.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16]))
	}
	return a
}

// admit counts c in, or reports false.
func (l *ConnLimiter) admit(c *limitedConn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.bySrc[c.src] >= l.perSource && !l.makeRoomLocked(func(o *limitedConn) bool { return o.src == c.src }) {
		return false
	}
	if l.bySite[c.site] >= l.perSite && !l.makeRoomLocked(func(o *limitedConn) bool { return o.site == c.site }) {
		return false
	}
	if len(l.conns) >= l.max {
		old := l.victimLocked(c)
		if old == nil {
			return false
		}
		l.dropLocked(old)
		old.Conn.Close() // the server's read fails, and it lets go of it
	}
	c.idle, c.since = true, l.now()
	l.conns[c] = struct{}{}
	l.bySrc[c.src]++
	l.bySite[c.site]++
	return true
}

// makeRoomLocked closes the longest-idle of the connections that are
// among (one client's, one site's), and reports whether there was one.
func (l *ConnLimiter) makeRoomLocked(among func(*limitedConn) bool) bool {
	var old *limitedConn
	for o := range l.conns {
		if o.idle && among(o) && (old == nil || o.since.Before(old.since)) {
			old = o
		}
	}
	if old == nil {
		return false
	}
	l.dropLocked(old)
	old.Conn.Close() // the server's read fails, and it lets go of it
	return true
}

// victimLocked picks the connection to close for c: the longest-idle of
// the source holding the most, else the longest-idle of all, else (none
// being idle) the longest-busy of the site holding the most, if that site
// is over its fair share and c's holds fewer; nil if none of these.
func (l *ConnLimiter) victimLocked(c *limitedConn) *limitedConn {
	var top netip.Addr
	most := 0
	for src, n := range l.bySrc {
		if n > most {
			top, most = src, n
		}
	}
	var mine, any *limitedConn
	for o := range l.conns {
		if !o.idle {
			continue
		}
		if o.src == top && (mine == nil || o.since.Before(mine.since)) {
			mine = o
		}
		if any == nil || o.since.Before(any.since) {
			any = o
		}
	}
	if mine != nil {
		return mine
	}
	if any != nil {
		return any
	}
	var site netip.Addr
	most = 0
	for s, n := range l.bySite {
		if n > most {
			site, most = s, n
		}
	}
	sites := len(l.bySite)
	if l.bySite[c.site] == 0 {
		sites++
	}
	// After the swap c's site still holds fewer than the biggest held
	// before it, so two sites can't take turns closing each other's.
	if most <= l.max/sites || l.bySite[c.site]+1 >= most {
		return nil
	}
	var busy *limitedConn
	for o := range l.conns {
		if o.site == site && (busy == nil || o.since.Before(busy.since)) {
			busy = o
		}
	}
	return busy
}

func (l *ConnLimiter) dropLocked(c *limitedConn) {
	if _, ok := l.conns[c]; !ok {
		return
	}
	delete(l.conns, c)
	if l.bySrc[c.src]--; l.bySrc[c.src] <= 0 {
		delete(l.bySrc, c.src)
	}
	if l.bySite[c.site]--; l.bySite[c.site] <= 0 {
		delete(l.bySite, c.site)
	}
}

type limitedListener struct {
	net.Listener
	l *ConnLimiter
}

// Accept returns the next connection within the limits; those over them
// are closed here and never reach the server.
func (ln *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := ln.Listener.Accept()
		if err != nil {
			return nil, err
		}
		lc := &limitedConn{Conn: c, l: ln.l}
		lc.src, lc.site = sourceOf(c.RemoteAddr())
		if ln.l.admit(lc) {
			return lc, nil
		}
		c.Close()
	}
}

type limitedConn struct {
	net.Conn
	l         *ConnLimiter
	src, site netip.Addr
	once      sync.Once

	// Guarded by the limiter's mutex.
	idle  bool
	since time.Time
}

func (c *limitedConn) Close() error {
	c.once.Do(func() {
		c.l.mu.Lock()
		c.l.dropLocked(c)
		c.l.mu.Unlock()
	})
	return c.Conn.Close()
}
