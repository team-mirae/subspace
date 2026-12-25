// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/ratelimit"
)

// Connection limits for the public listeners. Every connection holds a
// descriptor and buffers whether or not a request ever comes, so without a
// bound one client could take every descriptor the process has, and the
// gate would refuse everyone.
const (
	// DefaultMaxConns bounds the connections a listener holds (midway takes
	// fewer on a host with little memory: DefaultConns);
	// DefaultMaxPerSource those of one client (an IPv4 address or an IPv6
	// /64) and DefaultMaxPerSite those of an IPv4 /24 or an IPv6 /48 (one
	// party's addresses, usually).
	DefaultMaxConns     = 4096
	DefaultMaxPerSource = 64
	DefaultMaxPerSite   = 256
	// DefaultMaxUpgradesPerSite bounds the WebSockets of a site, which no
	// rate rule ends (see Gate.SetMaxUpgradesPerSite).
	DefaultMaxUpgradesPerSite = 64
	// allocationShare is the part of a full listener, one in so many, that
	// the connections of one allocation (an IPv4 /16 or an IPv6 /32) may hold
	// without being the first to make room.
	allocationShare = 16
	// settling is how long a connection that has no request is left alone
	// where others can make room: its client may still be shaking hands, or
	// have the next request on its way.
	settling = 3 * time.Second
)

// ConnLimiter bounds the connections of a listener, per client, per site
// and in all. A client or a site that holds its share makes room for its
// next connection with its own longest-idle one, or if none is idle with
// the one that has gone longest without a request at an upstream; only
// when every one of them has a request there is the newcomer closed on
// arrival. An address is often many people's, and one of them mustn't keep
// the rest of a carrier's NAT off every route with connections that do
// nothing (round 11), nor with ones kept busy by a request the gate has
// refused already, waiting for its body or for its answer to be taken
// (round 12).
//
// When the listener is full, whoever holds more than a share of it makes
// room: the allocation holding the most, if that is more than one in
// allocationShare of all, or else the site holding the most, if that is more
// than the cap divided by the number of sites (the newcomer's counted). A
// newcomer from elsewhere always gets in: in place of the longest-idle
// connection there, or else the longest-idle one of anyone, or else a busy one
// there, of its biggest site the one that has gone longest without a request at
// an upstream, or if they all have one the longest-busy. Requests may last as
// long as they like (a slow download, a long poll, a WebSocket), so if only
// idle ones went a few sites holding slow requests open could keep everyone
// else out (round-6 #180), and so could an allocation with a site for each
// connection (an IPv6 /32 has 65,536). A browser whose idle connection goes
// opens another when it next needs one.
//
// A newcomer from there, or from an allocation or a site that holds as much,
// gets in the same way at the cost of its own, for a busy connection only if
// its site holds fewer than the biggest. Whoever wants to keep others out
// comes back at once for each connection that was closed, and among busy ones
// that of a visitor who has just come in, and is still shaking hands, is the
// longest-idle of all. So a connection counts as idle here once it has been
// for settling, or if more than a quarter of all are.
//
// If nobody holds more than a share, the longest-idle connection makes room,
// and if none is idle the newcomer is refused. For that each connection has
// to be from a site of its own, and those from allocationShare allocations or
// more.
//
// Where the longest-idle one of anyone goes and none has been idle for
// settling, one counts as many times as its allocation has idle ones. Whoever
// opens theirs again faster than a visitor far away shakes hands has the
// younger ones, but has more of them.
//
// Attach the limiter to the server, so it knows which connections are idle
// and which have a request at an upstream. SetMemory bounds what they hold
// in all (memory.go).
type ConnLimiter struct {
	max, perSource, perSite int
	now                     func() time.Time
	memoryBound             // memory.go

	refused *ratelimit.Tiered // pace.go

	mu     sync.Mutex
	conns  connSet
	bySrc  map[netip.Addr]connSet
	bySite map[netip.Addr]connSet
	byWide map[netip.Addr]connSet // by allocation (wideOf)
}

type connSet map[*limitedConn]struct{}

func addTo(m map[netip.Addr]connSet, k netip.Addr, c *limitedConn) connSet {
	s := m[k]
	if s == nil {
		s = connSet{}
		m[k] = s
	}
	s[c] = struct{}{}
	return s
}

func removeFrom(m map[netip.Addr]connSet, k netip.Addr, c *limitedConn) {
	s := m[k]
	if delete(s, c); len(s) == 0 {
		delete(m, k)
	}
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
		memoryBound: memoryBound{memory: heldMemory, wait: memoryWait, asked: make(chan struct{}, 1)},
		refused:     newRefused(),
		conns:       connSet{}, bySrc: map[netip.Addr]connSet{}, bySite: map[netip.Addr]connSet{}, byWide: map[netip.Addr]connSet{}}
}

// Attach makes srv, which serves the limiter's listener, tell it what its
// connections are doing. Call it before serving.
func (l *ConnLimiter) Attach(srv *http.Server) {
	srv.ConnState = l.ConnState
	srv.DisableGeneralOptionsHandler = true // net/http would answer "OPTIONS *" itself, at any pace
	srv.ConnContext = func(ctx context.Context, nc net.Conn) context.Context {
		if c := limited(nc); c != nil {
			return context.WithValue(ctx, connKey{}, c)
		}
		return ctx
	}
}

// connKey is the context key under which Attach puts a request's
// connection.
type connKey struct{}

// connOf returns the limited connection r came on, or nil.
func connOf(r *http.Request) *limitedConn {
	c, _ := r.Context().Value(connKey{}).(*limitedConn)
	return c
}

// limited is the limiter's connection under the server's, or nil.
func limited(c net.Conn) *limitedConn {
	if tc, ok := c.(interface{ NetConn() net.Conn }); ok {
		c = tc.NetConn()
	}
	lc, _ := c.(*limitedConn)
	return lc
}

// Listener wraps ln (a TCP listener, under any TLS layer).
func (l *ConnLimiter) Listener(ln net.Listener) net.Listener {
	return &limitedListener{Listener: ln, l: l}
}

// ConnState is for http.Server.ConnState: a connection is idle while it is
// new (no request yet) or between requests.
func (l *ConnLimiter) ConnState(c net.Conn, s http.ConnState) {
	lc := limited(c)
	if lc == nil {
		return
	}
	l.mu.Lock()
	lc.idle, lc.since = s == http.StateNew || s == http.StateIdle, l.now()
	lc.rested = lc.since
	l.mu.Unlock()
}

// CloseIdle closes the connections without a request, for a server that
// stops: http.Server.Shutdown closes those that have had one, but leaves a
// new one open for five seconds in case it makes one, and nobody is served
// meanwhile.
func (l *ConnLimiter) CloseIdle() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for c := range l.conns {
		if c.idle {
			l.closeLocked(c)
		}
	}
}

// EndIdle ends the connections that have been idle for after, until ctx ends.
// The server's own IdleTimeout is not to be used on this listener: midway's
// publicServer says why.
func (l *ConnLimiter) EndIdle(ctx context.Context, after time.Duration) {
	t := time.NewTicker(after / 10)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		l.mu.Lock()
		now := l.now()
		for c := range l.conns {
			if c.idle && now.Sub(c.since) >= after {
				// The server waits for a request and gets this error,
				// or what tlsConn makes of it.
				c.SetReadDeadline(time.Unix(1, 0))
			}
		}
		l.mu.Unlock()
	}
}

// atUpstream notes that a request on c is at its upstream, and the returned
// function that it no longer is. c may be nil.
func (c *limitedConn) atUpstream() (done func()) {
	if c == nil {
		return func() {}
	}
	c.l.mu.Lock()
	c.proxied++
	c.l.mu.Unlock()
	return func() {
		c.l.mu.Lock()
		if c.proxied--; c.proxied == 0 {
			c.rested = c.l.now()
		}
		c.l.mu.Unlock()
	}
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

// wideOf is the allocation of a client (sourceOf's src): the IPv4 /16 or the
// IPv6 /32.
func wideOf(src netip.Addr) netip.Addr {
	bits := 16
	if src.Is6() {
		bits = 32
	}
	p, _ := src.Prefix(bits)
	return p.Addr()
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
	c.gone, c.ended, c.pace.now = make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
	c.wide = wideOf(c.src)
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := l.bySrc[c.src]; len(s) >= l.perSource && !l.makeRoomLocked(s) {
		return false
	}
	if s := l.bySite[c.site]; len(s) >= l.perSite && !l.makeRoomLocked(s) {
		return false
	}
	if len(l.conns) >= l.max {
		old := l.victimLocked(c)
		if old == nil {
			return false
		}
		l.closeLocked(old)
	}
	c.idle, c.since = true, l.now()
	c.rested = c.since
	l.conns[c] = struct{}{}
	addTo(l.bySrc, c.src, c)
	c.ofSite = addTo(l.bySite, c.site, c)
	addTo(l.byWide, c.wide, c)
	return true
}

// makeRoomLocked closes the longest-idle of set (one client's connections,
// one site's), or if none has been idle for settling the longest-resting, and
// reports whether there was one.
func (l *ConnLimiter) makeRoomLocked(set connSet) bool {
	old, _ := longestIdle(set)
	if old == nil || old.since.After(l.now().Add(-settling)) {
		old = longestResting(set)
	}
	if old == nil {
		return false
	}
	l.closeLocked(old)
	return true
}

// longestIdle is the connection of set that has been idle the longest, or
// nil if none is, and how many are.
func longestIdle(set connSet) (old *limitedConn, n int) {
	for o := range set {
		if !o.idle {
			continue
		}
		if n++; old == nil || o.since.Before(old.since) {
			old = o
		}
	}
	return old, n
}

// longestResting is the connection of set that has gone longest without a
// request at an upstream; nil if every one has one now.
func longestResting(set connSet) *limitedConn {
	var old *limitedConn
	for o := range set {
		if o.proxied == 0 && (old == nil || o.rested.Before(old.rested)) {
			old = o
		}
	}
	return old
}

// closeLocked closes a connection to make room: the server's read fails,
// and it lets go of it.
func (l *ConnLimiter) closeLocked(c *limitedConn) {
	l.dropLocked(c)
	c.Conn.Close()
}

// givesWay is the connection of set to close when none is idle: of the
// site that holds the most, the longest-resting, or if none rests the
// longest-busy.
func (l *ConnLimiter) givesWay(set connSet) *limitedConn {
	var c *limitedConn
	most := 0
	for o := range set {
		if n := len(o.ofSite); n > most || n == most && o.busyLonger(c) {
			c, most = o, n
		}
	}
	return c
}

// busyLonger reports whether c gives way before o, both of them busy.
func (c *limitedConn) busyLonger(o *limitedConn) bool {
	if c.proxied == 0 || o.proxied == 0 {
		return c.proxied == 0 && (o.proxied != 0 || c.rested.Before(o.rested))
	}
	return c.since.Before(o.since)
}

// holdsMost is which of the sites, or allocations, in by holds the most
// connections, and how many.
func holdsMost(by map[netip.Addr]connSet) (top netip.Addr, most int) {
	for a, s := range by {
		if len(s) > most {
			top, most = a, len(s)
		}
	}
	return top, most
}

// victimLocked picks the connection of a full listener to close for c, or
// nil if c is to be refused (see ConnLimiter).
func (l *ConnLimiter) victimLocked(c *limitedConn) *limitedConn {
	crowd, own := l.crowdLocked(c)
	any, n := longestIdle(l.conns)
	// Whoever would hold as much as the crowd makes room themselves, so two
	// can't take turns closing each other's.
	among := crowd != nil && len(own)+1 >= len(crowd)
	if among {
		crowd = own
	}
	settled := l.now().Add(-settling)
	if o, _ := longestIdle(crowd); o != nil && !o.since.After(settled) {
		return o
	}
	if any != nil && !any.since.After(settled) {
		return any
	}
	if crowd == nil || n > l.max/4 {
		return l.youngLocked(n)
	}
	o := l.givesWay(crowd)
	if among && (o == nil || len(l.bySite[c.site])+1 >= len(o.ofSite)) {
		return nil
	}
	return o
}

// youngLocked is the connection to close when n are idle and none has been for
// settling: the longest-idle one, each counted as many times as its allocation
// has idle ones; nil if n is 0.
func (l *ConnLimiter) youngLocked(n int) (young *limitedConn) {
	if n == 0 {
		return nil
	}
	var most time.Duration
	now := l.now()
	for _, set := range l.byWide {
		o, m := longestIdle(set)
		if o == nil {
			continue
		}
		if w := now.Sub(o.since) * time.Duration(m); young == nil || w > most {
			young, most = o, w
		}
	}
	return young
}

// crowdLocked is the connections of whoever holds more than a share of the
// listener, the allocation holding the most or else the site, and those of
// c's allocation, or site; nil if nobody does.
func (l *ConnLimiter) crowdLocked(c *limitedConn) (crowd, own connSet) {
	if wide, most := holdsMost(l.byWide); most > l.max/allocationShare {
		return l.byWide[wide], l.byWide[c.wide]
	}
	sites := len(l.bySite)
	if len(l.bySite[c.site]) == 0 {
		sites++
	}
	if site, most := holdsMost(l.bySite); most > max(l.max/sites, 1) {
		return l.bySite[site], l.bySite[c.site]
	}
	return nil, nil
}

func (l *ConnLimiter) dropLocked(c *limitedConn) {
	if _, ok := l.conns[c]; !ok {
		return
	}
	delete(l.conns, c)
	close(c.gone)
	removeFrom(l.bySrc, c.src, c)
	removeFrom(l.bySite, c.site, c)
	removeFrom(l.byWide, c.wide, c)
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
	wide      netip.Addr // the allocation of both
	once      sync.Once
	gone      chan struct{} // closed when the limiter lets go of it
	ended     chan struct{} // closed when the server does

	// Guarded by the limiter's mutex. ofSite is its site's connections, while
	// it is held. since is when the server last said whether the connection is
	// idle. proxied is how many of its requests are at an upstream; at 0 it
	// rests, idle or not, and has since rested.
	ofSite  connSet
	idle    bool
	since   time.Time
	proxied int
	rested  time.Time

	gzip atomic.Int64 // what its answers hold of the budget for compressing
	pace pacing       // pace.go

	// For the goroutine that reads from it (turnOf): how many requests it has
	// read since room was made in memory, at the time room.
	reads int
	room  time.Time
}

func (c *limitedConn) Close() error {
	c.once.Do(func() {
		c.l.mu.Lock()
		c.l.dropLocked(c)
		c.l.mu.Unlock()
		close(c.ended)
	})
	return c.Conn.Close()
}
