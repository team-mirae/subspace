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
// (round 12). When the listener is full, a new connection is not refused:
// the longest-idle connection of whoever holds the most is closed to make
// room (or, if they have none idle, the longest-idle one of anyone), so
// that holding connections open can't lock everyone else out; a browser
// whose idle connection goes opens another when it next needs one.
//
// When no connection is idle, a busy one is closed instead if the site
// holding the most holds more than its fair share (the cap divided by the
// number of sites, the newcomer's counted) and the newcomer's site holds
// fewer: the one of that site that has gone longest without a request at an
// upstream, or if they all have one the longest-busy. Requests may last as
// long as they like (a slow download, a long poll, a WebSocket), so without
// this a few sites holding slow requests open could fill the listener and
// keep everyone else out (round-6 #180).
// Only a newcomer from a site that already holds as much as anyone is
// refused.
//
// Attach the limiter to the server, so it knows which connections are idle
// and which have a request at an upstream. SetMemory bounds what they hold
// in all (memory.go).
type ConnLimiter struct {
	max, perSource, perSite int
	now                     func() time.Time
	memoryBound             // memory.go

	mu     sync.Mutex
	conns  connSet
	bySrc  map[netip.Addr]connSet
	bySite map[netip.Addr]connSet
}

type connSet map[*limitedConn]struct{}

func addTo(m map[netip.Addr]connSet, k netip.Addr, c *limitedConn) {
	s := m[k]
	if s == nil {
		s = connSet{}
		m[k] = s
	}
	s[c] = struct{}{}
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
		conns:       connSet{}, bySrc: map[netip.Addr]connSet{}, bySite: map[netip.Addr]connSet{}}
}

// Attach makes srv, which serves the limiter's listener, tell it what its
// connections are doing. Call it before serving.
func (l *ConnLimiter) Attach(srv *http.Server) {
	srv.ConnState = l.ConnState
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
	c.gone, c.ended = make(chan struct{}), make(chan struct{})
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
	addTo(l.bySite, c.site, c)
	return true
}

// makeRoomLocked closes the longest-idle of set (one client's connections,
// one site's), or if none is idle the longest-resting, and reports whether
// there was one.
func (l *ConnLimiter) makeRoomLocked(set connSet) bool {
	var old *limitedConn
	for o := range set {
		if o.idle && (old == nil || o.since.Before(old.since)) {
			old = o
		}
	}
	if old == nil {
		old = longestResting(set)
	}
	if old == nil {
		return false
	}
	l.closeLocked(old)
	return true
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

// victimLocked picks the connection to close for c: the longest-idle of
// the source holding the most, else the longest-idle of all, else (none
// being idle) one of the site holding the most, if that site is over its
// fair share and c's holds fewer: its longest-resting, or if none rests its
// longest-busy; nil if none of these.
func (l *ConnLimiter) victimLocked(c *limitedConn) *limitedConn {
	var top netip.Addr
	most := 0
	for src, s := range l.bySrc {
		if len(s) > most {
			top, most = src, len(s)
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
	for s, set := range l.bySite {
		if len(set) > most {
			site, most = s, len(set)
		}
	}
	sites := len(l.bySite)
	if len(l.bySite[c.site]) == 0 {
		sites++
	}
	// After the swap c's site still holds fewer than the biggest held
	// before it, so two sites can't take turns closing each other's.
	if most <= l.max/sites || len(l.bySite[c.site])+1 >= most {
		return nil
	}
	if old := longestResting(l.bySite[site]); old != nil {
		return old
	}
	var busy *limitedConn
	for o := range l.bySite[site] {
		if busy == nil || o.since.Before(busy.since) {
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
	close(c.gone)
	removeFrom(l.bySrc, c.src, c)
	removeFrom(l.bySite, c.site, c)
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
	gone      chan struct{} // closed when the limiter lets go of it
	ended     chan struct{} // closed when the server does

	// Guarded by the limiter's mutex. since is when the server last said
	// whether the connection is idle. proxied is how many of its requests
	// are at an upstream; at 0 it rests, idle or not, and has since rested.
	idle    bool
	since   time.Time
	proxied int
	rested  time.Time

	gzip atomic.Int64 // what its answers hold of the budget for compressing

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
