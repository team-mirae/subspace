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
)

// ConnLimiter bounds the connections of a listener, per client, per site
// and in all. A connection over a client's or a site's share is closed on
// arrival. When the listener is full, a new connection is not refused:
// the longest-idle connection of whoever holds the most is closed to make
// room (or, if they have none idle, the longest-idle one of anyone), so
// that holding connections open can't lock everyone else out; a browser
// whose idle connection goes opens another when it next needs one. Only
// when no connection at all is idle is the new one refused.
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
// site's (the IPv4 /24 or the IPv6 /48).
func sourceOf(a net.Addr) (src, site netip.Addr) {
	ta, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.Addr{}, netip.Addr{}
	}
	ip := ta.AddrPort().Addr().Unmap()
	bits, siteBits := 32, 24
	if ip.Is6() {
		bits, siteBits = 64, 48
	}
	p, _ := ip.Prefix(bits)
	s, _ := ip.Prefix(siteBits)
	return p.Addr(), s.Addr()
}

// admit counts c in, or reports false.
func (l *ConnLimiter) admit(c *limitedConn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.bySrc[c.src] >= l.perSource || l.bySite[c.site] >= l.perSite {
		return false
	}
	if len(l.conns) >= l.max {
		old := l.victimLocked()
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

// victimLocked picks the connection to close for a new one: the
// longest-idle of the source holding the most, else the longest-idle of
// all; nil if none is idle.
func (l *ConnLimiter) victimLocked() *limitedConn {
	var top netip.Addr
	most := 0
	for src, n := range l.bySrc {
		if n > most {
			top, most = src, n
		}
	}
	var mine, any *limitedConn
	for c := range l.conns {
		if !c.idle {
			continue
		}
		if c.src == top && (mine == nil || c.since.Before(mine.since)) {
			mine = c
		}
		if any == nil || c.since.Before(any.since) {
			any = c
		}
	}
	if mine != nil {
		return mine
	}
	return any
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
