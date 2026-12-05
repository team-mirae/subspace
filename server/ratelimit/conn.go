// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Limits are the connection limits of a Listener. A zero count is no
// limit; a zero duration never expires anything.
//
// Every connection starts out pending: accepted, its handshake and first
// request still to come. At its first request it is classified. One whose
// TLS handshake ended with a client certificate goes to the node pool;
// every other one (a browser, a client enrolling, anyone) is anonymous.
//
// Per-client limits count an IPv4 address or an IPv6 /64, with twice as
// many for a /56 and four times as many for a /48 or an IPv4 /24, so one
// network can't take every slot by spreading out.
type Limits struct {
	// Pending connections: in total, and per client.
	Pending int
	// Anonymous connections past their first request: in total, and per
	// client (PerClient applies to pending connections too, counted apart).
	Total, PerClient int
	// Idle closes an anonymous connection idle for this long, and a pending
	// one that hasn't made its first request in this time.
	Idle time.Duration
	// MaxAge closes an anonymous connection at its first idle moment past
	// this age; past it, an active one may also make room for a newcomer.
	MaxAge time.Duration
	// HardAge closes an anonymous connection whatever it is doing.
	HardAge time.Duration
	// Node pool: connections that showed a client certificate. Anonymous
	// connections can't take these slots. A certificate connection that
	// doesn't fit is served as an anonymous one.
	NodeTotal, NodePerClient int
}

// Stats counts what a Listener did since it started, and what it holds.
type Stats struct {
	// Refused: closed on arrival or at classification, with no room to
	// make. Evicted: closed to make room for a newcomer. Expired: closed by
	// Idle, MaxAge or HardAge. NodeOverflow: certificate connections served
	// as anonymous ones because the node pool was full.
	Refused, Evicted, Expired, NodeOverflow uint64
	Pending, Anonymous, Nodes               int
}

type pool int

const (
	poolPending pool = iota
	poolAnon
	poolNode
	numPools
)

// Listener is a net.Listener that bounds how many connections are open at
// once, in three pools (Limits). Wrap the TCP listener with it, not the TLS
// one (the handshake is the expensive part), and set the server's
// ConnState to its ConnState method, through which it learns what each
// connection is and does.
//
// A full pool makes room rather than refusing: a newcomer replaces the
// longest-idle connection of its pool (one from the same client, when it is
// that client's limit that is reached), so idle connections can't keep
// everyone else out. Only node connections are never displaced.
type Listener struct {
	net.Listener
	lim Limits
	now func() time.Time

	mu    sync.Mutex
	conns [numPools]map[*limitedConn]struct{}
	by    [numPools]map[string]int // connections per prefix key (ClientPrefixes)
	seq   uint64                   // orders accepts and idle moments (ties in time)

	refused, evicted, expired, overflow atomic.Uint64

	stop     chan struct{}
	stopOnce sync.Once
}

// NewListener wraps l with the limits lim. Its expiry goroutine runs until the
// listener is closed.
func NewListener(l net.Listener, lim Limits) *Listener {
	return newListener(l, lim, time.Now)
}

func newListener(l net.Listener, lim Limits, now func() time.Time) *Listener {
	ll := &Listener{Listener: l, lim: lim, now: now, stop: make(chan struct{})}
	for p := range numPools {
		ll.conns[p] = map[*limitedConn]struct{}{}
		ll.by[p] = map[string]int{}
	}
	if tick := ll.tick(); tick > 0 {
		go ll.expireLoop(tick)
	}
	return ll
}

// Stats returns the listener's counters and current pool sizes.
func (l *Listener) Stats() Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Stats{Refused: l.refused.Load(), Evicted: l.evicted.Load(), Expired: l.expired.Load(), NodeOverflow: l.overflow.Load(),
		Pending: len(l.conns[poolPending]), Anonymous: len(l.conns[poolAnon]), Nodes: len(l.conns[poolNode])}
}

// Refused returns how many connections have been closed for being over a
// limit with no room to make, for logging.
func (l *Listener) Refused() uint64 { return l.refused.Load() }

// Close stops the expiry goroutine and closes the inner listener.
func (l *Listener) Close() error {
	l.stopOnce.Do(func() { close(l.stop) })
	return l.Listener.Close()
}

// Accept returns the next connection, as a pending one.
func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		now := l.now()
		lc := &limitedConn{Conn: c, l: l, keys: ClientPrefixes(c.RemoteAddr().String()), accepted: now, idleSince: now}
		l.mu.Lock()
		l.seq++
		lc.acceptSeq, lc.idleSeq = l.seq, l.seq
		victims, ok := l.admitLocked(lc, poolPending, now)
		l.mu.Unlock()
		closeAll(victims)
		if !ok {
			l.refused.Add(1)
			c.Close()
			continue
		}
		return lc, nil
	}
}

// limitsOf returns the total and per-client limits of pool p.
func (l *Listener) limitsOf(p pool) (total, perClient int) {
	switch p {
	case poolPending:
		return l.lim.Pending, l.lim.PerClient
	case poolAnon:
		return l.lim.Total, l.lim.PerClient
	}
	return l.lim.NodeTotal, l.lim.NodePerClient
}

// capFor is the cap for the i-th of n prefix keys (narrowest first).
func capFor(perClient, i, n int) int {
	switch {
	case i == 0:
		return perClient
	case i == n-1:
		return 4 * perClient
	}
	return 2 * perClient
}

// fitsLocked reports whether c fits in pool p as it is.
func (l *Listener) fitsLocked(c *limitedConn, p pool) bool {
	total, per := l.limitsOf(p)
	if total > 0 && len(l.conns[p]) >= total {
		return false
	}
	if per > 0 {
		for i, k := range c.keys {
			if l.by[p][k] >= capFor(per, i, len(c.keys)) {
				return false
			}
		}
	}
	return true
}

// admitLocked puts c into pool p, making room if it has to: for each limit
// c would go over, the pool's best victim under that limit is removed (and
// returned, to be closed once the lock is released). ok is false if some
// limit has no victim; c is then in no pool.
func (l *Listener) admitLocked(c *limitedConn, p pool, now time.Time) (victims []*limitedConn, ok bool) {
	total, per := l.limitsOf(p)
	if per > 0 {
		for i, k := range c.keys {
			for l.by[p][k] >= capFor(per, i, len(c.keys)) {
				v := l.victimLocked(p, k, now)
				if v == nil {
					return victims, false
				}
				l.removeLocked(v)
				l.evicted.Add(1)
				victims = append(victims, v)
			}
		}
	}
	for total > 0 && len(l.conns[p]) >= total {
		v := l.victimLocked(p, "", now)
		if v == nil {
			return victims, false
		}
		l.removeLocked(v)
		l.evicted.Add(1)
		victims = append(victims, v)
	}
	l.addLocked(c, p)
	return victims, true
}

// victimLocked picks the connection of pool p (with prefix key key, if not
// "") to close for room: the pending one accepted first; the anonymous one
// idle longest, or if none is idle, the oldest active one past MaxAge.
// Node connections are never picked.
func (l *Listener) victimLocked(p pool, key string, now time.Time) *limitedConn {
	if p == poolNode {
		return nil
	}
	var best *limitedConn
	for c := range l.conns[p] {
		if key != "" && !c.hasKey(key) {
			continue
		}
		switch {
		case p == poolPending:
			if best == nil || c.acceptSeq < best.acceptSeq {
				best = c
			}
		case !c.active:
			if best == nil || best.active || c.idleSeq < best.idleSeq {
				best = c
			}
		case l.lim.MaxAge > 0 && now.Sub(c.accepted) >= l.lim.MaxAge:
			if best == nil || (best.active && c.acceptSeq < best.acceptSeq) {
				best = c
			}
		}
	}
	return best
}

func (l *Listener) addLocked(c *limitedConn, p pool) {
	c.pool = p
	l.conns[p][c] = struct{}{}
	for _, k := range c.keys {
		l.by[p][k]++
	}
}

// removeLocked takes c out of its pool, once.
func (l *Listener) removeLocked(c *limitedConn) {
	if c.removed {
		return
	}
	c.removed = true
	delete(l.conns[c.pool], c)
	for _, k := range c.keys {
		if l.by[c.pool][k]--; l.by[c.pool][k] <= 0 {
			delete(l.by[c.pool], k)
		}
	}
}

// ConnState is an http.Server ConnState hook. At a connection's first
// request it moves it out of the pending pool: to the node pool if its TLS
// handshake ended with a client certificate and there is room, otherwise
// to the anonymous pool (making room there, or closing it if there is
// none). After that it tracks whether the connection is idle.
//
// A client certificate counts only because the server's TLS configuration
// refuses a handshake whose certificate does not verify (with
// VerifyPeerCertificate, or ClientAuth VerifyClientCertIfGiven).
func (l *Listener) ConnState(nc net.Conn, st http.ConnState) {
	c := unwrap(nc)
	if c == nil {
		return
	}
	var cert bool
	if st == http.StateActive || st == http.StateIdle {
		if t, ok := nc.(interface{ ConnectionState() tls.ConnectionState }); ok {
			cert = len(t.ConnectionState().PeerCertificates) > 0
		}
	}
	now := l.now()
	var victims []*limitedConn
	refuse := false
	l.mu.Lock()
	if !c.removed {
		switch st {
		case http.StateActive, http.StateHijacked:
			c.active = true
		case http.StateIdle:
			l.seq++
			c.active, c.idleSince, c.idleSeq = false, now, l.seq
		}
		if c.pool == poolPending && (st == http.StateActive || st == http.StateIdle) {
			l.removeLocked(c)
			c.removed = false
			if cert && l.fitsLocked(c, poolNode) {
				l.addLocked(c, poolNode)
			} else {
				if cert {
					l.overflow.Add(1)
				}
				var ok bool
				victims, ok = l.admitLocked(c, poolAnon, now)
				if !ok {
					c.removed, refuse = true, true
				}
			}
		}
	}
	l.mu.Unlock()
	closeAll(victims)
	if refuse {
		l.refused.Add(1)
		c.Conn.Close()
	}
}

// unwrap finds the limitedConn under a connection the server was handed
// (a *tls.Conn around it, typically).
func unwrap(nc net.Conn) *limitedConn {
	for range 4 {
		switch c := nc.(type) {
		case *limitedConn:
			return c
		case interface{ NetConn() net.Conn }:
			nc = c.NetConn()
		default:
			return nil
		}
	}
	return nil
}

// tick is how often expiry runs: a quarter of the shortest duration set,
// between 5 ms and a second; 0 if none is set.
func (l *Listener) tick() time.Duration {
	var d time.Duration
	for _, x := range []time.Duration{l.lim.Idle, l.lim.MaxAge, l.lim.HardAge} {
		if x > 0 && (d == 0 || x < d) {
			d = x
		}
	}
	if d == 0 {
		return 0
	}
	return min(max(d/4, 5*time.Millisecond), time.Second)
}

func (l *Listener) expireLoop(tick time.Duration) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-t.C:
		}
		l.expire(l.now())
	}
}

// expire closes the pending and anonymous connections that are past
// Idle, MaxAge or HardAge.
func (l *Listener) expire(now time.Time) {
	lim := l.lim
	var victims []*limitedConn
	l.mu.Lock()
	for c := range l.conns[poolPending] {
		if lim.Idle > 0 && now.Sub(c.accepted) >= lim.Idle {
			victims = append(victims, c)
		}
	}
	for c := range l.conns[poolAnon] {
		age := now.Sub(c.accepted)
		switch {
		case lim.HardAge > 0 && age >= lim.HardAge,
			!c.active && lim.Idle > 0 && now.Sub(c.idleSince) >= lim.Idle,
			!c.active && lim.MaxAge > 0 && age >= lim.MaxAge:
			victims = append(victims, c)
		}
	}
	for _, c := range victims {
		l.removeLocked(c)
	}
	l.mu.Unlock()
	l.expired.Add(uint64(len(victims)))
	closeAll(victims)
}

func closeAll(cs []*limitedConn) {
	for _, c := range cs {
		c.Conn.Close()
	}
}

// limitedConn gives its slot back when it is closed.
type limitedConn struct {
	net.Conn
	l    *Listener
	keys []string

	// Guarded by l.mu.
	pool                pool
	removed             bool
	active              bool
	accepted, idleSince time.Time
	acceptSeq, idleSeq  uint64 // order of the accept and of the last idle moment
}

func (c *limitedConn) hasKey(k string) bool {
	for _, x := range c.keys {
		if x == k {
			return true
		}
	}
	return false
}

func (c *limitedConn) Close() error {
	c.l.mu.Lock()
	c.l.removeLocked(c)
	c.l.mu.Unlock()
	return c.Conn.Close()
}

// CloseWrite passes on what net/http asks of a TCP connection before it
// closes one it has answered (so the client reads the answer, not a reset).
func (c *limitedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
