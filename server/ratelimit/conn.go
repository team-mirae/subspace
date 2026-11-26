// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"net"
	"sync"
	"sync/atomic"
)

// Listener is a net.Listener that bounds how many connections are open at
// once: in total, and from one client. See LimitListener.
type Listener struct {
	net.Listener
	perClient, total int

	mu   sync.Mutex
	open int
	by   map[string]int // connections per prefix key (ClientPrefixes)

	refused atomic.Uint64
}

// LimitListener wraps l so that at most total connections are open at once
// and at most perClient from one client address (0: no such limit). A
// client is an IPv4 address or an IPv6 /64, and wider prefixes are bounded
// too, as in Tiered: twice perClient for a /56, four times for a /48 or an
// IPv4 /24, so one network can't take every slot by spreading out.
//
// A connection over a limit is closed as soon as it is accepted, before
// anything is read from it (wrap the TCP listener, not the TLS one: the
// handshake is the expensive part). Nothing is queued: clients that
// behave reconnect, and the listener never stops accepting because some
// connections sit idle (finding #41).
func LimitListener(l net.Listener, perClient, total int) *Listener {
	return &Listener{Listener: l, perClient: perClient, total: total, by: map[string]int{}}
}

// Refused returns how many connections have been closed for being over a
// limit, for logging.
func (l *Listener) Refused() uint64 { return l.refused.Load() }

// Accept returns the next connection that fits the limits.
func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		keys := ClientPrefixes(c.RemoteAddr().String())
		if !l.acquire(keys) {
			l.refused.Add(1)
			c.Close()
			continue
		}
		return &limitedConn{Conn: c, l: l, keys: keys}, nil
	}
}

// capFor is the cap for the i-th of n prefix keys (narrowest first).
func (l *Listener) capFor(i, n int) int {
	switch {
	case i == 0:
		return l.perClient
	case i == n-1:
		return 4 * l.perClient
	}
	return 2 * l.perClient
}

func (l *Listener) acquire(keys []string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total > 0 && l.open >= l.total {
		return false
	}
	if l.perClient > 0 {
		for i, k := range keys {
			if l.by[k] >= l.capFor(i, len(keys)) {
				return false
			}
		}
		for _, k := range keys {
			l.by[k]++
		}
	}
	l.open++
	return true
}

func (l *Listener) release(keys []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open--
	if l.perClient > 0 {
		for _, k := range keys {
			if l.by[k]--; l.by[k] <= 0 {
				delete(l.by, k)
			}
		}
	}
}

// limitedConn gives its slot back when it is closed.
type limitedConn struct {
	net.Conn
	l    *Listener
	keys []string
	once sync.Once
}

func (c *limitedConn) Close() error {
	c.once.Do(func() { c.l.release(c.keys) })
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
