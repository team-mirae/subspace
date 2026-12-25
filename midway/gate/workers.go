// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"
)

// Some servers have a worker for each connection, an idle one too (Apache
// with the prefork MPM, many small ones). Once the gate holds as many
// connections as such a target has workers, it takes no other: not one for
// another part of the page, nor another route's, nor anybody else's, and
// while pages keep coming, every connection is used again before the target
// would give it up.
//
// So when a request is out on a new connection and has no answer after
// slowAnswer, the idle connections to its target are closed, those of every
// route that leads there, and for fewFor these routes keep fewIdle and no
// more. (An https target's worker is there for the handshake: it is what has
// to be answered then, and the application has all the time it wants.) That
// is, unless it waits for something else:
//
//   - a connection opened after its own has had an answer. A target takes them
//     in turn, so this one has its worker, and the application takes its time;
//   - other new connections have just had their first answer: the target is
//     busy, and closing connections would only give it more to do;
//   - the host has no local port left (dial).
//
// Another kind of server doesn't let a connection wait: when it has as many as
// it takes, it refuses the next or closes it at once. That makes room in the
// same way (turnedAway).
//
// A target without a free worker isn't always told from an application that is
// slow by itself. So it counts as any other again as soon as it has answered on
// more connections at once than it had then.
const (
	slowAnswer = time.Second
	promptly   = 250 * time.Millisecond
	fewIdle    = 16
	fewFor     = 10 * time.Minute
)

// fewWorkers is what the gate knows of a target that took no other connection:
// when that was, and on how many it had answered.
type fewWorkers struct {
	at   time.Time
	held int32
	full bool // it turned one away, and wasn't only slow
}

// upstreamConn is a connection to a target.
type upstreamConn struct {
	net.Conn
	up     *upstream
	opened time.Time
	state  atomic.Int32 // 0 until its first answer, then 1; 2 once it is closed
	sender *patient     // of the request on it, for Write
}

// Write has a clock of its own until the target has answered on c: without a
// worker for it, a target takes the first few megabytes of an upload and then
// no more.
func (c *upstreamConn) Write(b []byte) (int, error) {
	if c.sender == nil || c.state.Load() != 0 {
		return c.Conn.Write(b)
	}
	var on atomic.Pointer[upstreamConn]
	on.Store(c)
	defer on.Store(nil)
	defer c.sender.lookIn(slowAnswer, &on).Stop()
	return c.Conn.Write(b)
}

func (c *upstreamConn) Close() error {
	if c.state.Swap(2) == 1 {
		c.up.held.Add(-1)
	}
	return c.Conn.Close()
}

// CloseWrite passes on that a visitor is done sending on an upgraded
// connection. The proxy looks for it, and ends the connection both ways if a
// target's has none.
func (c *upstreamConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// upstreamConnOf is the connection under c, a transport's (under TLS or not).
func upstreamConnOf(c net.Conn) *upstreamConn {
	if tc, ok := c.(interface{ NetConn() net.Conn }); ok {
		c = tc.NetConn()
	}
	uc, _ := c.(*upstreamConn)
	return uc
}

// patient is an upstream's transport for the proxy (see slowAnswer).
type patient struct {
	g  *Gate
	up *upstream
}

func (p patient) RoundTrip(r *http.Request) (*http.Response, error) {
	tr := p.up.tr
	if f := p.up.few.Load(); f != nil && time.Since(f.at) < fewFor {
		tr = p.up.small
	}
	var on atomic.Pointer[upstreamConn] // the new connection r waits on for its answer
	trace := &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) {
			// One that was dialed for a request which found another meanwhile
			// comes from the pool and is as new.
			if c := upstreamConnOf(i.Conn); c != nil && c.state.Load() == 0 {
				c.sender = &p
				on.Store(c)
			} else {
				on.Store(nil)
			}
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			if on.Load() != nil {
				p.lookIn(slowAnswer, &on)
			}
		},
	}
	if p.up.key.scheme == "https" {
		// r may have found another connection by the time the target takes this
		// one, but the next request may not.
		var shaking atomic.Pointer[upstreamConn]
		trace.TLSHandshakeStart = func() {
			shaking.Store(&upstreamConn{up: p.up, opened: time.Now()})
			p.lookIn(slowAnswer, &shaking)
		}
		trace.TLSHandshakeDone = func(_ tls.ConnectionState, err error) {
			shaking.Store(nil)
			if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) {
				p.g.turnedAway(p.up)
			}
		}
		trace.GotConn = func(i httptrace.GotConnInfo) {
			if c := upstreamConnOf(i.Conn); c != nil {
				p.g.firstAnswer(c)
			}
		}
	}
	resp, err := tr.RoundTrip(r.WithContext(httptrace.WithClientTrace(r.Context(), trace)))
	c := on.Swap(nil)
	switch {
	case err == nil && c != nil:
		p.g.firstAnswer(c)
	case err == nil || r.Context().Err() != nil:
	case c != nil && r.Body == nil, errors.Is(err, syscall.ECONNREFUSED):
		p.g.turnedAway(p.up)
	}
	return resp, err
}

// lookIn looks after d at what the connection in on waits for, and again until
// that is known or there is none in it.
func (p patient) lookIn(d time.Duration, on *atomic.Pointer[upstreamConn]) *time.Timer {
	return time.AfterFunc(d, func() {
		if c := on.Load(); c != nil {
			if d := p.g.makeRoomFor(c); d > 0 {
				p.lookIn(d, on)
			}
		}
	})
}

// makeRoomFor closes the idle connections to the target of c, a new connection
// that a request has waited on for slowAnswer, if that is what it waits for.
// It returns when to look again, or 0 for never.
func (g *Gate) makeRoomFor(c *upstreamConn) time.Duration {
	now := time.Now()
	var later, lately bool
	g.upstreamsTo(c.up.key.addr, func(u *upstream) {
		later = later || u.newest.Load() > sinceStart(c.opened.Add(promptly))
		lately = lately || u.first.Load() > sinceStart(now.Add(-promptly))
	})
	if later {
		return 0
	}
	if lately || c.up.shortOfPorts() {
		return promptly
	}
	g.keepFew(c.up, false)
	return slowAnswer
}

// turnedAway makes room at up's target, which has refused a new connection or
// closed it without an answer, if the gate has others there.
func (g *Gate) turnedAway(up *upstream) {
	var held int32
	g.upstreamsTo(up.key.addr, func(u *upstream) { held += u.held.Load() })
	if held > 0 {
		g.keepFew(up, true)
	}
}

// keepFew closes the idle connections to up's target, and has its routes keep
// fewIdle for fewFor.
func (g *Gate) keepFew(up *upstream, full bool) {
	f := &fewWorkers{at: time.Now(), full: full}
	g.upstreamsTo(up.key.addr, func(u *upstream) { f.held += u.held.Load() })
	if was := up.few.Load(); was != nil && f.at.Sub(was.at) < fewFor {
		f.held = max(f.held, was.held) // some of those it had are closed by now
		f.full = full || was.full
	}
	g.upstreamsTo(up.key.addr, func(u *upstream) {
		u.few.Store(f)
		u.closeIdle()
	})
}

// firstAnswer notes that the target has answered on c for the first time.
func (g *Gate) firstAnswer(c *upstreamConn) {
	if !c.state.CompareAndSwap(0, 1) {
		return
	}
	u := c.up
	u.held.Add(1)
	u.first.Store(sinceStart(time.Now()))
	for at := sinceStart(c.opened); ; {
		if was := u.newest.Load(); was >= at || u.newest.CompareAndSwap(was, at) {
			break
		}
	}
	if f := u.few.Load(); f != nil && !f.full {
		var held int32
		g.upstreamsTo(u.key.addr, func(u *upstream) { held += u.held.Load() })
		if held > f.held {
			g.upstreamsTo(u.key.addr, func(u *upstream) { u.few.Store(nil) })
		}
	}
}

// upstreamsTo calls f with the upstream of every route that leads to addr.
func (g *Gate) upstreamsTo(addr netip.AddrPort, f func(*upstream)) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, rt := range g.routes {
		if rt.up.key.addr == addr {
			f(rt.up)
		}
	}
}

// closeIdle closes the connections to the target that no request uses.
func (u *upstream) closeIdle() {
	u.tr.CloseIdleConnections()
	u.small.CloseIdleConnections()
}
