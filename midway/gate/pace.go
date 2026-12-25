// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/ratelimit"
)

// How often one client is told that a request is refused: over a route's
// rate, in a route's jail, for a name without a route, or on port 80. No
// route's rate counts these answers, and each takes the gate's time, and
// bytes that are billed.
const (
	// A client is told refusedBurst times at once and then once every
	// refusedEvery, an IPv4 /24 or an IPv6 /48 four times as often
	// (ratelimit.Tiered). What it is refused faster makes the connection
	// wait: the next request on it is taken up refusedWait later. Nothing a
	// route would admit is refused for this.
	refusedBurst = 100
	refusedEvery = time.Second / 20
	refusedWait  = time.Second
	// refusedKeys is how many clients, and networks, are counted at a time.
	refusedKeys = 50000
)

func newRefused() *ratelimit.Tiered {
	return ratelimit.NewTiered(refusedEvery, refusedBurst, refusedBurst, refusedKeys)
}

// sinceStart is t as the gate keeps it to compare times by: it doesn't jump when
// the host's clock is set.
func sinceStart(t time.Time) int64 { return int64(t.Sub(started)) }

var started = time.Now()

// pacing is when a connection may read its next request.
type pacing struct {
	next atomic.Int64  // when the next request may be read (sinceStart), or 0
	now  chan struct{} // next has become 0
}

// noteRefused counts a request on c that no route admitted, before its
// answer is sent. If the client has had too many lately, c waits: on HTTP/1
// here, with the answer; on HTTP/2, where a request's answer doesn't keep
// the next one from being read, before the next is read (awaitTurn). c may
// be nil.
func (c *limitedConn) noteRefused(r *http.Request) {
	if c == nil {
		return
	}
	now := time.Now()
	if ok, _ := c.l.refused.Allow(c.RemoteAddr().String(), now); ok {
		c.noteInTime()
		return
	}
	c.pace.next.Store(sinceStart(now.Add(refusedWait)))
	if r.ProtoMajor < 2 {
		c.awaitPace()
	}
}

// noteInTime says that the last request on c is no reason to wait: a route
// admitted it, or it was refused within the pace. c may be nil.
func (c *limitedConn) noteInTime() {
	if c != nil && c.pace.next.Swap(0) != 0 {
		select {
		case c.pace.now <- struct{}{}:
		default:
		}
	}
}

// awaitPace returns when c may read its next request. It fails if the
// limiter has closed c.
func (c *limitedConn) awaitPace() error {
	for {
		next := c.pace.next.Load()
		wait := time.Until(started.Add(time.Duration(next)))
		if next == 0 || wait <= 0 {
			return nil
		}
		select {
		case <-time.After(wait):
		case <-c.pace.now:
		case <-c.gone:
			return net.ErrClosed
		}
	}
}

// awaitTurn returns when c may read its next request on HTTP/2, where a
// hundred may come together: all would have been read by the time the first
// is refused, on every connection anew. So a connection takes up one request
// at a time: the next when this one is known to be in time, or refusedWait
// later. That is never known of what net/http answers by itself (a header
// list over the limit, a request without a path): no handler hears of it, and
// so nothing else would keep its pace. The wait for memory comes first, or
// the turn would be over by its end.
func (c *limitedConn) awaitTurn() error {
	if err := c.awaitPace(); err != nil {
		return err
	}
	if err := c.l.waitForMemory(c); err != nil {
		return err
	}
	c.pace.next.Store(sinceStart(time.Now().Add(refusedWait)))
	return nil
}
