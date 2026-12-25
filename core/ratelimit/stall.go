// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// connKey is the context key under which ConnContext puts a request's
// connection.
type connKey struct{}

// ConnContext is an http.Server ConnContext hook: with it, CutStalls knows
// which of the listener's connections a request came on.
func (l *Listener) ConnContext(ctx context.Context, nc net.Conn) context.Context {
	if c := unwrap(nc); c != nil && c.l == l {
		return context.WithValue(ctx, connKey{}, c)
	}
	return ctx
}

// Anonymous reports whether r came on a connection that is not in the node
// pool now. The server's ConnContext must be the listener's.
func (l *Listener) Anonymous(r *http.Request) bool {
	c, _ := r.Context().Value(connKey{}).(*limitedConn)
	return c == nil || l.anonymous(c)
}

// InNodePool reports whether nc, one of the listener's connections or one
// around it, is in the node pool now.
func (l *Listener) InNodePool(nc net.Conn) bool {
	c := unwrap(nc)
	return c != nil && !l.anonymous(c)
}

// Closed returns a channel that is closed when nc, one of the listener's
// connections or one around it, is closed on this side: by the server, or by
// the listener (to make room, say). A reader learns that from its read; this is
// for one that waits before it reads on.
func (l *Listener) Closed(nc net.Conn) <-chan struct{} {
	if c := unwrap(nc); c != nil {
		return c.closed
	}
	return nil
}

// stallChunk is the most of a response one write hands on at a time, so
// that WriteStall bounds a write that makes no progress, not a large one
// to a slow client.
const stallChunk = 32 << 10

// CutStalls wraps h so that every write of a response, and its flush once
// h returns, must be done within Limits.WriteStall on an anonymous
// connection and within Limits.NodeWriteStall on one in the node pool, or
// the connection is closed; and so that what is left of an HTTP/1 request
// body once h has returned has Limits.BodyWait to arrive (endBody). The
// server's ConnContext must be the listener's. A handler that waits
// before it writes (a long-poll) is not affected: only writing is timed,
// and the body only once the handler is done with the request. A node
// that takes none of an answer holds the handler that writes it, and
// what that handler built, until its connection is closed: the node pool
// gets a longer time than anonymous connections, not none.
//
// The public server has no WriteTimeout (it would end the long-polls and
// long downloads), so a client that asked for a response and then took
// none of it kept its connection active, and an active anonymous
// connection is not displaced before MaxAge: on HTTP/2 a stream with no
// flow-control window does that with no traffic at all, and a new stream
// now and then keeps the connection active for good. With these
// connections, 32 /24s held the whole anonymous pool (round-8 #209
// follow-up). A per-stream write deadline would end one stream and leave
// the connection to the next; this ends the connection.
func (l *Listener) CutStalls(h http.Handler) http.Handler {
	if l.lim.WriteStall <= 0 && l.lim.NodeWriteStall <= 0 && l.lim.BodyWait <= 0 {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Context().Value(connKey{}).(*limitedConn)
		if c == nil {
			h.ServeHTTP(w, r)
			return
		}
		stall := l.lim.WriteStall
		if !l.anonymous(c) {
			stall = l.lim.NodeWriteStall
		}
		// The body of an HTTP/1 request that has one, watched: whether
		// the handler read it to its end is what endBody goes by. (On
		// HTTP/2 a stream the handler is done with is reset, and waits
		// for nothing.)
		var body *watchedBody
		hr := r
		if l.lim.BodyWait > 0 && r.ProtoMajor < 2 && r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody {
			body = &watchedBody{body: r.Body}
			hr = new(http.Request)
			*hr = *r
			hr.Body = body
		}
		hw := w
		var sw *stallWriter
		if stall > 0 {
			sw = &stallWriter{ResponseWriter: w, l: l, c: c, stall: stall}
			defer sw.stop()
			hw = sw
		}
		h.ServeHTTP(hw, hr)
		// A handler's last write usually only buffers it, and the server
		// sends it after the handler returns: that has its time too.
		if r.ProtoMajor >= 2 {
			// On HTTP/2 by flushing here, timed. (The response then
			// declares no Content-Length unless h set one, which
			// HTTP/2 does not need.) A write deadline on the stream
			// would end only the stream.
			if sw != nil {
				sw.FlushError()
			}
			return
		}
		rc := http.NewResponseController(w)
		if body != nil {
			l.endBody(rc, w, r, body)
		}
		if stall > 0 && rc.SetWriteDeadline(time.Now().Add(stall)) == nil {
			// On HTTP/1 a flush would cost the response its
			// Content-Length, and the connection is the stream: a
			// deadline on it, cleared at its next idle moment (after
			// the response is out), closes it if the client stops
			// taking the rest.
			c.writeDeadline.Store(true)
		}
	})
}

// maxUnreadBody is how much of a request body endBody reads off a
// connection to keep it for the next request: what net/http reads for
// that itself.
const maxUnreadBody = 256 << 10

// longAgo is a read deadline that has passed.
var longAgo = time.Unix(1, 0)

// endBody deals with what is left of an HTTP/1 request body once the
// handler has returned without reading it to its end (an answer that does
// not depend on it: a refusal, a rate limit, no such page).
//
// Before it sends the answer, the server reads the rest of such a body
// off the connection, so that the connection can carry another request,
// and nothing put a deadline on that read: the handler had returned, the
// answer was buffered and not being written, so no write was there to
// time, and the connection counted as busy until HardAge for a request
// whose declared body never came. One such connection per network,
// replaced before MaxAge, held the whole anonymous pool for the price of
// a small request each a minute.
//
// So the rest of the body gets BodyWait to arrive, read here: a body sent
// right behind its headers is there by then, and the connection is kept
// as before. One that is not (or is longer than maxUnreadBody) is given
// up: the read deadline is left behind, passed, the server's own read
// fails at once, and it answers with "Connection: close" and closes. No
// time at all is given to a body the handler failed to read (its deadline
// passed, or the body was broken), to one the client is still waiting to
// be asked for ("Expect: 100-continue", never read), or when the handler
// asked for the connection to be closed.
func (l *Listener) endBody(rc *http.ResponseController, w http.ResponseWriter, r *http.Request, body *watchedBody) {
	if body.eof.Load() {
		return
	}
	wait := !body.failed.Load() && !body.closed.Load() &&
		(body.read.Load() || !headerHas(r.Header, "Expect", "100-continue")) &&
		!headerHas(w.Header(), "Connection", "close")
	if wait {
		if rc.SetReadDeadline(time.Now().Add(l.lim.BodyWait)) != nil {
			return // no deadline to be had: as the server does it
		}
		if n, err := io.CopyN(io.Discard, body.body, maxUnreadBody+1); err == io.EOF && n <= maxUnreadBody {
			// All of it: the deadline must not outlast the read (the
			// server reads on, to notice the client leaving).
			rc.SetReadDeadline(time.Time{})
			return
		}
	}
	rc.SetReadDeadline(longAgo)
}

// headerHas reports whether one of h's values for key lists token.
func headerHas(h http.Header, key, token string) bool {
	for _, v := range h.Values(key) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// watchedBody is the body of a request under CutStalls: it notes what the
// handler did with it.
type watchedBody struct {
	body io.ReadCloser
	// read: the handler read from it; eof: to its end; failed: a read
	// failed short of the end; closed: the handler closed it.
	read, eof, failed, closed atomic.Bool
}

func (b *watchedBody) Read(p []byte) (int, error) {
	if b.closed.Load() {
		return 0, http.ErrBodyReadAfterClose
	}
	b.read.Store(true)
	n, err := b.body.Read(p)
	switch {
	case err == io.EOF:
		b.eof.Store(true)
	case err != nil:
		b.failed.Store(true)
	}
	return n, err
}

// Close only notes that the handler is done with the body. The server
// closes it after the handler, and its close reads what is left: with no
// deadline when a handler calls it.
func (b *watchedBody) Close() error {
	b.closed.Store(true)
	return nil
}

// anonymous reports whether c is not a node pool connection.
func (l *Listener) anonymous(c *limitedConn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return c.pool != poolNode
}

// cutStalled closes c, a connection whose client took no part of a
// response for WriteStall (NodeWriteStall, in the node pool).
func (l *Listener) cutStalled(c *limitedConn) {
	l.mu.Lock()
	gone := c.removed
	l.removeLocked(c)
	l.mu.Unlock()
	if !gone {
		l.expired.Add(1)
	}
	c.shut()
}

// stallWriter is the ResponseWriter of a request under CutStalls.
type stallWriter struct {
	http.ResponseWriter
	l     *Listener
	c     *limitedConn
	stall time.Duration // WriteStall, or NodeWriteStall

	mu sync.Mutex
	t  *time.Timer
}

// timed runs a write with the stall timer running.
func (w *stallWriter) timed(f func() error) error {
	w.mu.Lock()
	if w.t == nil {
		w.t = time.AfterFunc(w.stall, func() { w.l.cutStalled(w.c) })
	} else {
		w.t.Reset(w.stall)
	}
	w.mu.Unlock()
	err := f()
	w.mu.Lock()
	w.t.Stop()
	w.mu.Unlock()
	return err
}

func (w *stallWriter) stop() {
	w.mu.Lock()
	if w.t != nil {
		w.t.Stop()
	}
	w.mu.Unlock()
}

func (w *stallWriter) Write(p []byte) (int, error) {
	var n int
	for {
		chunk := p[n:min(len(p), n+stallChunk)]
		var m int
		err := w.timed(func() (err error) { m, err = w.ResponseWriter.Write(chunk); return err })
		n += m
		if err != nil || n == len(p) {
			return n, err
		}
	}
}

// FlushError and Flush are http.ResponseController's and http.Flusher's.
func (w *stallWriter) FlushError() error {
	return w.timed(func() error { return http.NewResponseController(w.ResponseWriter).Flush() })
}

func (w *stallWriter) Flush() { w.FlushError() }

// Unwrap lets http.ResponseController reach the server's ResponseWriter.
func (w *stallWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
