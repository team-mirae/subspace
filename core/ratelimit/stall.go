// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"context"
	"net"
	"net/http"
	"sync"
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

// stallChunk is the most of a response one write hands on at a time, so
// that WriteStall bounds a write that makes no progress, not a large one
// to a slow client.
const stallChunk = 32 << 10

// CutStalls wraps h so that on an anonymous connection (not in the node
// pool) every write of a response, and its flush once h returns, must be
// done within Limits.WriteStall, or the connection is closed. The server's
// ConnContext must be the listener's. A handler that waits before it
// writes (a long-poll) is not affected: only writing is timed.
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
	if l.lim.WriteStall <= 0 {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Context().Value(connKey{}).(*limitedConn)
		if c == nil || !l.anonymous(c) {
			h.ServeHTTP(w, r)
			return
		}
		sw := &stallWriter{ResponseWriter: w, l: l, c: c}
		defer sw.stop()
		h.ServeHTTP(sw, r)
		// A handler's last write usually only buffers it, and the server
		// sends it after the handler returns: that has its time too.
		if r.ProtoMajor >= 2 {
			// On HTTP/2 by flushing here, timed. (The response then
			// declares no Content-Length unless h set one, which
			// HTTP/2 does not need.) A write deadline on the stream
			// would end only the stream.
			sw.FlushError()
		} else if http.NewResponseController(w).SetWriteDeadline(time.Now().Add(l.lim.WriteStall)) == nil {
			// On HTTP/1 a flush would cost the response its
			// Content-Length, and the connection is the stream: a
			// deadline on it, cleared at its next idle moment (after
			// the response is out), closes it if the client stops
			// taking the rest.
			c.writeDeadline.Store(true)
		}
	})
}

// anonymous reports whether c is not a node pool connection.
func (l *Listener) anonymous(c *limitedConn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return c.pool != poolNode
}

// cutStalled closes c, an anonymous connection whose client took no part
// of a response for WriteStall.
func (l *Listener) cutStalled(c *limitedConn) {
	l.mu.Lock()
	gone := c.removed
	l.removeLocked(c)
	l.mu.Unlock()
	if !gone {
		l.expired.Add(1)
	}
	c.Conn.Close()
}

// stallWriter is the ResponseWriter of a request under CutStalls.
type stallWriter struct {
	http.ResponseWriter
	l *Listener
	c *limitedConn

	mu sync.Mutex
	t  *time.Timer
}

// timed runs a write with the stall timer running.
func (w *stallWriter) timed(f func() error) error {
	w.mu.Lock()
	if w.t == nil {
		w.t = time.AfterFunc(w.l.lim.WriteStall, func() { w.l.cutStalled(w.c) })
	} else {
		w.t.Reset(w.l.lim.WriteStall)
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
