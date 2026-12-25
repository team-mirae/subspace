// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A request may take as long as it likes, but not while standing still: a
// client that stops sending its body, or stops reading the response, is cut
// off after these (finding #73). They are per read and per write, not for
// the whole exchange, so downloads, streams and uploads of any length are
// unaffected as long as bytes move.
//
// A minute each, which is what nginx allows by default. A phone on a bad
// link does stall for tens of seconds and then carries on, and until now
// nothing here ever cut it off. What bounds a client that stalls on purpose
// is the number of requests it may have in flight (limits.go); these only
// end the ones that are dead.
const (
	// ReadIdle is how long the next bytes of a request body may take.
	ReadIdle = 60 * time.Second
	// WriteIdle is how long a write of response bytes may be stuck.
	WriteIdle = 60 * time.Second

	// NoTimeout is as good as none: a hundred years. A gate's server has it
	// for its ReadTimeout and its WriteTimeout, which gives every HTTP/2
	// stream both deadlines from its start, and in between its reads and
	// writes an exchange goes back to them. For a deadline first set on a
	// stream that the client has given up already would run its time, and
	// the server would keep the stream until then, with all that came with
	// the request. One that ran when the stream ended has been stopped, and
	// is not set again.
	NoTimeout = 100 * 365 * 24 * time.Hour
)

// Nor may it crawl. A client that reads a large response, or sends a large
// body, a few bytes just before each deadline would hold its connection
// for as long as it likes at almost no cost, and enough such connections
// fill the listener (round-6 #180). So the time the gate spends waiting on
// a client, in the writes of one response or the reads of one body, may
// not exceed ProgressGrace plus one second for every MinRate bytes moved
// so far. Time spent waiting on the upstream (a long poll, a quiet stream)
// is not counted, and a phone that stalls for a while and then carries on
// has earned the stall with what it moved before.
const (
	// MinRate is the slowest average a transfer may keep up, in bytes a
	// second of waiting on the client.
	MinRate = 2048
	// ProgressGrace is the waiting every transfer is allowed before it has
	// moved anything.
	ProgressGrace = 60 * time.Second
)

const hsts = "max-age=63072000"

// exchange is one request being served. It is the ResponseWriter everything
// in the gate writes to, so that each write gets a deadline, and it carries
// what the proxy needs to know about the request: the accepted TCP peer and
// the signed-in user, never anything the client sent.
type exchange struct {
	g  *Gate
	w  http.ResponseWriter // the server's own
	rc *http.ResponseController
	// On HTTP/2 a deadline belongs to the stream and resets it when it
	// passes, written to or not, so it is taken off again after every
	// write. On HTTP/1 it is the connection's and only fails writes that
	// are late, so it can stay.
	h2 bool
	// readRest and writeRest are the server's own timeouts for a stream
	// (NoTimeout), which hold while nothing is read or written; 0 for none.
	readRest, writeRest time.Duration

	rt    *route
	ip    string    // the client's address
	user  string    // the signed-in user, on user routes
	until time.Time // when that user's session ends
	keys  []string  // what the client is counted as on rt (limitKeys)
	taken bool      // rt's limits admitted the request (limits.admit)
	// noStrike: the browser says another page made it send this request, so
	// refusing it must not count against the visitor.
	noStrike bool

	armed    time.Time // when the write deadline was last set
	hijacked bool      // the connection was handed to the proxy (a WebSocket)
	// wrote is the response bytes written so far, and writeWait the time
	// spent in writing them (waiting on the client): see MinRate.
	wrote     int64
	writeWait time.Duration
	// cancel ends the proxied request; for an upgraded connection that
	// closes both of its ends. timer calls it when the session is over.
	cancel  context.CancelFunc
	timer   *time.Timer
	endless bool      // the answer never finishes (guarded by upgrades.mu)
	gzip    *gzipBody // the answer's body, if the gate compresses it
	// The writer has no deadlines to set (a test recorder): don't keep asking.
	noWriteDeadline, noReadDeadline bool

	// The request body is read by the upstream transport's goroutine, which
	// can still be in a Read when the handler returns. After that the
	// writer must not be touched (on HTTP/2 that panics; on HTTP/1 the
	// connection is already serving the next request), so mu guards closed
	// and every use of the read deadline.
	mu       sync.Mutex
	closed   bool
	slowBody atomic.Bool // a body read ran into its deadline
	// The wait for the upstream's headers (waits.go): wait is its state,
	// waitCut is set when the request was ended for waiting too long.
	waitMu    sync.Mutex
	wait      int
	waitTimer *time.Timer
	waitCut   atomic.Bool
	// endCut is set when the request was ended because what admitted it
	// did: its session, its route or the configuration lease (upgrades).
	endCut   atomic.Bool
	tooLarge atomic.Bool // the body ran into the route's limit
}

type exchangeKey struct{}

// exchangeOf returns the exchange a proxied request belongs to.
func exchangeOf(r *http.Request) *exchange {
	x, _ := r.Context().Value(exchangeKey{}).(*exchange)
	return x
}

func (g *Gate) newExchange(w http.ResponseWriter, r *http.Request) *exchange {
	x := &exchange{g: g, w: w, rc: http.NewResponseController(w), h2: r.ProtoMajor >= 2, ip: clientIP(r)}
	// On HTTP/1 the connection's deadline only fails a write that is late,
	// so it may be set before there is anything to write. On HTTP/2 it
	// would reset the stream when it passes, written to or not: a long poll
	// whose upstream holds back its headers for longer than WriteIdle was
	// cut there (round-7 #206). The first write arms it.
	if !x.h2 {
		x.armWrite()
	} else if srv, _ := r.Context().Value(http.ServerContextKey).(*http.Server); srv != nil {
		x.readRest, x.writeRest = srv.ReadTimeout, srv.WriteTimeout
	}
	w.Header().Set("Strict-Transport-Security", hsts)
	return x
}

// rested is the deadline while nothing is waited for, with a timeout of d
// (readRest, writeRest).
func rested(d time.Duration) time.Time {
	if d <= 0 {
		return time.Time{}
	}
	return time.Now().Add(d)
}

func (x *exchange) Header() http.Header { return x.w.Header() }

// Unwrap lets http.ResponseController reach what the server's writer can do
// and this one doesn't override.
func (x *exchange) Unwrap() http.ResponseWriter { return x.w }

func (x *exchange) WriteHeader(code int) {
	h := x.w.Header()
	if code >= 200 {
		// An upstream's 1xx response made the proxy clear the header map
		// since this was set.
		h.Set("Strict-Transport-Security", hsts)
	} else {
		// Informational responses pass the proxy's response filter by, and
		// browsers act on some of their headers.
		h.Del("Set-Cookie")
		h.Del("Clear-Site-Data")
		// Over HTTP/2 the server writes it from another goroutine, which it
		// doesn't wait for once the client has taken the request back, and the
		// proxy clears the map as soon as this returns: a crash of the whole
		// process. Of a map with a length in it the server takes a copy, and
		// leaves the length out, as HTTP/1 does.
		h.Set("Content-Length", "0")
	}
	start := x.armWrite()
	x.w.WriteHeader(code)
	x.disarmWrite(start, 0)
}

func (x *exchange) Write(p []byte) (int, error) {
	start := x.armWrite()
	n, err := x.w.Write(p)
	x.disarmWrite(start, n)
	return n, err
}

// FlushError is what http.ResponseController calls to flush.
func (x *exchange) FlushError() error {
	start := x.armWrite()
	err := x.rc.Flush()
	x.disarmWrite(start, 0)
	return err
}

// Hijack hands the connection to the proxy for an upgraded (WebSocket)
// connection. The server clears the connection's deadlines; nothing here
// sets one again. The exchange is among the gate's open requests already
// (proxy, see upgrades) and stays there until the connection ends.
func (x *exchange) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := x.rc.Hijack()
	if err == nil {
		x.mu.Lock()
		x.closed = true
		x.mu.Unlock()
		x.hijacked = true
		// The route may have ended between the checks and now.
		if x.g.routeEnded(x.rt) {
			x.end()
		}
	}
	return c, brw, err
}

// armWrite sets the deadline for a write about to start, and returns when
// it starts.
func (x *exchange) armWrite() time.Time {
	now := time.Now()
	d := x.g.writeIdle
	if d <= 0 || x.hijacked || x.noWriteDeadline {
		return now
	}
	if left, ok := x.g.progressLeft(x.wrote, x.writeWait); ok && left < d && x.writeWait > 0 {
		// The client is close to the slowest it may be (the deadline set
		// when the exchange starts, before any write, is the plain one):
		// the deadline is set for every write, from what is left.
		x.armed = time.Time{}
		x.setWriteDeadline(now.Add(max(left, 0)))
		return now
	}
	// On HTTP/1 the deadline stays set, so a stream of small writes renews
	// it only now and then.
	if !x.h2 && now.Sub(x.armed) < d/8 {
		return now
	}
	x.armed = now
	x.setWriteDeadline(now.Add(d))
	return now
}

func (x *exchange) setWriteDeadline(t time.Time) {
	if err := x.rc.SetWriteDeadline(t); errors.Is(err, http.ErrNotSupported) {
		x.noWriteDeadline = true
	}
}

// disarmWrite ends a write that started at start and moved n bytes.
func (x *exchange) disarmWrite(start time.Time, n int) {
	x.wrote += int64(n)
	x.writeWait += time.Since(start)
	if x.h2 && x.g.writeIdle > 0 && !x.hijacked && !x.noWriteDeadline {
		x.rc.SetWriteDeadline(rested(x.writeRest))
	}
}

// progressLeft is how much longer a transfer that moved moved bytes, and
// waited on the client for waited, may still wait on it (see MinRate); ok
// is false when there is no such limit.
func (g *Gate) progressLeft(moved int64, waited time.Duration) (left time.Duration, ok bool) {
	if g.minRate <= 0 {
		return 0, false
	}
	earned := time.Duration(moved/g.minRate)*time.Second + time.Duration(moved%g.minRate)*time.Second/time.Duration(g.minRate)
	return g.progressGrace + earned - waited, true
}

// finish ends the exchange when the handler returns.
func (x *exchange) finish() {
	x.mu.Lock()
	x.closed = true
	x.mu.Unlock()
	if x.hijacked {
		return
	}
	// What the server still does for the request is bounded too. It flushes
	// what is left of the response: on HTTP/2 that waits for the client to
	// make room in the stream, and this last deadline ends with the stream.
	// On HTTP/1 it also reads what is left of an unread body before the
	// next request, and sets its own deadlines after.
	// On HTTP/1 the flush is held to the response's rate as well; on HTTP/2
	// the deadline also bounds the stream while the client may still be
	// sending a body nobody reads, which is not the response's to pay for.
	if d := x.g.writeIdle; d > 0 && !x.noWriteDeadline {
		if left, ok := x.g.progressLeft(x.wrote, x.writeWait); ok && !x.h2 {
			d = min(d, max(left, 0))
		}
		x.rc.SetWriteDeadline(time.Now().Add(d))
	}
	if d := x.g.readIdle; d > 0 && !x.noReadDeadline && !x.h2 {
		x.rc.SetReadDeadline(time.Now().Add(d))
	}
}

// guardBody makes every read of the request body subject to the read
// deadline. limit, if positive, is the most the body may hold.
func (x *exchange) guardBody(r *http.Request, limit int64) {
	if r.Body == nil || r.Body == http.NoBody {
		return
	}
	src := r.Body
	if limit > 0 {
		// The server's own writer: MaxBytesReader tells it to close the
		// connection after an oversize body.
		src = http.MaxBytesReader(x.w, src, limit)
	}
	r.Body = &guardedBody{x: x, src: src}
}

// guardedBody is a request body whose reads each have a deadline, and
// which must keep up MinRate.
type guardedBody struct {
	x    *exchange
	src  io.ReadCloser
	done bool // a read failed or reached the end
	// got is the bytes read so far, and wait the time spent in reading
	// them (waiting on the client).
	got  int64
	wait time.Duration
}

func (b *guardedBody) Read(p []byte) (int, error) {
	if b.done {
		return b.src.Read(p)
	}
	start := time.Now()
	d := b.x.g.readIdle
	if left, ok := b.x.g.progressLeft(b.got, b.wait); ok {
		d = min(d, max(left, 0))
	}
	armed := b.x.readDeadline(start.Add(d))
	n, err := b.src.Read(p)
	if armed {
		b.x.readDeadline(rested(b.x.readRest))
	}
	b.got += int64(n)
	b.wait += time.Since(start)
	if err != nil {
		b.done = true
		// The transport wraps what a body read returns in errors that hide
		// it, so the cause is noted here, where it is still plain.
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			b.x.tooLarge.Store(true)
		case errors.Is(err, os.ErrDeadlineExceeded):
			b.x.slowBody.Store(true)
		}
	}
	return n, err
}

func (b *guardedBody) Close() error { return b.src.Close() }

// readDeadline sets the deadline for one read of the body (or the one after
// it: rested) and reports whether it did.
func (x *exchange) readDeadline(t time.Time) bool {
	if x.g.readIdle <= 0 {
		return false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed || x.noReadDeadline {
		return false
	}
	if err := x.rc.SetReadDeadline(t); errors.Is(err, http.ErrNotSupported) {
		x.noReadDeadline = true
		return false
	}
	return true
}

// proxy forwards the request to the route's upstream.
func (x *exchange) proxy(r *http.Request) {
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), exchangeKey{}, x))
	defer cancel()
	x.cancel = cancel
	// From here until the answer is over it ends with the session, the
	// route or the configuration lease, whichever goes first (upgrades).
	x.g.upgrades.add(x)
	defer x.g.upgrades.remove(x)
	if x.g.routeEnded(x.rt) { // between the checks and now
		x.end()
	}
	x.watchWait()
	defer x.stopWait()
	defer connOf(r).atUpstream()()
	defer func() {
		if x.gzip != nil {
			x.gzip.end()
		}
	}()
	x.rt.proxy.ServeHTTP(x, r.WithContext(ctx))
}

// strike counts a violation against the client on the route (see
// limits.strike) and logs a jailing.
func (x *exchange) strike(rate bool) {
	if x.noStrike {
		return
	}
	for _, k := range x.g.limits.strike(x.rt, x.keys, x.g.now(), rate) {
		_, client, _ := strings.Cut(k, "|")
		x.g.log.Warn("client jailed", "client", client, "route", x.rt.Host, "for", x.rt.jail.window)
	}
}
