// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// arrived is a connection from an address.
type arrived struct {
	testConn
	from net.Addr
}

func (c *arrived) RemoteAddr() net.Addr { return c.from }

func arrival(addr string) *arrived {
	return &arrived{from: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))}
}

// A client that has been refused often waits before it is refused again, on
// HTTP/1 for the answer, on HTTP/2 with the next request, and there one
// request waits for what becomes of the one before. Another client doesn't,
// and a connection that is closed no longer waits.
func TestRefusalPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewConnLimiter(0, 0, 0)
		conn := func(addr string) *limitedConn {
			return &limitedConn{Conn: arrival(addr), l: l, gone: make(chan struct{}), pace: pacing{now: make(chan struct{}, 1)}}
		}
		h1, h2 := httptest.NewRequest("GET", "/", nil), httptest.NewRequest("GET", "/", nil)
		h2.ProtoMajor = 2
		// refuse is one refusal, and how long it and the next read took.
		refuse := func(c *limitedConn, r *http.Request) (answer, next time.Duration, err error) {
			start := time.Now()
			c.noteRefused(r)
			answer = time.Since(start)
			err = c.awaitPace()
			return answer, time.Since(start) - answer, err
		}
		a, b := conn("203.0.113.7:4000"), conn("203.0.113.7:4001")
		for i := range refusedBurst {
			c, r := a, h1
			if i%2 == 1 {
				c, r = b, h2
			}
			if answer, next, _ := refuse(c, r); answer+next != 0 {
				t.Fatalf("refusal %d waited %v", i+1, answer+next)
			}
		}
		if answer, _, _ := refuse(a, h1); answer != refusedWait {
			t.Errorf("a refusal past the first %d waited %v on HTTP/1, want %v", refusedBurst, answer, refusedWait)
		}
		for range refusedWait / refusedEvery { // what the wait has earned
			b.noteRefused(h2)
		}
		if answer, next, _ := refuse(b, h2); answer != 0 || next != refusedWait {
			t.Errorf("on HTTP/2 a refusal waited %v and the next request %v, want 0 and %v", answer, next, refusedWait)
		}
		if answer, next, _ := refuse(conn("198.51.100.7:4000"), h1); answer+next != 0 {
			t.Errorf("another client waited %v", answer+next)
		}
		// between is how long c waits with a request after another, while
		// that one comes to its end.
		between := func(c *limitedConn, end func()) time.Duration {
			t.Helper()
			if err := c.awaitTurn(); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			go end()
			if err := c.awaitTurn(); err != nil {
				t.Fatal(err)
			}
			took := time.Since(start)
			c.noteInTime()
			return took
		}
		const soon = 20 * time.Millisecond
		if d := between(b, func() {}); d != refusedWait {
			t.Errorf("a request waited %v for one that nothing was heard of, want %v", d, refusedWait)
		}
		if d := between(b, func() { time.Sleep(soon); b.noteInTime() }); d != soon {
			t.Errorf("a request waited %v for one that was admitted after %v", d, soon)
		}
		if d := between(b, func() { time.Sleep(soon); b.noteRefused(h2) }); d != soon {
			t.Errorf("a request waited %v for one that was refused within the pace after %v", d, soon)
		}
		if d := between(conn("198.51.100.8:4000"), func() {}); d != refusedWait {
			t.Errorf("on another client's connection a request waited %v, want %v", d, refusedWait)
		}
		// The wait begins when a request is read, which may be long after it
		// came: the memory guard holds it back too.
		c := conn("198.51.100.9:4000")
		l.SetMemory(1)
		l.memory = func() uint64 { return 2 }
		if err := c.awaitTurn(); err != nil {
			t.Fatal(err)
		}
		l.memory = func() uint64 { return 0 }
		start := time.Now()
		if err := c.awaitTurn(); err != nil || time.Since(start) != refusedWait {
			t.Errorf("a request waited %v for one that had waited for memory, want %v (%v)", time.Since(start), refusedWait, err)
		}
		time.Sleep(refusedBurst * refusedEvery)
		for range refusedBurst {
			b.noteRefused(h2)
		}
		close(b.gone)
		if _, next, err := refuse(b, h2); next != 0 || err == nil {
			t.Errorf("a closed connection waited %v: %v", next, err)
		}
		(*limitedConn)(nil).noteRefused(h1) // a server without the limiter
	})
}

// Requests that come together on HTTP/2 keep to that pace as well, on one
// connection and on one after the other.
func TestRefusedTogether(t *testing.T) {
	const host, streams, dur = "app.midway.test", 100, 4 * time.Second
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Rate: "1/h"})
	addr, client := w.serveTLS(t, NewConnLimiter(0, 0, 0))
	if _, _, err := get(t, client, "GET", addr, host, "/", nil); err != nil { // one connection for all
		t.Fatal(err)
	}
	var told atomic.Int64
	ctx, cancel := context.WithTimeout(t.Context(), dur)
	defer cancel()
	var wg sync.WaitGroup
	for range streams {
		wg.Go(func() {
			for ctx.Err() == nil {
				r, _ := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/", nil)
				r.Host = host
				resp, err := client.Do(r)
				if err != nil {
					continue
				}
				resp.Body.Close()
				if resp.StatusCode == http.StatusTooManyRequests {
					told.Add(1)
				}
			}
		})
	}
	wg.Wait()
	// The burst, those that had come when it ran out, the pace, and one a
	// second beyond it.
	most := refusedBurst + streams + int(dur/refusedEvery) + int(dur/refusedWait) + 10
	if n := int(told.Load()); n < refusedBurst || n > most {
		t.Errorf("%d requests refused in %v, want %d to %d", n, dur, refusedBurst, most)
	}

	const conns, each = 10, 200 * time.Millisecond
	told.Store(0)
	start := time.Now()
	for range conns {
		tr := client.Transport.(*http.Transport).Clone()
		tr.MaxConnsPerHost = 1
		ctx, cancel := context.WithTimeout(t.Context(), each)
		for range streams {
			wg.Go(func() {
				r, _ := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/", nil)
				r.Host = host
				if resp, err := (&http.Client{Transport: tr}).Do(r); err == nil {
					resp.Body.Close()
					told.Add(1)
				}
			})
		}
		wg.Wait()
		cancel()
		tr.CloseIdleConnections()
	}
	// One for each connection, and the pace.
	most = conns + int(time.Since(start)/refusedEvery) + 10
	if n := int(told.Load()); n < conns || n > most {
		t.Errorf("%d requests refused on %d connections of %d requests, want %d to %d", n, conns, streams, conns, most)
	}
}

// What a route admits doesn't wait one by one, also on a connection that
// has just been held up.
func TestAdmittedAmongRefused(t *testing.T) {
	const slow, busy = "app.midway.test", "busy.midway.test"
	w := newWorld(t, api.GateRoute{Host: slow, Access: "public", Paths: []string{"/"}, Rate: "1/h"},
		api.GateRoute{Host: busy, Access: "public", Paths: []string{"/"}, Rate: "100000/s"})
	addr, client := w.serveTLS(t, NewConnLimiter(0, 0, 0))
	ask := func(host string, code int) time.Duration {
		t.Helper()
		start := time.Now()
		if resp, _, err := get(t, client, "GET", addr, host, "/", nil); err != nil || resp.StatusCode != code {
			t.Fatalf("%s: %v %v, want %d", host, resp, err, code)
		}
		return time.Since(start)
	}
	ask(slow, http.StatusOK)
	for held := false; !held; {
		held = ask(slow, http.StatusTooManyRequests) >= refusedWait*9/10
	}
	ask(busy, http.StatusOK) // may wait for the refusal before it
	start := time.Now()
	for range 20 {
		ask(busy, http.StatusOK)
	}
	if took := time.Since(start); took >= refusedWait {
		t.Errorf("20 requests that a route admits took %v", took)
	}
}

// The gate as midway serves it keeps to that pace: over a route's rate, for
// a name without a route, and on port 80. What a route admits doesn't count.
func TestRefusedRequestsWait(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Rate: "1/h"},
		api.GateRoute{Host: "busy.midway.test", Access: "public", Paths: []string{"/"}, Rate: "100000/s"})
	// firstWait is the number of the first request that had to wait, of
	// those one client sends one after the other.
	firstWait := func(ask func() (int, error), code int) int {
		t.Helper()
		for i := range 4 * refusedBurst {
			start := time.Now()
			if got, err := ask(); err != nil || got != code && i > 0 {
				t.Fatalf("request %d: %d %v, want %d", i+1, got, err, code)
			}
			if time.Since(start) >= refusedWait*9/10 {
				return i + 1
			}
		}
		return 0
	}
	for _, c := range []struct {
		name, host string
		h2         bool
		code       int
	}{{"over the rate, HTTP/2", host, true, 429}, {"over the rate, HTTP/1", host, false, 429}, {"no route, HTTP/2", "nope.midway.test", true, 404},
		{"admitted, HTTP/2", "busy.midway.test", true, 200}, {"admitted, HTTP/1", "busy.midway.test", false, 200}} {
		addr, client := w.serveTLS(t, NewConnLimiter(0, 0, 0))
		tr := client.Transport.(*http.Transport)
		if !c.h2 {
			tr.ForceAttemptHTTP2, tr.TLSClientConfig.NextProtos = false, []string{"http/1.1"}
		}
		n := firstWait(func() (int, error) {
			resp, _, err := get(t, client, "GET", addr, c.host, "/", nil)
			if err != nil {
				return 0, err
			}
			return resp.StatusCode, nil
		}, c.code)
		if c.code == 200 && n != 0 {
			t.Errorf("%s: request %d had to wait", c.name, n)
		} else if c.code != 200 && n <= refusedBurst {
			t.Errorf("%s: the first request to wait was number %d, want one after %d", c.name, n, refusedBurst)
		}
	}

	l := NewConnLimiter(0, 0, 0)
	srv := httptest.NewUnstartedServer(w.g.RedirectHandler())
	srv.Listener = l.Listener(srv.Listener)
	l.Attach(srv.Config)
	srv.Start()
	defer srv.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	if n := firstWait(func() (int, error) {
		r, _ := http.NewRequest("GET", srv.URL, nil)
		r.Host = host
		resp, err := client.Do(r)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}, 301); n <= refusedBurst {
		t.Errorf("port 80: the first request to wait was number %d, want one after %d", n, refusedBurst)
	}
}

// Of some requests on HTTP/2 the gate never hears, because net/http refuses
// them by itself: one without a path, say, or with a header list over the
// limit. A connection has one of them a second, also if they all come on one
// stream. Trailers are no request.
func TestRefusedByNetHTTP(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Methods: []string{"POST"}, Rate: "1000/s"})
	addr, _ := w.serveTLS(t, NewConnLimiter(0, 0, 0))
	frame := func(typ, flags byte, stream uint32, payload ...byte) []byte {
		return append(binary.BigEndian.AppendUint32([]byte{0, 0, byte(len(payload)), typ, flags}, stream), payload...)
	}
	const rst, end, whole = 3, 1, 4 // RST_STREAM; END_STREAM, END_HEADERS
	var pathless, twice, posts []byte
	for stream := uint32(1); stream < 80; stream += 2 {
		pathless = append(pathless, frame(h2Headers, end|whole, stream, 0x82, 0x87)...) // GET, https
		twice = append(twice, frame(h2Headers, end|whole, 1, 0x82, 0x82)...)            // GET, GET: no stream begins
		posts = append(posts, frame(h2Headers, whole, stream, append([]byte{0x83, 0x87, 0x84, 0x01, byte(len(host))}, host...)...)...)
		posts = append(posts, frame(h2Headers, end|whole, stream, 0, 1, 'a', 1, 'b')...)
	}
	for _, c := range []struct {
		name        string
		requests    []byte // 40 of them
		answer      byte   // the type of the frame that answers one
		within      time.Duration
		least, most int
	}{
		{"without a path", pathless, rst, 2500 * time.Millisecond, 2, 4},
		{"malformed, on one stream", twice, rst, 2500 * time.Millisecond, 2, 5}, // the second passes for the first one's trailers
		{"with trailers", posts, h2Headers, 30 * time.Second, 40, 40},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: host, NextProtos: []string{"h2"}})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(c.within))
			conn.Write(slices.Concat([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), frame(4, 0, 0), c.requests))
			n := 0
			for head := make([]byte, 9); n < 40; {
				if _, err = io.ReadFull(conn, head); err != nil {
					break
				}
				if head[3] == c.answer {
					n++
				}
				io.CopyN(io.Discard, conn, int64(head[0])<<16|int64(head[1])<<8|int64(head[2]))
			}
			if n < c.least || n > c.most {
				t.Errorf("%d of 40 were answered within %v, want %d to %d (%v)", n, c.within, c.least, c.most, err)
			}
		})
	}
}

// "OPTIONS *" asks about the server as a whole, and net/http would answer it
// by itself. It comes to the gate like any other request, and no upstream
// hears of it.
func TestOptionsStar(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	addr, client := w.serveTLS(t, NewConnLimiter(0, 0, 0))
	l := NewConnLimiter(0, 0, 0)
	plain := httptest.NewUnstartedServer(w.g.RedirectHandler())
	plain.Listener = l.Listener(plain.Listener)
	l.Attach(plain.Config)
	plain.Start()
	defer plain.Close()
	tr := client.Transport.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	tr.ForceAttemptHTTP2, tr.TLSClientConfig.NextProtos = false, []string{"http/1.1"}
	for _, c := range []struct {
		name, scheme, addr string
		client             *http.Client
		proto              int
	}{{"HTTP/2", "https", addr, client, 2}, {"HTTP/1.1", "https", addr, &http.Client{Transport: tr}, 1},
		{"port 80", "http", plain.Listener.Addr().String(), client, 1}} {
		resp, err := c.client.Do(&http.Request{Method: "OPTIONS", URL: &url.URL{Scheme: c.scheme, Host: c.addr, Opaque: "*"}, Host: host})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || resp.ProtoMajor != c.proto {
			t.Errorf("%s: %s %s, want 400", c.name, resp.Proto, resp.Status)
		}
	}
	if n := w.hits.Load(); n != 0 {
		t.Errorf("the upstream was asked %d times", n)
	}
}
