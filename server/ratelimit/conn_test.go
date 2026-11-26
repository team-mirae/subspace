// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeListener hands out connections with chosen remote addresses.
type fakeListener struct{ conns chan net.Conn }

func (f *fakeListener) Accept() (net.Conn, error) {
	c, ok := <-f.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (f *fakeListener) Close() error   { return nil }
func (f *fakeListener) Addr() net.Addr { return &net.TCPAddr{} }

type fakeConn struct {
	net.Conn
	remote net.Addr
	closed chan struct{}
	once   sync.Once
}

func (c *fakeConn) RemoteAddr() net.Addr { return c.remote }
func (c *fakeConn) Close() error         { c.once.Do(func() { close(c.closed) }); return nil }

func isClosed(c *fakeConn) bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// Finding #41: nothing bounded connections per address or in total, so a
// few hundred idle or slow ones were enough to exhaust the coordinator.
func TestLimitListener(t *testing.T) {
	inner := &fakeListener{conns: make(chan net.Conn, 64)}
	l := LimitListener(inner, 2, 7)
	dial := func(addr string) *fakeConn {
		c := &fakeConn{remote: net.TCPAddrFromAddrPort(mustAddrPort(addr)), closed: make(chan struct{})}
		inner.conns <- c
		return c
	}
	accept := func() net.Conn {
		t.Helper()
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// Two from one address are served; the third is closed unread and the
	// listener goes on to the next client.
	a1, a2, a3 := dial("192.0.2.1:1001"), dial("192.0.2.1:1002"), dial("192.0.2.1:1003")
	b1 := dial("198.51.100.7:1")
	c1, c2, c3 := accept(), accept(), accept()
	if c1.RemoteAddr() != a1.remote || c2.RemoteAddr() != a2.remote || c3.RemoteAddr() != b1.remote {
		t.Fatalf("accepted %v %v %v", c1.RemoteAddr(), c2.RemoteAddr(), c3.RemoteAddr())
	}
	if !isClosed(a3) || isClosed(a1) || isClosed(b1) || l.Refused() != 1 {
		t.Fatalf("third connection of one address: closed %v, refused %d", isClosed(a3), l.Refused())
	}
	// Closing one frees its slot, once however often Close is called.
	c1.Close()
	c1.Close()
	a4, a5 := dial("192.0.2.1:1004"), dial("192.0.2.1:1005")
	b2 := dial("198.51.100.7:2")
	c4 := accept()
	if c4.RemoteAddr() != a4.remote || c4.RemoteAddr() == b2.remote {
		t.Fatalf("after a close: accepted %v", c4.RemoteAddr())
	}
	c5 := accept() // a5 is over the cap again; b2 fits
	if !isClosed(a5) || c5.RemoteAddr() != b2.remote {
		t.Fatalf("a5 closed %v, accepted %v", isClosed(a5), c5.RemoteAddr())
	}

	// The /24 is bounded too (4 x 2 = 8), but the total of 7 comes first:
	// 4 open now (a2, a4, b1, b2); three more fit, from anywhere.
	var held []net.Conn
	for i := range 3 {
		dial(fmt.Sprintf("203.0.113.%d:9", i+1))
		held = append(held, accept())
	}
	over := dial("203.0.113.200:9")
	last := dial("192.0.2.99:9")
	go func() { time.Sleep(50 * time.Millisecond); held[0].Close(); inner.conns <- last }()
	// Both are refused while the listener is full; after a slot frees, the
	// next one in is served.
	got := accept()
	if !isClosed(over) || got.RemoteAddr() != last.remote {
		t.Fatalf("at the total: over closed %v, accepted %v", isClosed(over), got.RemoteAddr())
	}
}

// One network spread over many addresses can't take every slot.
func TestLimitListenerBoundsAPrefix(t *testing.T) {
	inner := &fakeListener{conns: make(chan net.Conn, 300)}
	l := LimitListener(inner, 3, 1000)
	var conns []*fakeConn
	for i := range 256 {
		c := &fakeConn{remote: net.TCPAddrFromAddrPort(mustAddrPort(fmt.Sprintf("[2001:db8:7:%x::1]:443", i))), closed: make(chan struct{})}
		conns = append(conns, c)
		inner.conns <- c
	}
	close(inner.conns)
	served := 0
	for {
		if _, err := l.Accept(); err != nil {
			break
		}
		served++
	}
	// 256 /64s of one /48: 6 per /56 (one /56 here) is the tightest.
	if served != 6 || l.Refused() != 250 {
		t.Fatalf("served %d of 256 addresses in one /56, refused %d; want 6", served, l.Refused())
	}
}

func mustAddrPort(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// ReadBody: a client that sends its headers and then stalls is cut off at
// the deadline, over HTTP/1.1 and HTTP/2, and a handler that waits after
// reading its body is not cut by that deadline.
func TestReadBodyDeadline(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%v", h2), func(t *testing.T) {
			results := make(chan error, 4)
			served := make(chan struct{}, 4)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, err := ReadBody(w, r, 1024, 150*time.Millisecond)
				results <- err
				if err != nil {
					http.Error(w, err.Error(), http.StatusRequestTimeout)
					served <- struct{}{}
					return
				}
				if r.URL.Path == "/wait" {
					// A long-poll: well past the body deadline.
					select {
					case <-time.After(500 * time.Millisecond):
					case <-r.Context().Done():
						results <- errors.New("the body deadline cancelled the request while it waited")
						return
					}
				}
				w.Write(b)
			}))
			srv.EnableHTTP2 = h2
			srv.StartTLS()
			defer srv.Close()
			client := srv.Client()

			// The whole body at once: fine, and waiting afterwards is fine.
			resp, err := client.Post(srv.URL+"/wait", "text/plain", strings.NewReader("hello"))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "hello" || <-results != nil {
				t.Fatalf("plain request: %q", body)
			}
			if h2 != (resp.ProtoMajor == 2) {
				t.Fatalf("protocol %s", resp.Proto)
			}
			select {
			case err := <-results:
				t.Fatal(err)
			default:
			}

			// Headers, half a body, then silence for as long as the test
			// runs. The client must get its answer, which means the server
			// is done with the request: the handler returned, and nothing
			// after it waits for the rest of the body either.
			pr, pw := io.Pipe()
			defer pw.Close()
			req, _ := http.NewRequest("POST", srv.URL+"/", pr)
			req.ContentLength = 10
			go pw.Write([]byte("hello"))
			type answer struct {
				status int
				err    error
			}
			answered := make(chan answer, 1)
			start := time.Now()
			go func() {
				resp, err := client.Do(req)
				if err != nil {
					answered <- answer{err: err}
					return
				}
				resp.Body.Close()
				answered <- answer{status: resp.StatusCode}
			}()
			if got := <-results; !errors.Is(got, ErrBodyTimeout) {
				t.Fatalf("stalled body: handler got %v, want ErrBodyTimeout", got)
			}
			<-served
			select {
			case a := <-answered:
				if a.err != nil || a.status != http.StatusRequestTimeout {
					t.Fatalf("stalled body: client got %d %v, want 408", a.status, a.err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the server still waits for a stalled body after its handler gave up")
			}
			if d := time.Since(start); d < 100*time.Millisecond || d > 2*time.Second {
				t.Fatalf("answered a stalled body after %v, want about 150ms", d)
			}

			// Too much.
			resp, err = client.Post(srv.URL+"/", "text/plain", strings.NewReader(strings.Repeat("x", 2000)))
			if err == nil {
				resp.Body.Close()
			}
			if got := <-results; !errors.Is(got, ErrBodyTooLarge) {
				t.Fatalf("oversized body: handler got %v, want ErrBodyTooLarge", got)
			}
		})
	}
}
