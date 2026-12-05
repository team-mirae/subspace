// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"crypto/tls"
	"crypto/x509"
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

// fakeListener hands out connections with chosen remote addresses. With
// drain set, Accept returns errDrained instead of waiting when none is
// queued.
type fakeListener struct {
	conns chan net.Conn
	drain bool
}

var errDrained = errors.New("no connection queued")

func (f *fakeListener) Accept() (net.Conn, error) {
	if f.drain {
		select {
		case c := <-f.conns:
			return c, nil
		default:
			return nil, errDrained
		}
	}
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

// pools is a Listener over a fakeListener with a clock the test moves.
type pools struct {
	t     *testing.T
	inner *fakeListener
	l     *Listener
	mu    sync.Mutex
	now   time.Time
}

func newPools(t *testing.T, lim Limits) *pools {
	p := &pools{t: t, inner: &fakeListener{conns: make(chan net.Conn, 1024), drain: true}, now: time.Unix(1e9, 0)}
	p.l = newListener(p.inner, lim, p.clock)
	t.Cleanup(func() { p.l.Close() })
	return p
}

func (p *pools) clock() time.Time { p.mu.Lock(); defer p.mu.Unlock(); return p.now }
func (p *pools) advance(d time.Duration) {
	p.mu.Lock()
	p.now = p.now.Add(d)
	p.mu.Unlock()
	p.l.expire(p.clock())
}

// conn is one client connection: what the client holds (fake) and what
// the server was handed (server; nil if it was refused at the door).
type conn struct {
	fake   *fakeConn
	server net.Conn
}

// dial offers the listener a connection from addr and accepts it.
func (p *pools) dial(addr string) conn {
	p.t.Helper()
	c := &fakeConn{remote: net.TCPAddrFromAddrPort(mustAddrPort(addr)), closed: make(chan struct{})}
	p.inner.conns <- c
	got, err := p.l.Accept()
	if errors.Is(err, errDrained) {
		return conn{fake: c} // closed at the door
	}
	if err != nil {
		p.t.Fatal(err)
	}
	return conn{fake: c, server: got}
}

// request is the start of a request on c: cert says whether its TLS
// handshake ended with a client certificate.
func (p *pools) request(c conn, cert bool) {
	p.l.ConnState(&tlsLike{Conn: c.server, cert: cert}, http.StateActive)
}

func (p *pools) idle(c conn) { p.l.ConnState(&tlsLike{Conn: c.server}, http.StateIdle) }

// tlsLike stands for the *tls.Conn the server wraps around a connection.
type tlsLike struct {
	net.Conn
	cert bool
}

func (c *tlsLike) NetConn() net.Conn { return c.Conn }
func (c *tlsLike) ConnectionState() tls.ConnectionState {
	if c.cert {
		return tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{{}}}
	}
	return tls.ConnectionState{HandshakeComplete: true}
}

func (p *pools) stats() Stats { return p.l.Stats() }

// A client's extra connections displace its own oldest ones, not anyone
// else's, and a /56 is bounded as a whole.
func TestListenerPerClient(t *testing.T) {
	p := newPools(t, Limits{Pending: 100, Total: 100, PerClient: 2})
	a1, a2 := p.dial("192.0.2.1:1"), p.dial("192.0.2.1:2")
	b1 := p.dial("198.51.100.7:1")
	a3 := p.dial("192.0.2.1:3")
	if a3.server == nil || !isClosed(a1.fake) || isClosed(a2.fake) || isClosed(b1.fake) {
		t.Fatalf("third pending connection of one address: served %v, a1 closed %v, a2 %v, b1 %v", a3.server != nil, isClosed(a1.fake), isClosed(a2.fake), isClosed(b1.fake))
	}
	// Anonymous: the idle one goes first; active ones are not displaced.
	p.request(a2, false)
	p.request(a3, false)
	p.idle(a2)
	a4 := p.dial("192.0.2.1:4")
	p.request(a4, false)
	if !isClosed(a2.fake) || isClosed(a3.fake) || isClosed(a4.fake) {
		t.Fatalf("anonymous at the per-client limit: a2 (idle) closed %v, a3 (active) %v, a4 %v", isClosed(a2.fake), isClosed(a3.fake), isClosed(a4.fake))
	}
	a5 := p.dial("192.0.2.1:5")
	p.request(a5, false) // a3 and a4 active and young: no room
	if !isClosed(a5.fake) || isClosed(a3.fake) || isClosed(a4.fake) || p.stats().Refused != 1 {
		t.Fatalf("no idle connection to displace: a5 closed %v, refused %d", isClosed(a5.fake), p.stats().Refused)
	}
	// Closing frees the slot, however often Close is called.
	a3.server.Close()
	a3.server.Close()
	a6 := p.dial("192.0.2.1:6")
	p.request(a6, false)
	if isClosed(a6.fake) || isClosed(a4.fake) {
		t.Fatal("after a close the slot was not free")
	}

	// 256 /64s of one /56: never more than 6 (2 x 3) at once.
	p2 := newPools(t, Limits{Pending: 1000, Total: 1000, PerClient: 3})
	for i := range 256 {
		p2.dial(fmt.Sprintf("[2001:db8:7:%x::1]:443", i))
	}
	if st := p2.stats(); st.Pending != 6 {
		t.Fatalf("one /56 holds %d connections; want 6", st.Pending)
	}
}

// Anonymous connections everywhere, every one kept busy: nodes still get
// in, into slots only they can take.
func TestListenerKeepsNodeSlots(t *testing.T) {
	p := newPools(t, Limits{Pending: 8, Total: 8, PerClient: 4, Idle: 15 * time.Second, MaxAge: time.Minute, HardAge: 5 * time.Minute,
		NodeTotal: 4, NodePerClient: 4})
	var anon []conn
	for i := range 8 {
		c := p.dial(fmt.Sprintf("198.51.%d.%d:1", 100+i/4, i%4+1))
		p.request(c, false) // and keeps the request going
		anon = append(anon, c)
	}
	// A browser: no idle connection to displace, nothing old enough.
	br := p.dial("203.0.113.9:1")
	p.request(br, false)
	if !isClosed(br.fake) {
		t.Fatal("an anonymous connection got in with every anonymous slot busy")
	}
	// Nodes: their certificate puts them in the node pool.
	var nodes []conn
	for i := range 5 {
		n := p.dial(fmt.Sprintf("203.0.113.%d:7", 20+i))
		p.request(n, true)
		nodes = append(nodes, n)
	}
	for _, n := range nodes[:4] {
		if isClosed(n.fake) {
			t.Fatal("a node was refused with free node slots")
		}
	}
	// The fifth doesn't fit the node pool and is served as anonymous: here
	// there is no room for that either.
	if st := p.stats(); st.Nodes != 4 || st.NodeOverflow != 1 || !isClosed(nodes[4].fake) {
		t.Fatalf("node pool: %+v, fifth closed %v", st, isClosed(nodes[4].fake))
	}
	// Past MaxAge an active anonymous connection gives way to a newcomer;
	// past HardAge it is closed outright. Nodes stay.
	p.advance(time.Minute)
	br2 := p.dial("203.0.113.10:1")
	p.request(br2, false)
	gave := 0
	for _, c := range anon {
		if isClosed(c.fake) {
			gave++
		}
	}
	if isClosed(br2.fake) || gave != 1 {
		t.Fatalf("past MaxAge: newcomer closed %v, %d busy connections gave way (want 1)", isClosed(br2.fake), gave)
	}
	p.advance(4 * time.Minute)
	for i, c := range anon {
		if !isClosed(c.fake) {
			t.Fatalf("anonymous connection %d still open past HardAge", i)
		}
	}
	for _, n := range nodes[:4] {
		if isClosed(n.fake) {
			t.Fatal("a node connection was expired")
		}
	}
}

// Idle and pending connections expire, and a full anonymous pool displaces
// the connection idle longest.
func TestListenerExpiresAndDisplaces(t *testing.T) {
	p := newPools(t, Limits{Pending: 2, Total: 3, PerClient: 10, Idle: 15 * time.Second, MaxAge: time.Minute, HardAge: 5 * time.Minute})
	stalled := p.dial("192.0.2.1:1") // never makes a request
	p.advance(10 * time.Second)
	a, b := p.dial("192.0.2.2:1"), p.dial("192.0.2.3:1")
	if !isClosed(stalled.fake) {
		t.Fatal("the pending pool did not displace its oldest connection")
	}
	p.request(a, false)
	p.idle(a)
	c := p.dial("192.0.2.4:1")
	for _, x := range []conn{b, c} {
		p.advance(time.Second)
		p.request(x, false)
		p.idle(x)
	}
	d := p.dial("192.0.2.5:1")
	p.request(d, false)
	if !isClosed(a.fake) || isClosed(b.fake) || isClosed(c.fake) || isClosed(d.fake) {
		t.Fatal("a full anonymous pool did not displace the connection idle longest")
	}
	// Idle for Idle: closed. Busy every few seconds: closed at its first
	// idle moment past MaxAge.
	p.advance(15 * time.Second)
	if !isClosed(b.fake) || !isClosed(c.fake) || isClosed(d.fake) {
		t.Fatal("idle anonymous connections did not expire")
	}
	for range 4 {
		p.idle(d)
		p.advance(10 * time.Second)
		p.request(d, false)
	}
	p.idle(d)
	p.advance(time.Second)
	if isClosed(d.fake) {
		t.Fatal("closed before MaxAge")
	}
	p.advance(5 * time.Second)
	if !isClosed(d.fake) {
		t.Fatal("an anonymous connection kept busy outlived MaxAge")
	}
	if st := p.stats(); st.Expired != 3 || st.Evicted != 2 || st.Pending+st.Anonymous != 0 {
		t.Fatalf("stats %+v", st)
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
