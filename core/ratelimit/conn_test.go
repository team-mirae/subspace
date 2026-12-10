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

// Read stands for the client's first bytes (its TLS ClientHello).
func (c *fakeConn) Read(p []byte) (int, error) { return copy(p, "\x16"), nil }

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

// requestAs is request with a client certificate whose subject is name.
func (p *pools) requestAs(c conn, name string) {
	p.l.ConnState(&tlsLike{Conn: c.server, cert: true, name: name}, http.StateActive)
}

// tlsLike stands for the *tls.Conn the server wraps around a connection.
type tlsLike struct {
	net.Conn
	cert bool
	name string // the certificate's subject
}

func (c *tlsLike) NetConn() net.Conn { return c.Conn }
func (c *tlsLike) ConnectionState() tls.ConnectionState {
	if c.cert {
		cert := &x509.Certificate{}
		cert.Subject.CommonName = c.name
		return tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{cert}}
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
		c := p.dial(fmt.Sprintf("10.%d.0.1:1", 100+i)) // an allocation each
		p.request(c, false)                            // and keeps the request going
		anon = append(anon, c)
	}
	// A browser: no idle connection to displace, nothing old enough, and
	// no allocation holding more than its own would
	// (TestListenerAnonymousCrowd).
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

// coordLimits are the coordinator's default listener limits
// (cmd/master), without the accept rate.
func coordLimits() Limits {
	return Limits{Pending: 256, Total: 1024, PerClient: 8, Idle: 15 * time.Second, MaxAge: time.Minute, HardAge: 5 * time.Minute,
		NodeTotal: 1024, NodePerClient: 64}
}

// A full pending pool makes room in the network holding the most pending
// slots, not by closing the oldest connection: new connections from many
// networks, each under its limits, no longer push out a node still in its
// handshake (round-6 #179).
func TestListenerPendingChurnFromManyNetworks(t *testing.T) {
	p := newPools(t, coordLimits())
	addr := func(i int) string { return fmt.Sprintf("198.51.%d.%d:%d", i%16, (i/16)%4+1, 1000+i) }
	for i := range 256 { // a full pool: 4 per address, 16 per /24
		p.dial(addr(i))
	}
	node := p.dial("203.0.113.5:4242")
	for i := range 2048 {
		p.dial(addr(256 + i))
	}
	p.request(node, true)
	if st := p.stats(); isClosed(node.fake) || st.Nodes != 1 || st.Pending != 255 {
		t.Fatalf("node closed %v; stats %+v", isClosed(node.fake), st)
	}
}

// The same from the node's own /24: the address with the most pending
// connections in it gives way first, and within one address a connection
// that has sent nothing goes before one in its handshake.
func TestListenerPendingChurnFromOwnNetwork(t *testing.T) {
	p := newPools(t, coordLimits())
	node := p.dial("203.0.113.5:4242")
	for j := range 512 {
		p.dial(fmt.Sprintf("203.0.113.%d:%d", 100+j%8, 2000+j))
	}
	p.request(node, true)
	if isClosed(node.fake) || p.stats().Nodes != 1 {
		t.Fatalf("node in a busy /24 closed %v; stats %+v", isClosed(node.fake), p.stats())
	}

	p2 := newPools(t, coordLimits())
	hello := p2.dial("192.0.2.1:1")
	hello.server.Read(make([]byte, 1))
	for j := range 64 {
		p2.dial(fmt.Sprintf("192.0.2.1:%d", 100+j))
	}
	if isClosed(hello.fake) {
		t.Fatal("a connection in its handshake gave way to ones that had sent nothing")
	}
}

// heard marks c as having sent its first bytes, as an attacker that wants
// to look like a handshake in progress does.
func heard(c conn) {
	if c.server != nil {
		c.server.Read(make([]byte, 1))
	}
}

// The same with every connection alone in its own /24, so each network
// holds one pending slot and ties with the node's on every count: the
// ranking used to fall back to oldest-first and the node's handshake was
// closed once the attacker had as many /24s as the pool has slots
// (round-7 #187). A newcomer that ties is refused instead. (A node that
// comes when the pool is already full that way is refused too, unless
// its address holds a reserved slot: TestListenerPendingNodeReserve.)
// The /24s are tried in two allocations that are not the node's, in the
// node's own, and each in an allocation of its own.
func TestListenerPendingChurnFromSpreadNetworks(t *testing.T) {
	shapes := []struct {
		name string
		at   func(j int) string
	}{
		{"in two other allocations", func(j int) string { return fmt.Sprintf("10.%d.%d.1", j/250, j%250) }},
		{"in the node's allocation", func(j int) string {
			o := j % 255
			if o >= 113 { // not the node's /24
				o++
			}
			return fmt.Sprintf("203.0.%d.%d", o, 1+j/255)
		}},
		{"an allocation each", func(j int) string { return fmt.Sprintf("%d.%d.0.1", 11+j/250, j%250) }},
	}
	for _, shape := range shapes {
		for _, k := range []int{128, 255, 256, 300} {
			for _, n := range []int{256, 1000} {
				p := newPools(t, coordLimits())
				addr := func(i int) string { return fmt.Sprintf("%s:%d", shape.at(i%k), 1000+i) }
				i := 0
				for ; i < 255; i++ {
					heard(p.dial(addr(i)))
					p.advance(2 * time.Millisecond)
				}
				node := p.dial("203.0.113.5:4242")
				heard(node)
				for range n { // about 1000 a second
					heard(p.dial(addr(i)))
					i++
					p.advance(time.Millisecond)
				}
				p.request(node, true)
				if st := p.stats(); isClosed(node.fake) || st.Nodes != 1 {
					t.Errorf("%d /24s %s, %d connections during the handshake: node closed %v; stats %+v", k, shape.name, n, isClosed(node.fake), st)
				}
			}
		}
	}
	// A connection held open past a third of Idle is no handshake in
	// progress: it gives way to anyone.
	p := newPools(t, coordLimits())
	for i := range 256 {
		heard(p.dial(fmt.Sprintf("10.%d.0.1:1", i))) // an allocation each
	}
	if c := p.dial("192.0.2.1:1"); c.server != nil {
		t.Fatal("a newcomer displaced an allocation's only pending connection")
	}
	p.advance(5 * time.Second)
	if c := p.dial("192.0.2.1:2"); c.server == nil {
		t.Fatal("a pending connection held for 5 s did not give way")
	}
}

// 6to4 addresses count as the IPv4 address they carry: the 6to4 /48s of
// one IPv4 /24 are one network, held to its /24 limit, not 256 networks.
func TestListenerPendingChurnFrom6to4(t *testing.T) {
	p := newPools(t, coordLimits())
	addr := func(i int) string { return fmt.Sprintf("[2002:c633:64%02x::1]:%d", i%256, 1000+i) }
	i := 0
	for ; i < 256; i++ {
		heard(p.dial(addr(i)))
		p.advance(2 * time.Millisecond)
	}
	if st := p.stats(); st.Pending != 32 {
		t.Fatalf("one IPv4 /24 through 6to4 holds %d pending slots; want its /24 limit, 32", st.Pending)
	}
	node := p.dial("203.0.113.5:4242")
	heard(node)
	for range 1000 {
		heard(p.dial(addr(i)))
		i++
		p.advance(time.Millisecond)
	}
	p.request(node, true)
	if isClosed(node.fake) || p.stats().Nodes != 1 {
		t.Fatalf("node closed %v; stats %+v", isClosed(node.fake), p.stats())
	}
}

// reserveLimits are the coordinator's defaults as cmd/master sets
// them: pending slots per client as many as node slots, and a quarter of
// the pending pool kept for addresses nodes connect from.
func reserveLimits() Limits {
	lim := coordLimits()
	lim.PendingPerClient, lim.NodeReserve, lim.NodeRecent = 64, 64, time.Hour
	return lim
}

// With the pending pool full of connections that each hold their network's
// only slot, nobody else gets in, but an address that recently held a
// node slot does: part of the pool is kept for such addresses, and
// nobody else's newcomers take those slots.
func TestListenerPendingNodeReserve(t *testing.T) {
	p := newPools(t, reserveLimits())
	const home = "203.0.113.5"
	n1 := p.dial(home + ":1")
	p.request(n1, true)
	n1.server.Close() // the node goes away, to come back later
	p.advance(time.Second)

	addr := func(i int) string { return fmt.Sprintf("%d.%d.0.1:%d", 11+i/250, i%250, 1000+i) } // an allocation each
	for i := range 1000 {
		heard(p.dial(addr(i)))
		p.advance(time.Millisecond)
	}
	if st := p.stats(); st.Pending != 256-64 || st.Refused == 0 {
		t.Fatalf("others hold %d pending slots, want 192 (256 less the reserve); stats %+v", st.Pending, st)
	}
	if c := p.dial("192.0.2.77:1"); c.server != nil {
		t.Fatal("a new network got in with every pending slot outside the reserve held by an allocation of its own")
	}
	// The node comes back, from where it was; and others behind the same
	// address with it, as many as the reserve.
	var back []conn
	for j := range 64 {
		c := p.dial(fmt.Sprintf("%s:%d", home, 100+j))
		if c.server == nil {
			t.Fatalf("connection %d from a node's address was refused", j)
		}
		heard(c)
		back = append(back, c)
	}
	for i := range 500 {
		heard(p.dial(addr(2000 + i)))
		p.advance(time.Millisecond)
	}
	for j, c := range back {
		if isClosed(c.fake) {
			t.Fatalf("connection %d from a node's address was displaced", j)
		}
		p.request(c, true)
	}
	if st := p.stats(); st.Nodes != 64 {
		t.Fatalf("stats %+v", st)
	}

	// An hour after its last node connection closed, the address is
	// anyone's again.
	for _, c := range back {
		c.server.Close()
	}
	p.advance(time.Hour)
	for i := range 1000 {
		heard(p.dial(addr(3000 + i)))
		p.advance(time.Millisecond)
	}
	if c := p.dial(home + ":2"); c.server != nil {
		t.Fatal("an address took a reserved slot an hour after its last node connection")
	}
}

// New connections over a client's accept rate are closed on arrival; other
// networks, and the same one later, are not affected.
func TestListenerAcceptRate(t *testing.T) {
	lim := coordLimits()
	lim.AcceptEvery, lim.AcceptBurst = 100*time.Millisecond, 8
	p := newPools(t, lim)
	served := 0
	for j := range 100 {
		if c := p.dial(fmt.Sprintf("198.51.100.%d:%d", 1+j%4, 1000+j)); c.server != nil {
			served++
		}
	}
	if served == 100 || served < 4 || p.stats().Refused == 0 {
		t.Fatalf("a burst of 100 from one /24: %d served, stats %+v", served, p.stats())
	}
	if c := p.dial("203.0.113.5:1"); c.server == nil {
		t.Fatal("another network was refused")
	}
	if c := p.dial("198.51.100.1:2000"); c.server != nil {
		t.Fatal("an address over its rate was served")
	}
	p.advance(time.Second)
	if c := p.dial("198.51.100.1:2001"); c.server == nil {
		t.Fatal("still refused after its rate refilled")
	}
}

// Only a certificate that Limits.Node accepts takes a node slot, and one
// node holds at most NodePerNode of them (round-6 #183).
func TestListenerNodeCheck(t *testing.T) {
	lim := coordLimits()
	lim.NodePerNode = 2
	lim.Node = func(cs tls.ConnectionState) (string, string, bool) {
		name := cs.PeerCertificates[0].Subject.CommonName
		return name, "", name != "revoked"
	}
	p := newPools(t, lim)
	stale := p.dial("198.51.100.1:1")
	p.requestAs(stale, "revoked")
	if st := p.stats(); st.Nodes != 0 || st.Anonymous != 1 || st.NodeOverflow != 0 {
		t.Fatalf("a certificate Node refuses took a node slot: %+v", st)
	}
	for i := range 3 {
		p.requestAs(p.dial(fmt.Sprintf("198.51.100.%d:2", 10+i)), "n1")
	}
	p.requestAs(p.dial("198.51.100.20:2"), "n2")
	if st := p.stats(); st.Nodes != 3 || st.Anonymous != 2 || st.NodeOverflow != 1 {
		t.Fatalf("per-node cap: %+v", st)
	}
}

func mustAddrPort(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// certNode is a Limits.Node that takes every certificate as the node its
// subject names; a subject "node/owner" names the node's owner too.
func certNode(cs tls.ConnectionState) (id, owner string, ok bool) {
	id, owner, _ = strings.Cut(cs.PeerCertificates[0].Subject.CommonName, "/")
	return id, owner, true
}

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
