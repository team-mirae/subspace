// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/ratelimit"
)

// spoofListener gives each accepted connection the remote address the test
// chose for it (a loopback test has one address; a real client pool has
// many).
type spoofListener struct {
	net.Listener
	mu    sync.Mutex
	addrs map[string]net.Addr // by the connection's real remote address
}

type spoofConn struct {
	net.Conn
	remote net.Addr
}

func (c spoofConn) RemoteAddr() net.Addr { return c.remote }

func (l *spoofListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	// The dialer registers its local address before it connects.
	for range 200 {
		l.mu.Lock()
		a, ok := l.addrs[c.RemoteAddr().String()]
		l.mu.Unlock()
		if ok {
			return spoofConn{c, a}, nil
		}
		time.Sleep(time.Millisecond)
	}
	return c, nil
}

// testCert returns a certificate for name signed by parent (self-signed if
// parent is nil), and its key.
func testCert(t *testing.T, name string, ca bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// slotsServer is the coordinator's public HTTPS server (publicServer,
// publicTLS, the connection pools at their defaults unless lim says
// otherwise) with a client-certificate check like the coordinator's, a
// stand-in handler for every request, and a dialer that connects from any
// address.
type slotsServer struct {
	t      *testing.T
	addr   string
	spoof  *spoofListener
	pools  *ratelimit.Listener
	nodeID tls.Certificate // a certificate the server accepts
	srv    *http.Server
}

func newSlotsServer(t *testing.T, lim ratelimit.Limits) *slotsServer {
	return newSlotsServerFor(t, lim, func(w http.ResponseWriter, r *http.Request) { // stands for GET /healthz
		io.WriteString(w, "ok\n")
	})
}

// newSlotsServerFor is newSlotsServer with another handler.
func newSlotsServerFor(t *testing.T, lim ratelimit.Limits, h http.HandlerFunc) *slotsServer {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &slotsServer{t: t, addr: tcp.Addr().String(), spoof: &spoofListener{Listener: tcp, addrs: map[string]net.Addr{}}}
	s.pools = ratelimit.NewListener(s.spoof, lim)
	caCert, caKey, _ := testCert(t, "mesh root", true, nil, nil)
	_, _, s.nodeID = testCert(t, "node", false, caCert, caKey)
	_, _, serverCert := testCert(t, "coordinator", false, nil, nil)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	cfg := publicTLS()
	cfg.Certificates = []tls.Certificate{serverCert}
	// As coord.TLSClientAuth: a certificate is optional, but one that is
	// shown must verify.
	cfg.ClientAuth = tls.RequestClientCert
	cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return nil
		}
		c, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return err
		}
		_, err = c.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		return err
	}
	s.srv = publicServer(h, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.srv.TLSConfig = cfg
	usePools(s.srv, s.pools)
	go s.srv.Serve(tls.NewListener(s.pools, cfg))
	t.Cleanup(func() { s.srv.Close() })
	return s
}

// dial connects from the address from, with the node certificate if node,
// over HTTP/1.1.
func (s *slotsServer) dial(from string, node bool) (*tls.Conn, error) {
	return s.dialProto(from, node, "http/1.1")
}

func (s *slotsServer) dialProto(from string, node bool, proto string) (*tls.Conn, error) {
	c, err := s.connect(from)
	if err != nil {
		return nil, err
	}
	return s.handshake(c, node, proto)
}

// connect opens a TCP connection from the address from, with no TLS yet.
func (s *slotsServer) connect(from string) (net.Conn, error) {
	la, _ := net.ResolveTCPAddr("tcp", "127.0.0.1:0")
	l, err := net.ListenTCP("tcp", la)
	if err != nil {
		return nil, err
	}
	local := l.Addr().(*net.TCPAddr)
	l.Close()
	s.spoof.mu.Lock()
	s.spoof.addrs[local.String()] = &net.TCPAddr{IP: net.ParseIP(from), Port: local.Port}
	s.spoof.mu.Unlock()
	d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: local}
	return d.Dial("tcp", s.addr)
}

// handshake runs the TLS handshake on c, with the node certificate if node.
func (s *slotsServer) handshake(c net.Conn, node bool, proto string) (*tls.Conn, error) {
	cfg := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{proto}}
	if node {
		cfg.Certificates = []tls.Certificate{s.nodeID}
	}
	tc := tls.Client(c, cfg)
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		c.Close()
		return nil, err
	}
	tc.SetDeadline(time.Time{})
	return tc, nil
}

// ping sends one request on c and reads the answer.
func ping(c *tls.Conn) error {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		return err
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		return err
	}
	if n < 12 || string(buf[:12]) != "HTTP/1.1 200" {
		return fmt.Errorf("answer %q", buf[:n])
	}
	return nil
}

// visit is a client that connects from an address and makes one request.
func (s *slotsServer) visit(from string, node bool) (*tls.Conn, error) {
	c, err := s.dial(from, node)
	if err != nil {
		return nil, err
	}
	if err := ping(c); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func closeConns(cs []*tls.Conn) {
	for _, c := range cs {
		c.Close()
	}
}

func alive(cs []*tls.Conn) int {
	n := 0
	for _, c := range cs {
		if ping(c) == nil {
			n++
		}
	}
	return n
}

// Sixteen addresses used to hold every connection slot of the coordinator
// with one cheap request per connection every 100 s, and no slot was kept
// for enrolled nodes. Now: a client's connections over its anonymous
// limit displace its own, a full anonymous pool displaces its longest-idle
// connection, anonymous connections expire however busy they are kept,
// and nodes have slots of their own.
func TestSlotExhaustion(t *testing.T) {
	lim := connLimits{nodeTotal: 1024, nodePerClient: 64, anonTotal: 1024, anonPerClient: 8}.limits()
	s := newSlotsServer(t, lim)

	// The original attack: 16 addresses, four in each of four /24s, 64
	// connections each.
	var held []*tls.Conn
	for n := range 4 {
		for h := 1; h <= 4; h++ {
			for range 64 {
				c, err := s.visit(fmt.Sprintf("198.51.%d.%d", 100+n, h), false)
				if err != nil {
					t.Fatalf("attacker: %v", err)
				}
				held = append(held, c)
			}
		}
	}
	if got := alive(held); got > 16*8 {
		t.Fatalf("16 addresses hold %d connections; want at most %d", got, 16*8)
	}
	victim, err := s.visit("203.0.113.7", false)
	if err != nil {
		t.Fatalf("a new client from another address: %v", err)
	}
	victim.Close()
	closeConns(held)

	// Enough addresses to fill the anonymous pool: 32 per /24 (4 x 8), 32
	// of them. A browser still gets in, by displacing the connection
	// idle longest, and a node gets a slot of its own.
	held = held[:0]
	for n := range 33 {
		for h := 1; h <= 4; h++ {
			for range 8 {
				c, err := s.visit(fmt.Sprintf("198.18.%d.%d", n, h), false)
				if err != nil {
					t.Fatalf("attacker: %v", err)
				}
				held = append(held, c)
			}
		}
	}
	if st := s.pools.Stats(); st.Anonymous != 1024 || st.Evicted == 0 {
		t.Fatalf("after the flood: %+v", st)
	}
	browser, err := s.visit("203.0.113.8", false)
	if err != nil {
		t.Fatalf("a browser with the anonymous pool full: %v", err)
	}
	browser.Close()
	node, err := s.visit("203.0.113.9", true)
	if err != nil {
		t.Fatalf("a node with the anonymous pool full: %v", err)
	}
	defer node.Close()
	if st := s.pools.Stats(); st.Nodes != 1 {
		t.Fatalf("the node is not in the node pool: %+v", st)
	}
	// More churn: the node's connection stays.
	for i := range 256 {
		c, err := s.visit(fmt.Sprintf("198.19.%d.%d", i/4, i%4+1), false)
		if err != nil {
			t.Fatalf("attacker: %v", err)
		}
		held = append(held, c)
	}
	if err := ping(node); err != nil {
		t.Fatalf("the node's connection was displaced: %v", err)
	}
	closeConns(held)
}

// Keeping a connection busy doesn't keep it: an anonymous connection is
// closed at its first idle moment past MaxAge (here shortened).
func TestSlotsExpireWhileKeptBusy(t *testing.T) {
	lim := connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits()
	lim.Idle, lim.MaxAge, lim.HardAge = 400*time.Millisecond, 800*time.Millisecond, 3*time.Second
	s := newSlotsServer(t, lim)
	var anon []*tls.Conn
	for range 4 {
		c, err := s.visit("198.51.100.1", false)
		if err != nil {
			t.Fatal(err)
		}
		anon = append(anon, c)
	}
	node, err := s.visit("198.51.100.2", true)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && alive(anon) > 0 {
		time.Sleep(150 * time.Millisecond)
	}
	if n := alive(anon); n != 0 {
		t.Fatalf("%d anonymous connections kept past MaxAge by requests every 150 ms", n)
	}
	// A node's connection lives by the server's IdleTimeout only.
	if err := ping(node); err != nil {
		t.Fatalf("node connection: %v", err)
	}
	if st := s.pools.Stats(); st.Expired < 4 {
		t.Fatalf("stats %+v", st)
	}
}

// Over HTTP/2 too, a node's connection lands in the node pool and a
// browser's in the anonymous one.
func TestSlotsOverHTTP2(t *testing.T) {
	s := newSlotsServer(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits())
	client := func(from string, node bool) *http.Client {
		return &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return s.dialProto(from, node, "h2") }}}
	}
	for _, c := range []struct {
		from string
		node bool
	}{{"198.51.100.1", true}, {"198.51.100.2", false}} {
		resp, err := client(c.from, c.node).Get("https://x/healthz")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Fatalf("protocol %s", resp.Proto)
		}
	}
	if st := s.pools.Stats(); st.Nodes != 1 || st.Anonymous != 1 || st.Pending != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// After a coordinator restart every node behind one address reconnects at
// once. Pending connections were held to the anonymous per-client limit
// (8): the nodes closed each other's handshakes, retried in lockstep and
// kept doing so for minutes (round-7 #205). Now all of them, up to
// -max-conns-per-client, get back on their first try.
func TestSlotsNodesBehindOneAddressReconnect(t *testing.T) {
	s := newSlotsServer(t, connLimits{nodeTotal: 1024, nodePerClient: 64, anonTotal: 1024, anonPerClient: 8}.limits())
	const nodes = 60
	// Every connection is open before any handshake starts.
	raw := make([]net.Conn, nodes)
	for i := range raw {
		c, err := s.connect("198.51.100.7")
		if err != nil {
			t.Fatal(err)
		}
		raw[i] = c
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := s.pools.Stats()
		if st.Pending+int(st.Evicted+st.Refused) >= nodes {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the listener did not take every connection: %+v", st)
		}
		time.Sleep(5 * time.Millisecond)
	}
	errs := make([]error, nodes)
	var wg sync.WaitGroup
	for i, c := range raw {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tc, err := s.handshake(c, true, "http/1.1")
			if err == nil {
				err = ping(tc)
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	failed := 0
	for _, err := range errs {
		if err != nil {
			failed++
		}
	}
	if st := s.pools.Stats(); failed != 0 || st.Nodes != nodes || st.Evicted != 0 || st.Refused != 0 {
		t.Fatalf("%d of %d nodes behind one address failed to reconnect (first error %v); stats %+v", failed, nodes, firstErr(errs), st)
	}
	for _, c := range raw {
		c.Close()
	}
	// With -max-conns-per-client raised, so are the pending slots and the
	// accept burst of one address.
	if lim := (connLimits{nodeTotal: 1024, nodePerClient: 160, anonTotal: 1024, anonPerClient: 8}).limits(); lim.PendingPerClient != 160 || lim.AcceptBurst != 160 {
		t.Fatalf("-max-conns-per-client 160: pending per client %d, accept burst %d", lim.PendingPerClient, lim.AcceptBurst)
	}
}

func firstErr(errs []error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// zeroWindowGET is an HTTP/2 client on c that asks for GET / after telling
// the server it may send no response data (SETTINGS_INITIAL_WINDOW_SIZE
// 0): the stream stays open, and the connection active, with no more
// traffic.
func zeroWindowGET(c net.Conn) error {
	frame := func(b []byte, typ, flags byte, stream uint32, payload ...byte) []byte {
		n := len(payload)
		b = append(b, byte(n>>16), byte(n>>8), byte(n), typ, flags, byte(stream>>24), byte(stream>>16), byte(stream>>8), byte(stream))
		return append(b, payload...)
	}
	b := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	b = frame(b, 0x4, 0, 0, 0, 4, 0, 0, 0, 0)                 // SETTINGS: INITIAL_WINDOW_SIZE 0
	b = frame(b, 0x4, 0x1, 0)                                 // SETTINGS ack
	b = frame(b, 0x1, 0x5, 1, 0x82, 0x87, 0x84, 0x41, 1, 'x') // HEADERS GET https://x/, END_HEADERS|END_STREAM
	_, err := c.Write(b)
	return err
}

// Anonymous connections that each keep an HTTP/2 stream open by giving it
// no flow-control window, from enough /24s to fill the anonymous pool,
// kept browsers out (round-8 #209 follow-up). Now a browser gets in at
// once, by the room the most crowded network makes, and the held
// connections are closed after the write stall limit. A node's connection
// is not.
func TestSlotsZeroWindowHold(t *testing.T) {
	lim := connLimits{nodeTotal: 64, nodePerClient: 8, anonTotal: 64, anonPerClient: 2}.limits()
	// (Longer than the 64 handshakes below take on a slow machine: the first
	// of these connections is closed that long after it asked.)
	lim.WriteStall = 2 * time.Second
	s := newSlotsServer(t, lim)
	var held []*tls.Conn
	for n := range 8 { // 8 per /24: 8 /24s fill the pool
		for h := 1; h <= 4; h++ {
			for range 2 {
				c, err := s.dialProto(fmt.Sprintf("198.51.%d.%d", 100+n, h), false, "h2")
				if err != nil {
					t.Fatal(err)
				}
				if err := zeroWindowGET(c); err != nil {
					t.Fatal(err)
				}
				held = append(held, c)
			}
		}
	}
	node, err := s.dialProto("203.0.113.9", true, "h2")
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	if err := zeroWindowGET(node); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); s.pools.Stats().Anonymous < 64; {
		if time.Now().After(deadline) {
			t.Fatalf("the hold: %+v", s.pools.Stats())
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	browser, err := s.visit("203.0.113.7", false)
	if err != nil {
		t.Fatalf("a browser with the anonymous pool held: %v", err)
	}
	browser.Close()
	if time.Since(start) >= lim.WriteStall {
		t.Fatal("the browser got in only once the held connections were closed")
	}
	closed := make(chan struct{}, len(held))
	for _, c := range held {
		go func() {
			c.SetReadDeadline(time.Now().Add(10 * lim.WriteStall))
			io.Copy(io.Discard, c)
			closed <- struct{}{}
		}()
	}
	for range held {
		<-closed
	}
	if st := s.pools.Stats(); st.Anonymous != 0 || st.Expired < uint64(len(held))-1 || st.Nodes != 1 {
		t.Fatalf("held connections not closed after the write stall limit: %+v", st)
	}
	node.SetReadDeadline(time.Now().Add(2 * lim.WriteStall))
	if _, err := io.Copy(io.Discard, node); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a node's connection was closed: %v", err)
	}
	closeConns(held)
}
