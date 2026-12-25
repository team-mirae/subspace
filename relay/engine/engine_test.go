// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/relay/state"
)

// ---- test CA: root → intermediate → node certificates ----

type testCA struct {
	root      *x509.Certificate
	interCert *x509.Certificate
	interKey  *ecdsa.PrivateKey
	pool      *x509.CertPool
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newCA(t testing.TB) *testCA {
	now := time.Now()
	rk := newKey(t)
	rt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	rd, err := x509.CreateCertificate(rand.Reader, rt, rt, &rk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rd)
	ik := newKey(t)
	it := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test intermediate"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	id, err := x509.CreateCertificate(rand.Reader, it, root, &ik.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := x509.ParseCertificate(id)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &testCA{root: root, interCert: inter, interKey: ik, pool: pool}
}

// issue mints a node certificate; subject nil means a node identity for
// nodeID (owned by owner-<nodeID>) in tranche t1, eku nil means
// client+server auth.
func (ca *testCA) issue(t testing.TB, nodeID string, subject *pkix.Name, eku []x509.ExtKeyUsage) tls.Certificate {
	fqdn := nodeID + ".test"
	sub := api.NodeIdentity{NodeID: nodeID, OwnerID: "owner-" + nodeID, TrancheID: "t1"}.Subject(fqdn)
	if subject != nil {
		sub = *subject
	}
	return ca.issueFor(t, fqdn, sub, eku)
}

func (ca *testCA) issueFor(t testing.TB, fqdn string, sub pkix.Name, eku []x509.ExtKeyUsage) tls.Certificate {
	k := newKey(t)
	if eku == nil {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: sub, DNSNames: []string{fqdn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(12 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: eku}
	d, err := x509.CreateCertificate(rand.Reader, tmpl, ca.interCert, &k.PublicKey, ca.interKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(d)
	return tls.Certificate{Certificate: [][]byte{d, ca.interCert.Raw}, PrivateKey: k, Leaf: leaf}
}

// ---- clock ----

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Set(t time.Time)     { c.mu.Lock(); c.t = t; c.mu.Unlock() }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// 14:00 in +09:00; the next day boundary is 15:00 UTC.
var t0 = time.Date(2026, 11, 20, 5, 0, 0, 0, time.UTC)

// ---- harness ----

type harness struct {
	t         testing.TB
	ca        *testCA
	clk       *clock
	ticketKey ed25519.PrivateKey
	r         *Relay
	udpAddr   netip.AddrPort
	tlsAddr   string
	saved     chan state.Usage
	lastSaved state.Usage
	relayName string
}

type hopt struct {
	cap   uint64
	usage state.Usage
	share float64 // per-node share of the cap (0: no per-node limit)
	rate  float64 // per-node egress rate (0: the default)
	log   *slog.Logger
}

func newHarness(t testing.TB, o hopt) *harness {
	ca := newCA(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	h := &harness{t: t, ca: ca, clk: &clock{t: t0}, ticketKey: priv, saved: make(chan state.Usage, 100)}
	relayCert := ca.issue(t, "relay-node", nil, nil)
	if o.share == 0 {
		o.share = 1
	}
	h.r = New(Options{Cert: &relayCert, Roots: ca.pool, Cap: o.cap, NodeShare: o.share, NodeRate: o.rate, DayOffset: 9 * time.Hour, Usage: o.usage, Log: o.log,
		Config: state.Config{TicketKey: pub, Enabled: true}, Now: h.clk.Now,
		SaveUsage: func(u state.Usage) error { h.saved <- u; return nil }})
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go h.r.ServeUDP(uc)
	go h.r.ServeTLS(tl)
	t.Cleanup(func() { uc.Close(); tl.Close() })
	h.udpAddr = uc.LocalAddr().(*net.UDPAddr).AddrPort()
	h.tlsAddr = tl.Addr().String()
	return h
}

type node struct {
	id      string
	key     [32]byte
	cert    tls.Certificate
	conn    *tls.Conn
	udp     *net.UDPConn
	session [relayproto.SessionLen]byte
	mac     []byte
	ctr     uint64 // last UDP counter sent
	rx      relayproto.Replay
}

// testKey is any session key, for frame lengths.
var testKey = make([]byte, 32)

// framed adds the stream framing.
func framed(b []byte) []byte {
	out, err := relayproto.AppendStream(nil, b)
	if err != nil {
		panic(err)
	}
	return out
}

// parseDeliver parses a UDP Deliver to n: MAC'd with n's session key,
// counter fresh.
func (n *node) parseDeliver(b []byte) ([32]byte, byte, []byte, error) {
	ctr, src, ch, p, err := relayproto.ParseDeliver(b, n.mac)
	if err == nil && !n.rx.Accept(ctr) {
		err = errors.New("replayed deliver")
	}
	return src, ch, p, err
}

func streamDeliver(b []byte) ([32]byte, byte, []byte, error) {
	_, src, ch, p, err := relayproto.ParseDeliver(b, nil)
	return src, ch, p, err
}

func (n *node) next() uint64 { n.ctr++; return n.ctr }

func (n *node) data(dst [32]byte, ch byte, payload []byte) []byte {
	return relayproto.Data(n.session, n.mac, n.next(), dst, ch, payload)
}

func (n *node) bindFrame() []byte { return relayproto.Bind(n.session, n.mac, n.next()) }
func (n *node) keepalive() []byte { return relayproto.Keepalive(n.session, n.mac, n.next()) }

func (h *harness) node(id string) *node {
	n := &node{id: id, cert: h.ca.issue(h.t, id, nil, nil)}
	rand.Read(n.key[:])
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { uc.Close() })
	n.udp = uc
	return n
}

func (h *harness) tickets(src string, srcKey [32]byte, expires time.Time, dsts ...[32]byte) api.SignedTickets {
	return signTickets(h.ticketKey, src, srcKey, expires, dsts...)
}

func signTickets(key ed25519.PrivateKey, src string, srcKey [32]byte, expires time.Time, dsts ...[32]byte) api.SignedTickets {
	tk := api.Tickets{SrcNode: src, SrcKey: srcKey[:], Issued: t0, Expires: expires}
	for _, d := range dsts {
		tk.Dsts = append(tk.Dsts, d[:])
	}
	b, _ := json.Marshal(tk)
	return api.SignedTickets{Payload: b, Sig: ed25519.Sign(key, b)}
}

// dial connects with cert and sends a registration listing caps.
func (h *harness) dial(cert tls.Certificate, st api.SignedTickets, caps ...string) (*tls.Conn, api.RelayRegistered, error) {
	c, err := tls.Dial("tcp", h.tlsAddr, &tls.Config{RootCAs: h.ca.pool, ServerName: "relay-node.test",
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		return nil, api.RelayRegistered{}, err
	}
	h.t.Cleanup(func() { c.Close() })
	b, _ := json.Marshal(api.RelayRegister{Tickets: st, Caps: caps})
	if _, err := c.Write(framed(b)); err != nil {
		return nil, api.RelayRegistered{}, err
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err := readFrame(c, maxRegisterFrame, nil)
	if err != nil {
		return nil, api.RelayRegistered{}, err
	}
	var resp api.RelayRegistered
	if err := json.Unmarshal(f, &resp); err != nil {
		return nil, resp, err
	}
	if resp.Error != "" {
		return c, resp, errors.New(resp.Error)
	}
	return c, resp, nil
}

func (h *harness) register(n *node, dsts ...[32]byte) {
	h.t.Helper()
	c, resp, err := h.dial(n.cert, h.tickets(n.id, n.key, t0.Add(48*time.Hour), dsts...))
	if err != nil {
		h.t.Fatalf("register %s: %v", n.id, err)
	}
	if len(resp.Session) != relayproto.SessionLen || len(resp.Key) != 32 || !resp.Expires.Equal(t0.Add(48*time.Hour)) {
		h.t.Fatalf("bad RelayRegistered %+v", resp)
	}
	n.conn, n.session, n.mac, n.ctr = c, [relayproto.SessionLen]byte(resp.Session), resp.Key, 0
	n.rx = relayproto.Replay{}
}

func (h *harness) sendUDP(n *node, b []byte) {
	if _, err := n.udp.WriteToUDPAddrPort(b, h.udpAddr); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) bind(n *node) {
	h.t.Helper()
	h.sendUDP(n, n.bindFrame())
	h.waitFor("udp binding of "+n.id, func(s *state.Status) bool {
		for _, g := range s.Registrations {
			if g.NodeID == n.id && g.UDP != "" {
				return true
			}
		}
		return false
	})
}

func (h *harness) waitFor(what string, cond func(*state.Status) bool) {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var s state.Status
		h.r.Snapshot(&s)
		if cond(&s) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	h.t.Fatalf("timed out waiting for %s", what)
}

func readUDP(t testing.TB, c *net.UDPConn) []byte {
	t.Helper()
	b := make([]byte, 2048)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := c.ReadFromUDPAddrPort(b)
	if err != nil {
		t.Fatalf("reading udp: %v", err)
	}
	return b[:n]
}

func noUDP(t testing.TB, c *net.UDPConn) {
	t.Helper()
	b := make([]byte, 2048)
	c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, err := c.ReadFromUDPAddrPort(b); err == nil {
		t.Fatalf("unexpected datagram type %#x", b[3:n][0])
	}
}

func readStream(t testing.TB, c *tls.Conn) []byte {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	f, err := readFrame(c, relayproto.MaxStreamFrame, nil)
	if err != nil {
		t.Fatalf("reading stream: %v", err)
	}
	return f
}

func expectStatus(t testing.TB, b, key []byte, code byte, dst [32]byte) time.Time {
	t.Helper()
	_, got, d, resume, err := relayproto.ParseStatus(b, key)
	if err != nil {
		t.Fatalf("want Status, got %x (%v)", b, err)
	}
	if got != code || d != dst {
		t.Fatalf("status code %d dst %x, want %d %x", got, d[:4], code, dst[:4])
	}
	return resume
}

func (h *harness) reg(n *node) *reg {
	h.r.mu.Lock()
	defer h.r.mu.Unlock()
	return h.r.byKey[n.key]
}

func (h *harness) egress() uint64 {
	var s state.Status
	h.r.Snapshot(&s)
	return s.EgressBytes
}

// ---- tests ----

func TestRegistration(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a := h.node("node-a")
	var other [32]byte
	other[0] = 9

	if _, _, err := h.dial(a.cert, h.tickets("node-a", a.key, t0.Add(time.Hour), other)); err != nil {
		t.Fatalf("valid registration refused: %v", err)
	}

	cases := []struct {
		name string
		cert tls.Certificate
		tk   api.SignedTickets
		want string // "" = connection fails without a reply
	}{
		{"foreign CA", newCA(t).issue(t, "node-a", nil, nil), h.tickets("node-a", a.key, t0.Add(time.Hour)), ""},
		{"server-auth only cert", h.ca.issue(t, "node-a", nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}),
			h.tickets("node-a", a.key, t0.Add(time.Hour)), ""},
		{"no node identity", h.ca.issue(t, "node-a", &pkix.Name{CommonName: "x"}, nil), h.tickets("node-a", a.key, t0.Add(time.Hour)), ""},
		{"tickets for another node", a.cert, h.tickets("node-b", a.key, t0.Add(time.Hour)), "tickets are for another node"},
		{"expired tickets", a.cert, h.tickets("node-a", a.key, t0), "tickets expired"},
		{"bad signature", a.cert, func() api.SignedTickets {
			_, k, _ := ed25519.GenerateKey(rand.Reader)
			return signTickets(k, "node-a", a.key, t0.Add(time.Hour))
		}(), "bad ticket signature"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, resp, err := h.dial(c.cert, c.tk)
			if err == nil {
				t.Fatalf("registration accepted: %+v", resp)
			}
			if c.want != "" && resp.Error != c.want {
				t.Fatalf("error %q (%v), want %q", resp.Error, err, c.want)
			}
			if c.want == "" && resp.Error != "" {
				t.Fatalf("got a reply %q, want the connection refused", resp.Error)
			}
		})
	}

	t.Run("denylisted", func(t *testing.T) {
		h.r.Apply(api.RelaySyncResponse{TicketKey: h.ticketKey.Public().(ed25519.PublicKey), Denylist: [][]byte{a.key[:]}, Enabled: true})
		if _, resp, _ := h.dial(a.cert, h.tickets("node-a", a.key, t0.Add(time.Hour))); resp.Error != "denied" {
			t.Fatalf("denylisted key: %q", resp.Error)
		}
	})
	t.Run("no ticket key", func(t *testing.T) {
		h2 := newHarness(t, hopt{cap: 1e9})
		h2.r.mu.Lock()
		h2.r.ticketKey = nil
		h2.r.mu.Unlock()
		if _, resp, _ := h2.dial(h2.ca.issue(t, "n", nil, nil), h2.tickets("n", a.key, t0.Add(time.Hour))); resp.Error == "" {
			t.Fatal("registration accepted without a ticket key")
		}
	})
}

func TestLargeTicketBundle(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a := h.node("node-a")
	dsts := make([][32]byte, 300) // ~19 KB registration, beyond MaxStreamFrame
	for i := range dsts {
		rand.Read(dsts[i][:])
	}
	h.register(a, dsts...)
}

func TestForwardUDPToUDP(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)
	for _, ch := range []byte{relayproto.ChannelWG, relayproto.ChannelPQ} {
		payload := []byte("ciphertext\x04" + string(rune('0'+ch)))
		h.sendUDP(a, a.data(b.key, ch, payload))
		got := readUDP(t, b.udp)
		src, gch, p, err := b.parseDeliver(got)
		if err != nil || src != a.key || gch != ch || !bytes.Equal(p, payload) {
			t.Fatalf("deliver: %v src=%x ch=%d p=%q", err, src[:4], gch, p)
		}
		noUDP(t, a.udp) // no per-frame OK
	}
	want := uint64(2 * len(relayproto.Deliver(testKey, 1, a.key, 1, []byte("ciphertext\x04x"))))
	if e := h.egress(); e != want {
		t.Fatalf("egress %d, want %d", e, want)
	}
	// And back, over B's UDP session to A's binding.
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, []byte("reply")))
	if src, _, p, err := a.parseDeliver(readUDP(t, a.udp)); err != nil || src != b.key || string(p) != "reply" {
		t.Fatalf("reply: %v %q", err, p)
	}
}

func TestForwardFallsBackToTLS(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)

	// B never bound UDP: delivery over its TLS stream.
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("over tls")))
	f := readStream(t, b.conn)
	if src, ch, p, err := streamDeliver(f); err != nil || src != a.key || ch != relayproto.ChannelWG || string(p) != "over tls" {
		t.Fatalf("stream deliver: %v %q", err, p)
	}
	if e := h.egress(); e != uint64(len(f)+2) {
		t.Fatalf("egress %d, want %d (frame + length prefix)", e, len(f)+2)
	}

	// B binds, then goes quiet for 60 s: the stale binding is not used.
	h.bind(b)
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("fresh")))
	if _, _, p, _ := b.parseDeliver(readUDP(t, b.udp)); string(p) != "fresh" {
		t.Fatalf("fresh binding not used: %q", p)
	}
	h.clk.Add(BindFresh)
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("stale")))
	if _, _, p, _ := streamDeliver(readStream(t, b.conn)); string(p) != "stale" {
		t.Fatalf("stale binding: want TLS delivery, got %q", p)
	}
	noUDP(t, b.udp)

	// Data sent over the TLS stream (no session, no MAC) to a UDP-bound peer.
	h.sendUDP(a, a.keepalive())
	h.clk.Add(time.Second)
	h.sendUDP(b, b.keepalive())
	h.waitFor("keepalive", func(s *state.Status) bool {
		for _, g := range s.Registrations {
			if g.NodeID == "node-b" && g.LastSeen.Equal(h.clk.Now()) {
				return true
			}
		}
		return false
	})
	b.conn.Write(framed(relayproto.Data([16]byte{}, nil, 0, a.key, relayproto.ChannelPQ, []byte("pq"))))
	if src, ch, p, _ := a.parseDeliver(readUDP(t, a.udp)); src != b.key || ch != relayproto.ChannelPQ || string(p) != "pq" {
		t.Fatalf("stream→udp: %q", p)
	}
}

func TestDeniedAndNotRegistered(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b, c := h.node("node-a"), h.node("node-b"), h.node("node-c")
	var ghost [32]byte
	ghost[0] = 7
	h.register(a, b.key, ghost) // a may send to b and ghost, not c
	h.register(b, a.key)
	h.register(c, a.key)
	h.bind(a)

	h.sendUDP(a, a.data(c.key, relayproto.ChannelWG, []byte("x")))
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusDenied, c.key)

	h.sendUDP(a, a.data(ghost, relayproto.ChannelWG, []byte("x")))
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusNotRegistered, ghost)

	// Over the TLS stream the status comes back on the stream.
	a.conn.Write(framed(relayproto.Data([16]byte{}, nil, 0, c.key, relayproto.ChannelWG, []byte("x"))))
	expectStatus(t, readStream(t, a.conn), nil, relayproto.StatusDenied, c.key)

	// Disabled relay: data denied, echo still answered.
	h.r.Apply(api.RelaySyncResponse{TicketKey: h.ticketKey.Public().(ed25519.PublicKey), Enabled: false})
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("x")))
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusDenied, b.key)
	h.sendUDP(a, relayproto.Echo([12]byte{1}))
	if _, obs, err := relayproto.ParseEchoReply(readUDP(t, a.udp)); err != nil || obs != a.udp.LocalAddr().(*net.UDPAddr).AddrPort() {
		t.Fatalf("echo while disabled: %v %v", obs, err)
	}

	// Denylisted dst.
	h.r.Apply(api.RelaySyncResponse{TicketKey: h.ticketKey.Public().(ed25519.PublicKey), Enabled: true, Denylist: [][]byte{ghost[:]}})
	h.sendUDP(a, a.data(ghost, relayproto.ChannelWG, []byte("x")))
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusDenied, ghost)
	if h.egress() != 0 {
		t.Fatal("refused frames counted as egress")
	}
}

func TestEcho(t *testing.T) {
	h := newHarness(t, hopt{cap: 0})
	n := h.node("anyone")
	txid := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	req := relayproto.Echo(txid)
	h.sendUDP(n, req)
	reply := readUDP(t, n.udp)
	got, obs, err := relayproto.ParseEchoReply(reply)
	if err != nil || got != txid || obs != n.udp.LocalAddr().(*net.UDPAddr).AddrPort() {
		t.Fatalf("echo reply %v %v %v", got, obs, err)
	}
	// No amplification towards a spoofed source, even for an IPv6 answer.
	if v6 := relayproto.EchoReply(txid, netip.MustParseAddrPort("[2001:db8::1]:1")); len(reply) > len(req) || len(v6) > len(req) {
		t.Fatalf("echo reply %d/%d bytes for a %d-byte request", len(reply), len(v6), len(req))
	}
	h.sendUDP(n, req[:len(req)-1]) // unpadded: ignored
	noUDP(t, n.udp)
	if h.egress() != 0 {
		t.Fatal("echo counted as egress")
	}
	// Per source address, echoes are rate limited (the clock stands
	// still, so only the burst is answered).
	for range echoBurst + 5 {
		h.sendUDP(n, req)
	}
	answered := 0
	buf := make([]byte, 2048)
	for {
		n.udp.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, _, err := n.udp.ReadFromUDPAddrPort(buf); err != nil {
			break
		}
		answered++
	}
	if answered != echoBurst-1 { // one went to the first echo
		t.Fatalf("answered %d echoes, want %d", answered, echoBurst-1)
	}
}

func TestBadSession(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(b)

	// Frames that fail authentication draw no answer at all (finding #17):
	// a spoofed source gets nothing back.
	wrong := bytes.Repeat([]byte{1}, 32)
	h.sendUDP(a, relayproto.Data(a.session, wrong, a.next(), b.key, relayproto.ChannelWG, []byte("x")))
	h.sendUDP(a, relayproto.Bind(a.session, wrong, a.next()))
	h.sendUDP(a, relayproto.Keepalive([16]byte{9}, a.mac, a.next()))
	h.sendUDP(a, []byte{'S', 'R', 2, relayproto.TypeData, 0}) // 5-byte junk
	h.sendUDP(a, relayproto.Data(a.session, a.mac, a.next(), b.key, relayproto.ChannelWG, []byte("x"))[:60])
	noUDP(t, a.udp)
	noUDP(t, b.udp)

	// Re-registration: the newest wins, the old connection and session die.
	old := *a
	h.register(a, b.key)
	old.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := readFrame(old.conn, relayproto.MaxStreamFrame, nil); err == nil {
		t.Fatal("superseded connection still open")
	}
	h.sendUDP(a, old.data(b.key, relayproto.ChannelWG, []byte("x")))
	noUDP(t, a.udp)
	noUDP(t, b.udp)
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("new")))
	if _, _, p, _ := b.parseDeliver(readUDP(t, b.udp)); string(p) != "new" {
		t.Fatalf("new session: %q", p)
	}
}

// A captured UDP frame can't be replayed, from the same or another
// address; reordered frames within the window still pass (finding #17).
func TestReplayRejected(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)

	f1 := a.data(b.key, relayproto.ChannelWG, []byte("one"))
	f2 := a.data(b.key, relayproto.ChannelWG, []byte("two"))
	h.sendUDP(a, f2) // reordered: 2 before 1
	h.sendUDP(a, f1)
	got := map[string]bool{}
	for range 2 {
		_, _, p, _ := b.parseDeliver(readUDP(t, b.udp))
		got[string(p)] = true
	}
	if !got["one"] || !got["two"] {
		t.Fatalf("reordered frames: %v", got)
	}
	egress := h.egress()
	h.sendUDP(a, f1)
	h.sendUDP(a, f2)
	eve := h.node("eve")
	h.sendUDP(eve, f1)
	noUDP(t, b.udp)
	noUDP(t, eve.udp)
	noUDP(t, a.udp)
	if h.egress() != egress {
		t.Fatal("replayed frames counted against the cap")
	}

	// A captured Bind replayed from eve's address doesn't move a's
	// binding (it would redirect a's deliveries to eve).
	bind := a.bindFrame()
	h.sendUDP(a, bind)
	h.sendUDP(eve, bind)
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, []byte("to a")))
	if _, _, p, _ := a.parseDeliver(readUDP(t, a.udp)); string(p) != "to a" {
		t.Fatalf("delivery after replayed bind: %q", p)
	}
	noUDP(t, eve.udp)

	// An older (but unseen) Keepalive from another address doesn't take
	// the binding back either.
	stale := relayproto.Keepalive(a.session, a.mac, 1000)
	h.sendUDP(a, relayproto.Keepalive(a.session, a.mac, 1001))
	time.Sleep(20 * time.Millisecond)
	h.sendUDP(eve, stale)
	a.ctr = 1001
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, []byte("still a")))
	if _, _, p, _ := a.parseDeliver(readUDP(t, a.udp)); string(p) != "still a" {
		t.Fatalf("delivery after stale keepalive: %q", p)
	}
	noUDP(t, eve.udp)
}

// One node can use only its share of the daily cap; the others keep
// theirs (finding #17).
func TestNodeShare(t *testing.T) {
	payload := []byte("0123456789")
	frame := len(relayproto.Deliver(testKey, 1, [32]byte{}, 1, payload))
	h := newHarness(t, hopt{cap: uint64(8 * frame), share: 0.25}) // 2 frames per node
	a, b, c := h.node("node-a"), h.node("node-b"), h.node("node-c")
	h.register(a, b.key)
	h.register(b, a.key)
	h.register(c, a.key)
	for _, n := range []*node{a, b, c} {
		h.bind(n)
	}
	for range 2 {
		h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, payload))
		readUDP(t, b.udp)
	}
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, payload))
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusLimitReached, b.key)
	noUDP(t, b.udp)
	// b and c still have theirs.
	for _, n := range []*node{b, c} {
		h.sendUDP(n, n.data(a.key, relayproto.ChannelWG, payload))
		readUDP(t, a.udp)
	}
	if e := h.egress(); e != uint64(4*frame) {
		t.Fatalf("egress %d, want %d", e, 4*frame)
	}
	// A new day resets the shares.
	h.clk.Set(time.Date(2026, 11, 20, 15, 0, 0, 0, time.UTC))
	h.sendUDP(b, b.keepalive())
	h.waitFor("keepalive", func(s *state.Status) bool {
		for _, g := range s.Registrations {
			if g.NodeID == "node-b" && g.LastSeen.Equal(h.clk.Now()) {
				return true
			}
		}
		return false
	})
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, payload))
	readUDP(t, b.udp)
}

// The log says when the nodes of one owner come near their share of the cap:
// once, although nine tenths of the cap itself are left.
func TestNodeShareWarnsBefore(t *testing.T) {
	payload := make([]byte, 1000)
	frame := len(relayproto.Deliver(testKey, 1, [32]byte{}, 1, payload))
	var warned warnings
	h := newHarness(t, hopt{cap: uint64(100 * frame), share: 0.1, log: slog.New(slog.NewTextHandler(&warned, nil))}) // 10 frames
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)
	for i := range 12 {
		h.r.forward(h.reg(a), relayproto.DataFrame{Dst: b.key, Channel: relayproto.ChannelWG, Payload: payload}, nil)
		if got, want := warned.Load(), int32(min(1, (i+1)/8)); got != want {
			t.Fatalf("%d warnings after %d of 10 frames, want %d", got, i+1, want)
		}
	}
}

// warnings counts the lines of a log that tell of a share nearly used up.
type warnings struct{ atomic.Int32 }

func (w *warnings) Write(b []byte) (int, error) {
	w.Add(int32(strings.Count(string(b), "80% of their share")))
	return len(b), nil
}

// One node's egress rate is limited; beyond it frames are dropped
// silently (finding #17). The test clock stands still, so only the burst
// passes.
func TestNodeRate(t *testing.T) {
	payload := make([]byte, 1000)
	h := newHarness(t, hopt{cap: 1e9, rate: 1}) // burst = nodeBurst
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)
	frame := len(relayproto.Deliver(testKey, 1, [32]byte{}, 1, payload))
	n := nodeBurst / frame
	for range n + 5 {
		if code, _ := h.r.forward(h.reg(a), relayproto.DataFrame{Dst: b.key, Channel: relayproto.ChannelWG, Payload: payload}, nil); code != 0 {
			t.Fatalf("status %d", code)
		}
	}
	if e := h.egress(); e != uint64(n*frame) {
		t.Fatalf("egress %d, want the burst %d", e, n*frame)
	}
}

func TestDenylistDropsLiveRegistration(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.r.Apply(api.RelaySyncResponse{TicketKey: h.ticketKey.Public().(ed25519.PublicKey), Enabled: true, Denylist: [][]byte{a.key[:]}})
	a.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := readFrame(a.conn, relayproto.MaxStreamFrame, nil); err == nil {
		t.Fatal("denylisted node's connection still open")
	}
	var s state.Status
	h.r.Snapshot(&s)
	if len(s.Registrations) != 1 || s.Registrations[0].NodeID != "node-b" {
		t.Fatalf("registrations after denylist: %+v", s.Registrations)
	}
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("x")))
	noUDP(t, a.udp) // the session is gone: silence
}

func TestTicketExpiry(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)
	h.clk.Set(t0.Add(48 * time.Hour)) // tickets expire
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("x")))
	noUDP(t, a.udp) // expired session: silence
	noUDP(t, b.udp)
	h.r.Sweep()
	var s state.Status
	h.r.Snapshot(&s)
	if len(s.Registrations) != 0 {
		t.Fatalf("expired registrations kept: %+v", s.Registrations)
	}
}

func TestCap(t *testing.T) {
	payload := []byte("0123456789")
	frame := len(relayproto.Deliver(testKey, 1, [32]byte{}, 1, payload))
	h := newHarness(t, hopt{cap: uint64(3 * frame)})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)
	send := func() { h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, payload)) }
	for range 3 {
		send()
		readUDP(t, b.udp)
	}
	if e := h.egress(); e != uint64(3*frame) {
		t.Fatalf("egress %d, want exactly the cap %d", e, 3*frame)
	}
	send()
	resume := expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusLimitReached, b.key)
	if want := time.Date(2026, 11, 20, 15, 0, 0, 0, time.UTC); !resume.Equal(want) {
		t.Fatalf("resume_at %v, want %v (00:00 +09:00)", resume.UTC(), want)
	}
	noUDP(t, b.udp)
	var s state.Status
	h.r.Snapshot(&s)
	if s.CapReachedTotal != 1 || s.Day != "2026-11-20" {
		t.Fatalf("status %+v", s)
	}

	// One second before the boundary: still refused. At 15:00 UTC: reset.
	h.clk.Set(time.Date(2026, 11, 20, 14, 59, 59, 0, time.UTC))
	send()
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusLimitReached, b.key)
	h.clk.Set(time.Date(2026, 11, 20, 15, 0, 0, 0, time.UTC))
	// b's binding went stale over the jump; refresh it so delivery is UDP
	h.sendUDP(b, b.keepalive())
	h.waitFor("keepalive", func(s *state.Status) bool {
		for _, g := range s.Registrations {
			if g.NodeID == "node-b" && g.LastSeen.Equal(h.clk.Now()) {
				return true
			}
		}
		return false
	})
	send()
	readUDP(t, b.udp)
	h.r.Snapshot(&s)
	if s.Day != "2026-11-21" || s.EgressBytes != uint64(frame) || s.CapReachedTotal != 2 {
		t.Fatalf("after reset: day %s egress %d reached %d", s.Day, s.EgressBytes, s.CapReachedTotal)
	}
}

func TestCapZeroRefusesEverything(t *testing.T) {
	h := newHarness(t, hopt{cap: 0})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, []byte("x")))
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusLimitReached, b.key)
	h.clk.Add(statusEvery) // a burst is answered once, whatever it came over
	a.conn.Write(framed(relayproto.Data([16]byte{}, nil, 0, b.key, relayproto.ChannelWG, []byte("x"))))
	expectStatus(t, readStream(t, a.conn), nil, relayproto.StatusLimitReached, b.key)
	if h.egress() != 0 {
		t.Fatal("egress with cap 0")
	}
}

func TestUsagePersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("payload")
	frame := uint64(len(relayproto.Deliver(testKey, 1, [32]byte{}, 1, payload)))
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, payload))
	readUDP(t, b.udp)
	if err := h.r.Flush(); err != nil {
		t.Fatal(err)
	}
	u := <-h.saved
	if u.Day != "2026-11-20" || u.Bytes != frame {
		t.Fatalf("saved %+v", u)
	}
	if err := state.Save(dir, state.UsageFile, u); err != nil {
		t.Fatal(err)
	}
	// Nothing changed: no second write.
	h.r.Flush()
	select {
	case u := <-h.saved:
		t.Fatalf("unchanged counter saved again: %+v", u)
	default:
	}

	var loaded state.Usage
	if err := state.Load(dir, state.UsageFile, &loaded); err != nil {
		t.Fatal(err)
	}
	h2 := newHarness(t, hopt{cap: 1e9, usage: loaded})
	if e := h2.egress(); e != frame {
		t.Fatalf("restarted egress %d, want %d", e, frame)
	}
	// Restart on the next day: the persisted counter is from yesterday.
	clk := &clock{t: time.Date(2026, 11, 20, 15, 0, 1, 0, time.UTC)}
	r3 := New(Options{Cap: 1e9, DayOffset: 9 * time.Hour, Usage: loaded, Now: clk.Now})
	var s state.Status
	r3.Snapshot(&s)
	if s.Day != "2026-11-21" || s.EgressBytes != 0 {
		t.Fatalf("next-day restart: %s %d", s.Day, s.EgressBytes)
	}
}

func TestSyncRequestAndApply(t *testing.T) {
	h := newHarness(t, hopt{cap: 5e8})
	a := h.node("node-a")
	h.register(a)
	req := h.r.SyncRequest("v1")
	if req.Day != "2026-11-20" || req.CapBytes != 5e8 || req.Registrations != 1 || req.Version != "v1" {
		t.Fatalf("sync request %+v", req)
	}
	pub := h.ticketKey.Public().(ed25519.PublicKey)
	if _, changed := h.r.Apply(api.RelaySyncResponse{TicketKey: pub, Enabled: true}); changed {
		t.Fatal("identical config reported as changed")
	}
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	cfg, changed := h.r.Apply(api.RelaySyncResponse{TicketKey: pub2, Enabled: true})
	if !changed || !bytes.Equal(cfg.TicketKey, pub2) || !cfg.TicketKeySince.Equal(t0) {
		t.Fatalf("new ticket key: %+v changed=%v", cfg, changed)
	}
}

func TestParse(t *testing.T) {
	for s, want := range map[string]uint64{"1GB": 1e9, "500MB": 5e8, "0": 0, "10GB": 1e10, "1.5GB": 15e8, "123": 123, "2 kb": 2000} {
		if got, err := ParseCap(s); err != nil || got != want {
			t.Errorf("ParseCap(%q) = %d, %v; want %d", s, got, err, want)
		}
	}
	for _, s := range []string{"", "GB", "-1GB", "1XB", "abc"} {
		if _, err := ParseCap(s); err == nil {
			t.Errorf("ParseCap(%q) accepted", s)
		}
	}
	for s, want := range map[string]time.Duration{"+09:00": 9 * time.Hour, "-05:30": -(5*time.Hour + 30*time.Minute), "Z": 0, "+0000": 0, "+05": 5 * time.Hour} {
		if got, err := ParseOffset(s); err != nil || got != want {
			t.Errorf("ParseOffset(%q) = %v, %v; want %v", s, got, err, want)
		}
	}
	for _, s := range []string{"", "09:00", "+9:00", "+25:00", "+09:60", "Asia/Seoul"} {
		if _, err := ParseOffset(s); err == nil {
			t.Errorf("ParseOffset(%q) accepted", s)
		}
	}
}
