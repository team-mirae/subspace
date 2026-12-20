// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
)

// testCA issues leaf certificates for a fake relay and a node.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t testing.TB) *testCA {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: key, pool: pool}
}

func (ca *testCA) leaf(t testing.TB, name string) *tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// fakeRelay accepts registrations like relay/engine: the newest
// registration wins and the previous connection is closed.
type fakeRelay struct {
	ln    net.Listener
	cert  *tls.Certificate
	stall chan struct{} // non-nil: registrations are answered, then nothing is read until it closes
	mu    sync.Mutex
	cur   net.Conn
	regs  []string // ticket payloads, in order
}

func startFakeRelay(t *testing.T, ca *testCA) *fakeRelay {
	leaf := ca.leaf(t, "r.relay.test")
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*leaf},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRelay{ln: ln, cert: leaf}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeRelay) serve(c net.Conn) {
	br := bufio.NewReader(c)
	msg, err := readStream(br)
	if err != nil {
		c.Close()
		return
	}
	var req api.RelayRegister
	json.Unmarshal(msg, &req)
	f.mu.Lock()
	old, stall := f.cur, f.stall
	f.cur = c
	f.regs = append(f.regs, string(req.Tickets.Payload))
	f.mu.Unlock()
	if old != nil {
		old.Close()
	}
	b, _ := json.Marshal(api.RelayRegistered{Session: make([]byte, relayproto.SessionLen), Key: make([]byte, 32),
		Expires: time.Now().Add(time.Hour)})
	b, _ = relayproto.AppendStream(nil, b)
	c.Write(b)
	if stall != nil {
		<-stall
		c.Close()
		return
	}
	for {
		if _, err := readStream(br); err != nil {
			c.Close()
			return
		}
	}
}

func (f *fakeRelay) registrations() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.regs...)
}

// New tickets (every map update) must not take the relay out of service:
// they are registered over a new connection before the old one goes.
func TestNewTicketsKeepRelayUsable(t *testing.T) {
	ca := newTestCA(t)
	fr := startFakeRelay(t, ca)
	node := ca.leaf(t, "n1.core.test")
	m, err := New(Config{Cert: func() (*tls.Certificate, error) { return node, nil }, Roots: ca.pool})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	port := uint16(fr.ln.Addr().(*net.TCPAddr).Port)
	relays := []api.Relay{{Name: "r", Identity: "r.relay.test", Endpoints: []api.RelayEndpoint{{Transport: "tls", Host: "127.0.0.1", Port: port}}}}
	var dst Key
	m.Update(relays, &api.SignedTickets{Payload: []byte("map-1")})
	deadline := time.Now().Add(5 * time.Second)
	for len(m.Usable(dst)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("relay never registered")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i := 2; i <= 6; i++ {
		want := "map-" + string(rune('0'+i))
		m.Update(relays, &api.SignedTickets{Payload: []byte(want)})
		for {
			if len(m.Usable(dst)) == 0 {
				t.Fatalf("relay unusable while registering %s", want)
			}
			regs := fr.registrations()
			if regs[len(regs)-1] == want {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s never registered: %v", want, regs)
			}
			time.Sleep(time.Millisecond)
		}
	}
	// The relay settles on the newest registration; the node keeps it.
	time.Sleep(50 * time.Millisecond)
	if len(m.Usable(dst)) == 0 {
		t.Fatal("relay unusable after the updates")
	}
	if st := m.States(); len(st) != 1 || !st[0].Registered || st[0].Error != "" {
		t.Fatalf("state %+v", st)
	}
}

// A relay whose certificate the map lists as revoked is refused.
func TestRevokedRelayRefused(t *testing.T) {
	ca := newTestCA(t)
	fr := startFakeRelay(t, ca)
	node := ca.leaf(t, "n1.core.test")
	var revoked api.RevokedSet
	m, err := New(Config{Cert: func() (*tls.Certificate, error) { return node, nil }, Roots: ca.pool,
		Revoked: func() api.RevokedSet { return revoked }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	relayCert, _ := x509.ParseCertificate(fr.cert.Certificate[0])
	revoked = api.NewRevokedSet([]string{relayCert.SerialNumber.Text(16)})
	port := uint16(fr.ln.Addr().(*net.TCPAddr).Port)
	relays := []api.Relay{{Name: "r", Identity: "r.relay.test", Endpoints: []api.RelayEndpoint{{Transport: "tls", Host: "127.0.0.1", Port: port}}}}
	m.Update(relays, &api.SignedTickets{Payload: []byte("map-1")})
	time.Sleep(500 * time.Millisecond)
	var dst Key
	if len(m.Usable(dst)) != 0 || len(fr.registrations()) != 0 {
		t.Fatal("registered with a revoked relay")
	}
	if st := m.States(); len(st) != 1 || st[0].Error == "" {
		t.Fatalf("no error reported: %+v", st)
	}
}

// A relay that registers the node and then stops reading its stream must
// not block Send (it runs on the datapath's goroutines), and once a write
// times out the registration goes: the relay isn't usable until it has
// registered again, and comes last for a while after that (finding #35).
func TestStalledRelayNeverBlocksSend(t *testing.T) {
	old := writeTimeout
	writeTimeout = time.Second
	defer func() { writeTimeout = old }()
	ca := newTestCA(t)
	fr := startFakeRelay(t, ca)
	stall := make(chan struct{})
	defer close(stall)
	fr.mu.Lock()
	fr.stall = stall
	fr.mu.Unlock()
	node := ca.leaf(t, "n1.core.test")
	m, err := New(Config{Cert: func() (*tls.Certificate, error) { return node, nil }, Roots: ca.pool})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	port := uint16(fr.ln.Addr().(*net.TCPAddr).Port)
	m.Update([]api.Relay{{Name: "r", Identity: "r.relay.test", Endpoints: []api.RelayEndpoint{{Transport: "tls", Host: "127.0.0.1", Port: port}}}},
		&api.SignedTickets{Payload: []byte("map-1")})
	var dst Key
	deadline := time.Now().Add(5 * time.Second)
	for len(m.Usable(dst)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("relay never registered")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Send until the socket buffers and the queue are full and the write
	// times out. No call may wait for the relay.
	payload := make([]byte, relayproto.MaxPayload)
	var slowest time.Duration
	var dropped bool
	deadline = time.Now().Add(30 * time.Second)
	for len(m.Usable(dst)) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("a relay that stopped reading stayed usable")
		}
		t0 := time.Now()
		err := m.Send("r", dst, relayproto.ChannelWG, payload)
		slowest = max(slowest, time.Since(t0))
		if err == errQueueFull {
			dropped = true
			time.Sleep(time.Millisecond)
		}
	}
	if slowest > writeTimeout/2 {
		t.Fatalf("a Send took %v: it waited for the relay", slowest)
	}
	if !dropped {
		t.Fatal("no frame was dropped although the relay read nothing")
	}
	if err := m.Send("r", dst, relayproto.ChannelWG, payload); err != ErrNoRelay {
		t.Fatalf("send after the write failed: %v, want ErrNoRelay", err)
	}
	m.mu.Lock()
	r := m.relays["r"]
	m.mu.Unlock()
	r.mu.Lock()
	conn, stalled := r.conn, time.Until(r.stalledUntil)
	r.mu.Unlock()
	if conn != nil || stalled <= 0 || stalled > stallHold {
		t.Fatalf("after the write failed: conn %v, stalled for %v", conn != nil, stalled)
	}
}

// Frames read into one buffer come out whole and in order, each only until
// the next read; a frame larger than the buffer gets one of its own.
func TestReadStreamIntoReusesBuffer(t *testing.T) {
	var wire []byte
	frames := [][]byte{bytes.Repeat([]byte{1}, 100), bytes.Repeat([]byte{2}, 50), bytes.Repeat([]byte{3}, 300)}
	for _, f := range frames {
		wire, _ = relayproto.AppendStream(wire, f)
	}
	br := bufio.NewReader(bytes.NewReader(wire))
	buf := make([]byte, 200)
	for i, want := range frames {
		f, err := readStreamInto(br, buf)
		if err != nil || !bytes.Equal(f, want) {
			t.Fatalf("frame %d: %v", i, err)
		}
		if reused := &f[0] == &buf[0]; reused != (len(want) <= len(buf)) {
			t.Fatalf("frame %d of %d bytes: buffer reused %v", i, len(want), reused)
		}
	}
	if _, err := readStreamInto(br, buf); err == nil {
		t.Fatal("read past the end")
	}
}
