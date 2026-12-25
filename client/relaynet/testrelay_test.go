// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
)

// testRelay is a relay as far as a node can tell: registration over mutual
// TLS and the UDP side (Echo, Bind, Keepalive, BindCheck) with the rules of
// relay/engine, which client code can't import. With bindCheck off it
// behaves like a relay before v0.5.8: no capabilities, bindings by Bind.
type testRelay struct {
	t         testing.TB
	ln        net.Listener
	udp       *net.UDPConn
	bindCheck bool                                // answers the bind-check capability
	compact   bool                                // ... and the compact-deliver one
	expires   func() time.Time                    // RelayRegistered.Expires (default: an hour from now)
	hangUp    bool                                // close every connection right after registering it
	mute      atomic.Bool                         // take no datagram, and answer none
	onUDP     func(typ byte, from netip.AddrPort) // every authenticated or echo datagram

	mu       sync.Mutex
	regs     []api.RelayRegister // registrations, in order
	streamed int                 // frames that came on the stream after them
	cur      net.Conn
	session  [relayproto.SessionLen]byte
	key      []byte
	rx       relayproto.Replay
	tx       uint64
	types    []byte // types of the datagrams handled, in order
	bound    netip.AddrPort
	pendAddr netip.AddrPort
	pendNon  [relayproto.NonceLen]byte
}

func startTestRelay(t testing.TB, ca *testCA, bindCheck bool) *testRelay {
	leaf := ca.leaf(t, "r.relay.test")
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*leaf},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &testRelay{t: t, ln: ln, udp: uc, bindCheck: bindCheck}
	t.Cleanup(func() { ln.Close(); uc.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	go f.serveUDP()
	return f
}

// info is the relay as a map would list it.
func (f *testRelay) info(name string) api.Relay {
	return api.Relay{Name: name, Identity: "r.relay.test", Endpoints: []api.RelayEndpoint{
		{Transport: "tls", Host: "127.0.0.1", Port: uint16(f.ln.Addr().(*net.TCPAddr).Port)},
		{Transport: "udp", Host: "127.0.0.1", Port: f.udpAddr().Port()}}}
}

func (f *testRelay) udpAddr() netip.AddrPort { return f.udp.LocalAddr().(*net.UDPAddr).AddrPort() }

func (f *testRelay) serve(c net.Conn) {
	br := bufio.NewReader(c)
	msg, err := readStream(br)
	if err != nil {
		c.Close()
		return
	}
	var req api.RelayRegister
	json.Unmarshal(msg, &req)
	resp := api.RelayRegistered{Session: make([]byte, relayproto.SessionLen), Key: make([]byte, 32), Expires: time.Now().Add(time.Hour)}
	rand.Read(resp.Session)
	rand.Read(resp.Key)
	if f.expires != nil {
		resp.Expires = f.expires()
	}
	if f.bindCheck && slices.Contains(req.Caps, api.RelayCapBindCheck) {
		resp.Caps = []string{api.RelayCapBindCheck}
	}
	if f.bindCheck && f.compact && slices.Contains(req.Caps, api.RelayCapCompactDeliver) {
		resp.Caps = append(resp.Caps, api.RelayCapCompactDeliver)
	}
	f.mu.Lock()
	old := f.cur
	f.cur = c
	f.regs = append(f.regs, req)
	f.session, f.key = [relayproto.SessionLen]byte(resp.Session), resp.Key
	f.rx, f.tx, f.bound, f.pendAddr = relayproto.Replay{}, 0, netip.AddrPort{}, netip.AddrPort{}
	f.mu.Unlock()
	if old != nil {
		old.Close()
	}
	b, _ := json.Marshal(resp)
	b, _ = relayproto.AppendStream(nil, b)
	c.Write(b)
	if f.hangUp {
		c.Close()
		return
	}
	for {
		if _, err := readStream(br); err != nil {
			c.Close()
			return
		}
		f.mu.Lock()
		f.streamed++
		f.mu.Unlock()
	}
}

func (f *testRelay) serveUDP() {
	buf := make([]byte, 2048)
	for {
		n, from, err := f.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		b := buf[:n]
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if !relayproto.IsFrame(b) || f.mute.Load() {
			continue
		}
		typ := relayproto.Type(b)
		if typ == relayproto.TypeEcho {
			if tx, err := relayproto.ParseEcho(b); err == nil {
				f.note(typ, from)
				f.udp.WriteToUDPAddrPort(relayproto.EchoReply(tx, from), from)
			}
			continue
		}
		s, ctr, ok := relayproto.SessionOf(b)
		f.mu.Lock()
		if !ok || s != f.session || !relayproto.CheckMAC(f.key, b) || !f.rx.Accept(ctr) {
			f.mu.Unlock()
			continue
		}
		caps := f.bindCheck
		var ack []byte
		switch typ {
		case relayproto.TypeBind, relayproto.TypeKeepalive:
			if !caps {
				f.bound = from
			}
		case relayproto.TypeBindCheck:
			nonce, err := relayproto.ParseBindCheck(b)
			if err != nil || !caps {
				break
			}
			var flags byte
			if from == f.pendAddr && nonce == f.pendNon && nonce != ([relayproto.NonceLen]byte{}) {
				f.bound, flags = from, relayproto.BindConfirmed
			}
			f.pendAddr = from
			rand.Read(f.pendNon[:])
			f.tx++
			ack = relayproto.BindAck(f.key, f.tx, flags, f.pendNon, from)
		}
		f.mu.Unlock()
		f.note(typ, from)
		if ack != nil {
			f.udp.WriteToUDPAddrPort(ack, from)
		}
	}
}

func (f *testRelay) note(typ byte, from netip.AddrPort) {
	f.mu.Lock()
	f.types = append(f.types, typ)
	cb := f.onUDP
	f.mu.Unlock()
	if cb != nil {
		cb(typ, from)
	}
}

func (f *testRelay) registrations() []api.RelayRegister {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.regs)
}

// seen counts the datagrams of a type handled so far.
func (f *testRelay) seen(typ byte) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, t := range f.types {
		if t == typ {
			n++
		}
	}
	return n
}

func (f *testRelay) boundAt() netip.AddrPort {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bound
}

// tickets makes a bundle as a coordinator would (unsigned: testRelay
// doesn't check).
func tickets(relay string, issued, expires time.Time, dsts ...Key) *api.SignedTickets {
	tk := api.Tickets{SrcNode: "n1", SrcKey: make([]byte, 32), Issued: issued, Expires: expires, Relay: relay}
	for _, d := range dsts {
		tk.Dsts = append(tk.Dsts, d[:])
	}
	b, _ := json.Marshal(tk)
	sig := make([]byte, 8) // stands for the signature: differs per bundle
	rand.Read(sig)
	return &api.SignedTickets{Payload: b, Sig: sig}
}

// newTestManager is a Manager with its own UDP socket and a node
// certificate from ca.
func init() { listenOwn = dualStack }

// dualStack opens a UDP socket for IPv4 and IPv6 on a port that is free on
// both. macOS, asked for any port on [::], also gives one that somebody holds
// on 127.0.0.1, who then gets what is sent there; asked for 0.0.0.0 it doesn't.
func dualStack() (*net.UDPConn, error) {
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	return net.ListenUDP("udp", &net.UDPAddr{Port: port})
}

func newTestManager(t testing.TB, ca *testCA) *Manager {
	node := ca.leaf(t, "n1.core.test")
	m, err := New(Config{Cert: func() (*tls.Certificate, error) { return node, nil }, Roots: ca.pool,
		IsPeer: func(Key) bool { return true }, Deliver: func(Key, byte, []byte) {}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

// waitFor polls cond for up to five seconds.
func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (m *Manager) get(name string) *relay {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.relays[name]
}
