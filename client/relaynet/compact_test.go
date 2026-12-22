// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/udpio"
	"github.com/team-mirae/subspace/core/wireguard"
)

// wgData is a WireGuard transport message.
func wgData(ctr uint64) []byte {
	b := append([]byte{4, 0, 0, 0}, 0xa, 0xb, 0xc, 0xd)
	return append(binary.LittleEndian.AppendUint64(b, ctr), "sealed by the peer"...)
}

// keyN is the i-th of a set of distinct keys.
func keyN(i byte) (k Key) {
	k[0], k[31] = i, i
	return k
}

// got collects what a Manager delivers.
type got struct {
	mu sync.Mutex
	l  []delivered
}

type delivered struct {
	src Key
	ch  byte
	p   []byte
}

func (g *got) deliver(src Key, ch byte, p []byte) {
	g.mu.Lock()
	g.l = append(g.l, delivered{src, ch, bytes.Clone(p)})
	g.mu.Unlock()
}

func (g *got) take() []delivered {
	g.mu.Lock()
	defer g.mu.Unlock()
	l := g.l
	g.l = nil
	return l
}

// Compact Delivers over UDP are held to what full ones are: the session's
// MAC, a fresh counter, the relay's address, a current peer. A session that
// didn't agree on them drops them.
func TestCompactFramesChecked(t *testing.T) {
	peer, left := keyN(1), keyN(2)
	m, r, addr, key, _ := relayFrames(t, func(k Key) bool { return k == peer })
	var g got
	m.cfg.Deliver = g.deliver
	r.macs, r.senders = newMACers(key), []Key{left, peer}
	mac := relayproto.NewMACer(key)
	frame := func(m *relayproto.MACer, ctr uint64, place uint16, src Key) []byte {
		return relayproto.AppendCompact(nil, m, ctr, place, src, relayproto.ChannelWG, wgData(ctr))
	}

	m.HandleUDP(frame(relayproto.NewMACer(bytes.Repeat([]byte{8}, 32)), 1, 1, peer), addr)
	m.HandleUDP(frame(nil, 0, 1, peer), addr)
	m.HandleUDP(frame(mac, 1, 1, left), addr) // the place says one key, the MAC another
	m.HandleUDP(frame(mac, 1, 2, peer), addr)
	m.HandleUDP(frame(mac, 1, 1, peer), netip.MustParseAddrPort("192.0.2.9:41900"))
	m.HandleUDP([]byte{0x80}, addr)
	if l := g.take(); len(l) != 0 || r.rx.Last() != 0 {
		t.Fatalf("forged frames: delivered %v, counter %d", l, r.rx.Last())
	}

	f := frame(mac, 7, 1, peer)
	if !m.HandleUDP(f, addr) || !m.HandleUDP(f, netip.MustParseAddrPort("[::ffff:192.0.2.1]:41900")) {
		t.Fatal("not taken for a relay's frame")
	}
	if l := g.take(); len(l) != 1 || l[0].src != peer || l[0].ch != relayproto.ChannelWG || !bytes.Equal(l[0].p, wgData(7)) {
		t.Fatalf("delivered %v, want the frame once", l)
	}
	if _, heard, _ := m.via("r", peer); heard.IsZero() {
		t.Fatal("the peer wasn't noted as heard through the relay")
	}
	// The counter is the session's, whatever the form.
	m.HandleUDP(relayproto.Deliver(key, 7, peer, relayproto.ChannelWG, []byte("x")), addr)
	m.HandleUDP(frame(mac, 6, 1, peer), addr)
	m.HandleUDP(relayproto.Deliver(key, 8, peer, relayproto.ChannelPQ, []byte("y")), addr)
	if l := g.take(); len(l) != 2 || !bytes.Equal(l[0].p, wgData(6)) || string(l[1].p) != "y" {
		t.Fatalf("delivered %v", l)
	}
	// In the bundle, but not in the newest map.
	m.HandleUDP(frame(mac, 9, 0, left), addr)
	if l := g.take(); len(l) != 0 {
		t.Fatalf("delivered from a node that is no peer: %v", l)
	}

	r.senders = nil
	m.HandleUDP(frame(mac, 10, 1, peer), addr)
	if l := g.take(); len(l) != 0 || r.rx.Last() != 9 {
		t.Fatalf("a session without the capability took %v", l)
	}
}

// The capability goes with a bundle whose destinations the node could read,
// and is in use only if the relay takes it.
func TestCompactNegotiated(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	tk := tickets("", now, now.Add(24*time.Hour), keyN(1), keyN(2))
	for _, c := range []struct {
		name   string
		relay  bool
		tk     *api.SignedTickets
		listed bool
		want   []Key
	}{
		{"both", true, tk, true, []Key{keyN(1), keyN(2)}},
		{"an older relay", false, tk, true, nil},
		{"tickets the node can't read", true, &api.SignedTickets{Payload: []byte("map-1")}, false, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := startTestRelay(t, ca, true)
			f.compact = c.relay
			m := newTestManager(t, ca)
			m.Update([]api.Relay{f.info("r")}, c.tk)
			r := m.get("r")
			waitFor(t, "the registration", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return !r.registered.IsZero() })
			if caps := f.registrations()[0].Caps; slices.Contains(caps, api.RelayCapCompactDeliver) != c.listed {
				t.Fatalf("listed %v", caps)
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			if !slices.Equal(r.senders, c.want) || (r.senders == nil) != (c.want == nil) {
				t.Fatalf("senders %v, want %v", r.senders, c.want)
			}
		})
	}
}

// tlsPair is a TLS connection as a registration has it, and its other end.
func tlsPair(t *testing.T, ca *testCA) (node, relay *tls.Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	node = tls.Client(c, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca.pool, ServerName: "r.relay.test"})
	relay = tls.Server(s, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*ca.leaf(t, "r.relay.test")}})
	go relay.Handshake()
	if err := node.Handshake(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	return node, relay
}

// While one registration replaces another both streams are read, and each
// one's compact Delivers name senders by the bundle it was made with. (They
// carry no MAC that would tell: the stream is what authenticates them.)
func TestCompactStreamKeepsItsBundle(t *testing.T) {
	ca := newTestCA(t)
	m := managerWith(t, "r")
	r := m.relays["r"]
	var g got
	m.cfg.Log = slog.New(slog.DiscardHandler)
	m.cfg.Deliver, m.cfg.IsPeer = g.deliver, func(Key) bool { return true }
	now := time.Now()
	older := readBundle(tickets("", now, now.Add(time.Hour), keyN(1), keyN(2)))
	newer := readBundle(tickets("", now, now.Add(time.Hour), keyN(2), keyN(3)))
	rr := api.RelayRegistered{Session: make([]byte, relayproto.SessionLen), Key: make([]byte, 32), Caps: []string{api.RelayCapCompactDeliver}}

	send := func(c *tls.Conn, place uint16, p string) {
		b, _ := relayproto.AppendStream(nil, relayproto.AppendCompact(nil, nil, 0, place, Key{}, relayproto.ChannelPQ, []byte(p)))
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	n1, r1 := tlsPair(t, ca)
	r.serve(n1, bufio.NewReader(n1), r.install(n1, rr, older), older.compactSenders(rr))
	n2, r2 := tlsPair(t, ca)
	r.serve(n2, bufio.NewReader(n2), r.install(n2, rr, newer), newer.compactSenders(rr))
	send(r1, 0, "older")
	send(r2, 0, "newer")
	var l []delivered
	waitFor(t, "both", func() bool { l = append(l, g.take()...); return len(l) >= 2 })
	for _, d := range l {
		if want := map[string]Key{"older": keyN(1), "newer": keyN(2)}[string(d.p)]; d.src != want {
			t.Errorf("%s stream, place 0: from %x, want %x", d.p, d.src[:2], want[:2])
		}
	}
}

// On the userspace datapath's socket a relay's compact Deliver becomes the
// WireGuard message the peer sent, from the peer's virtual address; other
// datagrams that start the same way reach neither a peer nor the device.
func TestCompactThroughSock(t *testing.T) {
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := wireguard.GeneratePrivateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := NewSock(uc, priv)
	defer s.Close()
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	peer := keyN(1)
	m := managerWith(t, "r")
	r := m.relays["r"]
	key := bytes.Repeat([]byte{7}, 32)
	r.udpAddr, r.key, r.macs, r.senders = relay.LocalAddr().(*net.UDPAddr).AddrPort(), key, newMACers(key), []Key{peer}
	paths := NewPaths(m, func(k Key) netip.AddrPort { return netip.AddrPort{} })
	paths.SetPeers(map[Key][]netip.AddrPort{peer: nil})
	m.cfg.IsPeer = paths.Has
	m.cfg.Deliver = func(src Key, _ byte, p []byte) { s.Deliver(src, p) }
	s.SetRelay(m, paths)

	to := uc.LocalAddr().(*net.UDPAddr).AddrPort()
	relay.WriteToUDPAddrPort([]byte{0x80, 0, 0, 0, 1, 'j', 'u', 'n', 'k'}, to)
	relay.WriteToUDPAddrPort(relayproto.AppendCompact(nil, relayproto.NewMACer(key), 1, 0, peer, relayproto.ChannelWG, wgData(1)), to)
	buf := make([]byte, 2048)
	n, from, err := s.ReadFromUDPAddrPort(buf)
	if err != nil || !bytes.Equal(buf[:n], wgData(1)) || from != paths.Virtual(peer, VirtualWGPort) {
		t.Fatalf("the device reads %x from %v (%v)", buf[:n], from, err)
	}
}

// A run of compact Delivers that the relay sent together, which one read of
// the socket brings joined where the system does that, reaches the device
// whole and in order: putting back the bytes that the form leaves out of one
// of them touches none of its neighbours. One in five carries the key
// exchange, whose frames go to it as they were sent.
func TestCompactDeliveriesArrivingTogether(t *testing.T) {
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := wireguard.GeneratePrivateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := NewSock(uc, priv)
	defer s.Close()
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	peer := keyN(1)
	m := managerWith(t, "r")
	r := m.relays["r"]
	key := bytes.Repeat([]byte{7}, 32)
	r.udpAddr, r.key, r.macs, r.senders = relay.LocalAddr().(*net.UDPAddr).AddrPort(), key, newMACers(key), []Key{peer}
	paths := NewPaths(m, func(k Key) netip.AddrPort { return netip.AddrPort{} })
	paths.SetPeers(map[Key][]netip.AddrPort{peer: nil})
	m.cfg.IsPeer = paths.Has
	exchanges := make(chan []byte, 256)
	m.cfg.Deliver = func(src Key, ch byte, p []byte) {
		if ch == relayproto.ChannelPQ {
			exchanges <- bytes.Clone(p)
			return
		}
		s.Deliver(src, p)
	}
	s.SetRelay(m, paths)

	to := uc.LocalAddr().(*net.UDPAddr).AddrPort()
	mac, w := relayproto.NewMACer(key), udpio.NewWriter(relay)
	buf := make([]byte, 2048)
	ctr := uint64(0)
	for round := range 20 {
		var ds []udpio.Datagram
		var data, pq [][]byte
		for i := range 60 {
			ctr++
			ch, p := relayproto.ChannelWG, append(wgData(ctr), bytes.Repeat([]byte{byte(ctr)}, 1000)...)
			if i%5 == 4 {
				ch, p = relayproto.ChannelPQ, append([]byte{'S', 'Q', 2}, bytes.Repeat([]byte{byte(ctr)}, 1000)...)
				pq = append(pq, p)
			} else {
				data = append(data, p)
			}
			ds = append(ds, udpio.Datagram{B: relayproto.AppendCompact(nil, mac, ctr, 0, peer, ch, p), Addr: to})
		}
		w.Send(ds)
		for i, want := range data {
			n, from, err := s.ReadFromUDPAddrPort(buf)
			if err != nil || !bytes.Equal(buf[:n], want) || from != paths.Virtual(peer, VirtualWGPort) {
				t.Fatalf("round %d, message %d: the device reads %d bytes from %v (%v), want %d", round, i, n, from, err, len(want))
			}
		}
		for i, want := range pq {
			select {
			case p := <-exchanges:
				if !bytes.Equal(p, want) {
					t.Fatalf("round %d, exchange frame %d: %d bytes that differ from the %d sent", round, i, len(p), len(want))
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("round %d: exchange frame %d did not arrive", round, i)
			}
		}
	}
}
