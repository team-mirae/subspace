// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/filter"
	"github.com/team-mirae/subspace/client/wgdev"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/udpio"
	"github.com/team-mirae/subspace/core/wireguard"
)

func ip4Packet(src, dst netip.Addr, proto byte, l4 []byte) []byte {
	p := make([]byte, 20+len(l4))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[9] = proto
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	copy(p[20:], l4)
	return p
}

func tcpPacket(src, dst netip.Addr, sport, dport uint16, flags byte) []byte {
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:], sport)
	binary.BigEndian.PutUint16(l4[2:], dport)
	l4[12], l4[13] = 5<<4, flags
	return ip4Packet(src, dst, 6, l4)
}

func udpPacket(src, dst netip.Addr, sport, dport uint16) []byte {
	l4 := make([]byte, 8)
	binary.BigEndian.PutUint16(l4[0:], sport)
	binary.BigEndian.PutUint16(l4[2:], dport)
	return ip4Packet(src, dst, 17, l4)
}

// queueTUN is a TUN whose reads return the queued packets, then EOF.
type queueTUN struct{ queue [][]byte }

func (q *queueTUN) Read(p []byte) (int, error) {
	if len(q.queue) == 0 {
		return 0, io.EOF
	}
	n := copy(p, q.queue[0])
	q.queue = q.queue[1:]
	return n, nil
}
func (q *queueTUN) Write(p []byte) (int, error) { return len(p), nil }
func (q *queueTUN) Close() error                { return nil }
func (q *queueTUN) Name() string                { return "tun-test" }

// waitingTUN is a queueTUN that can be asked for a packet that is there.
type waitingTUN struct{ queueTUN }

func (q *waitingTUN) ReadWaiting(p []byte) (int, bool) {
	n, err := q.Read(p)
	return n, err == nil
}

// The packets the device reads ahead (wgdev.WaitingTUN) pass the filter
// like the one it waits for: what this node may not send comes as nothing,
// each packet of it by itself, and what is behind it still comes.
func TestReadWaitingIsFiltered(t *testing.T) {
	const syn, ack, synack = 0x02, 0x10, 0x12
	self, remote := netip.MustParseAddr("10.96.0.5"), netip.MustParseAddr("10.96.0.9")
	f := filter.New()
	f.SetLocal(self)
	f.SetRules([]api.InboundRule{{Peer: "db-client", Sources: []netip.Prefix{netip.PrefixFrom(remote, 32)},
		Ports: []model.PortRange{{Proto: "tcp", From: 5432, To: 5432}}}})
	f.SetPeers([]netip.Prefix{netip.PrefixFrom(remote, 32)})
	q := &waitingTUN{}
	dev := filteredTUN{q, f}
	var _ wgdev.WaitingTUN = dev
	buf := make([]byte, 2048)
	const none = "none is there"
	read := func() string {
		n, ok := dev.ReadWaiting(buf)
		if !ok {
			return none
		}
		return string(buf[:n])
	}
	if !f.Inbound(tcpPacket(remote, self, 40000, 5432, syn)) {
		t.Fatal("an allowed connection didn't pass")
	}
	theirs, own := tcpPacket(self, remote, 5432, 40000, synack), tcpPacket(self, remote, 50000, 443, syn)
	q.queue = [][]byte{theirs, own}
	if read() != string(theirs) || read() != string(own) || read() != none {
		t.Fatal("allowed packets were not read ahead as they are")
	}
	f.SetRules(nil) // the peer's access is revoked
	theirs = tcpPacket(self, remote, 5432, 40000, ack)
	spoofed := udpPacket(netip.MustParseAddr("10.96.0.7"), remote, 1, 2)
	q.queue = [][]byte{theirs, spoofed, own, theirs}
	for i, want := range []string{"", "", string(own), "", none} {
		if got := read(); got != want {
			t.Fatalf("read %d: %x, want this node's own packet alone (%x)", i, got, want)
		}
	}
	// A TUN that can't be asked has nothing waiting.
	if n, ok := (filteredTUN{&queueTUN{queue: [][]byte{own}}, f}).ReadWaiting(buf); n != 0 || ok {
		t.Fatalf("%d bytes from a TUN that can't be asked (%v)", n, ok)
	}
}

// floodTUN always has another packet waiting. Those the device sends, one
// in every, are the test's; the rest are not this node's to send.
type floodTUN struct {
	sent, refused []byte
	every         int64
	reads         atomic.Int64 // while flooding
	asked         atomic.Int64 // reads that waited for first: not flooding
	flood         atomic.Bool
	first         chan []byte
	once          sync.Once
	closed        chan struct{}
}

func (q *floodTUN) next(p []byte) (int, error) {
	select {
	case <-q.closed:
		return 0, os.ErrClosed
	default:
	}
	if n := q.reads.Add(1); q.every > 0 && n%q.every == 0 {
		return copy(p, q.sent), nil
	}
	return copy(p, q.refused), nil
}

func (q *floodTUN) Read(p []byte) (int, error) {
	if q.flood.Load() {
		return q.next(p)
	}
	q.asked.Add(1)
	select {
	case b := <-q.first:
		return copy(p, b), nil
	case <-q.closed:
		return 0, os.ErrClosed
	}
}

func (q *floodTUN) ReadWaiting(p []byte) (int, bool) {
	if !q.flood.Load() {
		return 0, false
	}
	n, err := q.next(p)
	return n, err == nil
}

func (q *floodTUN) Write(p []byte) (int, error) { return len(p), nil }
func (q *floodTUN) Close() error                { q.once.Do(func() { close(q.closed) }); return nil }
func (q *floodTUN) Name() string                { return "tun-test" }

// floodConn notes at each batch how often the TUN was read for it.
type floodConn struct {
	*net.UDPConn
	tun     *floodTUN
	reads   int64 // when the batch before it left
	batches chan int64
}

func (c *floodConn) Batches() bool { return true }

func (c *floodConn) WriteBatch(ds []udpio.Datagram) {
	for i := range ds {
		_, ds[i].Err = c.WriteToUDPAddrPort(ds[i].B, ds[i].Addr)
	}
	n := c.tun.reads.Load()
	select {
	case c.batches <- n - c.reads:
	default:
	}
	c.reads = n
}

// A packet that is encrypted leaves whatever else is in the TUN. Any
// program on this machine can fill it with packets the filter refuses, and
// they used to be read, for as long as there were any, while the batch
// waited: they count as part of it now, alone or between packets that are
// sent.
func TestRefusedPacketsDontHoldTheBatch(t *testing.T) {
	const mostRead = 32 // wgdev's maxSendBatch
	self, remote := netip.MustParseAddr("10.96.0.5"), netip.MustParseAddr("10.96.0.9")
	for _, every := range []int64{0, 10, 33} {
		f := filter.New()
		f.SetLocal(self)
		f.SetPeers([]netip.Prefix{netip.PrefixFrom(remote, 32)})
		listen := func() *net.UDPConn {
			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		tunOf := func() *floodTUN {
			return &floodTUN{sent: udpPacket(self, remote, 40000, 53), refused: udpPacket(netip.MustParseAddr("172.17.0.2"), remote, 1, 2),
				every: every, first: make(chan []byte, 1), closed: make(chan struct{})}
		}
		ta, tb := tunOf(), tunOf()
		ca, cb := &floodConn{UDPConn: listen(), tun: ta, batches: make(chan int64, 100)}, listen()
		ka, _ := wireguard.GeneratePrivateKey(nil)
		kb, _ := wireguard.GeneratePrivateKey(nil)
		a, err := wgdev.NewWithConn(ka, ca, filteredTUN{ta, f}, filterHook(f), nil)
		if err != nil {
			t.Fatal(err)
		}
		b, err := wgdev.NewWithConn(kb, cb, tb, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		addr := func(c *net.UDPConn) netip.AddrPort { return c.LocalAddr().(*net.UDPAddr).AddrPort() }
		psk := wireguard.PresharedKey{9}
		a.SetPeers([]wgdev.PeerConfig{{PublicKey: b.Public(), PSK: psk, Endpoint: addr(cb), AllowedIPs: []netip.Prefix{netip.PrefixFrom(remote, 32)}}})
		b.SetPeers([]wgdev.PeerConfig{{PublicKey: a.Public(), PSK: psk, Endpoint: addr(ca.UDPConn), AllowedIPs: []netip.Prefix{netip.PrefixFrom(self, 32)}}})
		batch := func(what string) int64 {
			t.Helper()
			select {
			case n := <-ca.batches:
				return n
			case <-time.After(5 * time.Second):
				t.Fatalf("every %d: %s never left", every, what)
				return 0
			}
		}
		// Until there is a session packets wait for the handshake, and leave
		// without a batch; the first that is one says there is. After each
		// the reader is back in Read before the next.
		deadline := time.Now().Add(5 * time.Second)
		for sent := int64(1); len(ca.batches) == 0; sent++ {
			for ta.first <- ta.sent; ta.asked.Load() <= sent; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("no session")
				}
			}
		}
		<-ca.batches
		// The packet that is there when the flood begins.
		ta.flood.Store(true)
		ta.first <- ta.sent
		if n := batch("a packet with refused ones behind it"); n >= mostRead {
			t.Errorf("every %d: %d packets were read before it left", every, n)
		}
		for i := 0; every > 0 && i < 20; i++ {
			// What is read between two batches is the packets Read passes
			// over (at most one round of them) and the batch itself.
			if n := batch("a packet between refused ones"); n >= every+mostRead {
				t.Errorf("every %d: %d packets were read from one batch to the next", every, n)
			}
		}
		a.Close()
		b.Close()
	}
}

// Once the rules stop allowing a connection a peer opened, this node's own
// packets on it no longer leave the userspace datapath (finding #61): a
// server here used to keep streaming to the revoked peer. Everything else
// this node sends still does.
func TestRevokedFlowOutboundDropped(t *testing.T) {
	const syn, ack, synack = 0x02, 0x10, 0x12
	self, remote := netip.MustParseAddr("10.96.0.5"), netip.MustParseAddr("10.96.0.9")
	allow := []api.InboundRule{{Peer: "db-client", Sources: []netip.Prefix{netip.PrefixFrom(remote, 32)},
		Ports: []model.PortRange{{Proto: "tcp", From: 5432, To: 5432}, {Proto: "udp", From: 5353, To: 5353}}}}
	f := filter.New()
	f.SetLocal(self)
	f.SetRules(allow)
	f.SetPeers([]netip.Prefix{netip.PrefixFrom(remote, 32)})
	q := &queueTUN{}
	dev := filteredTUN{q, f} // what the WireGuard device reads from
	hook := filterHook(f)
	var pk wireguard.PublicKey
	in := func(pkt []byte) bool { return hook(pk, pkt, true) }
	// out reports whether the device gets to see a packet this node sends.
	buf := make([]byte, 2048)
	out := func(pkt []byte) bool {
		t.Helper()
		q.queue = [][]byte{pkt}
		n, err := dev.Read(buf)
		if err == io.EOF {
			return false // dropped: the read went on to the (empty) queue
		}
		if err != nil || !bytes.Equal(buf[:n], pkt) {
			t.Fatalf("read %x, %v", buf[:n], err)
		}
		if !hook(pk, buf[:n], false) {
			t.Fatal("the device's hook refused a packet the TUN let through")
		}
		return true
	}

	// The peer opens a TCP connection and a UDP flow; this node answers.
	if !in(tcpPacket(remote, self, 40000, 5432, syn)) || !out(tcpPacket(self, remote, 5432, 40000, synack)) ||
		!in(tcpPacket(remote, self, 40000, 5432, ack)) || !out(tcpPacket(self, remote, 5432, 40000, ack)) {
		t.Fatal("an allowed connection didn't pass")
	}
	if !in(udpPacket(remote, self, 40001, 5353)) || !out(udpPacket(self, remote, 5353, 40001)) {
		t.Fatal("an allowed UDP flow didn't pass")
	}
	// And this node has a connection of its own to that peer.
	if !out(tcpPacket(self, remote, 50000, 443, syn)) || !in(tcpPacket(remote, self, 443, 50000, synack)) {
		t.Fatal("this node's own connection didn't pass")
	}

	// The peer's access is revoked.
	f.SetRules(nil)
	if in(tcpPacket(remote, self, 40000, 5432, ack)) || in(udpPacket(remote, self, 40001, 5353)) {
		t.Fatal("a revoked peer's packets still pass")
	}
	for i := range 3 { // and it stays that way while the server keeps sending
		if out(tcpPacket(self, remote, 5432, 40000, ack)) {
			t.Fatalf("packet %d of this node on a revoked TCP connection was sent", i)
		}
		if out(udpPacket(self, remote, 5353, 40001)) {
			t.Fatalf("packet %d of this node on a revoked UDP flow was sent", i)
		}
	}
	// What this node opened itself is not affected, nor are new connections out.
	if !out(tcpPacket(self, remote, 50000, 443, ack)) || !in(tcpPacket(remote, self, 443, 50000, ack)) {
		t.Fatal("this node's own connection to the peer was cut")
	}
	if !out(tcpPacket(self, remote, 50001, 443, syn)) || !out(udpPacket(self, remote, 50002, 53)) {
		t.Fatal("new connections from this node were refused")
	}
	// Replies to them come back: reading from the TUN recorded them.
	if !in(tcpPacket(remote, self, 443, 50001, synack)) || !in(udpPacket(remote, self, 53, 50002)) {
		t.Fatal("replies to this node's new connections were dropped")
	}
	// Packets the filter doesn't track (here: a truncated one) pass as before.
	if !out([]byte{0x45, 0, 0}) {
		t.Fatal("an untracked outbound packet was dropped")
	}

	// A revoked packet in the middle of others: the read skips just that one.
	q.queue = [][]byte{tcpPacket(self, remote, 5432, 40000, ack), udpPacket(self, remote, 50002, 53)}
	if n, err := dev.Read(buf); err != nil || !bytes.Equal(buf[:n], udpPacket(self, remote, 50002, 53)) {
		t.Fatalf("read after a dropped packet: %x, %v", buf[:n], err)
	}

	// Allowed again: a new connection on the same tuple works both ways.
	f.SetRules(allow)
	if !in(tcpPacket(remote, self, 40000, 5432, syn)) || !out(tcpPacket(self, remote, 5432, 40000, synack)) {
		t.Fatal("a connection allowed again didn't pass")
	}
}
