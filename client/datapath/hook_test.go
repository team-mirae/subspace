// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"

	"github.com/team-mirae/subspace/client/filter"
	"github.com/team-mirae/subspace/client/wgdev"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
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

func (q *waitingTUN) ReadWaiting(p []byte) int {
	n, _ := q.Read(p)
	return n
}

// The packets the device reads ahead (wgdev.WaitingTUN) pass the filter
// like the one it waits for: what this node may not send is skipped, and
// what is behind it still comes.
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
	read := func() []byte { return bytes.Clone(buf[:dev.ReadWaiting(buf)]) }
	if !f.Inbound(tcpPacket(remote, self, 40000, 5432, syn)) {
		t.Fatal("an allowed connection didn't pass")
	}
	theirs, own := tcpPacket(self, remote, 5432, 40000, synack), tcpPacket(self, remote, 50000, 443, syn)
	q.queue = [][]byte{theirs, own}
	if !bytes.Equal(read(), theirs) || !bytes.Equal(read(), own) || len(read()) != 0 {
		t.Fatal("allowed packets were not read ahead as they are")
	}
	f.SetRules(nil) // the peer's access is revoked
	theirs = tcpPacket(self, remote, 5432, 40000, ack)
	spoofed := udpPacket(netip.MustParseAddr("10.96.0.7"), remote, 1, 2)
	q.queue = [][]byte{theirs, spoofed, theirs, own, theirs}
	if got := read(); !bytes.Equal(got, own) {
		t.Fatalf("read ahead %x, want this node's own packet alone", got)
	}
	if got := read(); len(got) != 0 {
		t.Fatalf("a packet on a revoked connection was read ahead: %x", got)
	}
	// A TUN that can't be asked has nothing waiting.
	if n := (filteredTUN{&queueTUN{queue: [][]byte{own}}, f}).ReadWaiting(buf); n != 0 {
		t.Fatalf("%d bytes from a TUN that can't be asked", n)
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
