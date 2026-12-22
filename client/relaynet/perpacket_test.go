// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

// benchRelayed is a Sock with one relayed peer behind two registered
// relays whose UDP path works; what goes to a relay is counted, not sent.
func benchRelayed(b testing.TB) (s *Sock, m *Manager, p *Paths, peer Key, sent *int) {
	sent = new(int)
	m = managerWith(nil, "aws", "cafe24")
	m.cfg.SendUDP = func([]byte, netip.AddrPort) error { *sent++; return nil }
	for i, n := range []string{"aws", "cafe24"} {
		r := m.relays[n]
		r.key = make([]byte, 32)
		r.macs = newMACers(r.key)
		r.udpAddr = netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)}), 41900)
		r.udpOK = time.Now().Add(24 * time.Hour)
		r.rtt = time.Duration(i+1) * time.Millisecond
	}
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	peer[0] = 1
	p.SetPeers(map[Key][]netip.AddrPort{peer: nil})
	u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	k, _ := wireguard.GeneratePrivateKey(nil)
	s = NewSock(u, k)
	b.Cleanup(func() { s.Close() })
	s.SetRelay(m, p)
	m.cfg.IsPeer = func(src [relayproto.KeyLen]byte) bool { return p.Has(Key(src)) }
	m.cfg.Deliver = func(src [relayproto.KeyLen]byte, ch byte, payload []byte) { s.Deliver(Key(src), payload) }
	return s, m, p, peer, sent
}

// BenchmarkRelayedSend is the device's write of one WireGuard datagram to a
// relayed peer, up to the system call.
func BenchmarkRelayedSend(b *testing.B) {
	for _, size := range []int{132, 1312} {
		b.Run(map[int]string{132: "132B", 1312: "1312B"}[size], func(b *testing.B) {
			s, _, p, peer, _ := benchRelayed(b)
			virt := p.Virtual(peer, VirtualWGPort)
			pkt := make([]byte, size)
			pkt[0] = wireguard.MessageTransportType
			b.ReportAllocs()
			for b.Loop() {
				if _, err := s.WriteToUDPAddrPort(pkt, virt); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkRelayedReceive is a Deliver frame from a relay over UDP, up to
// the device's read of it.
func BenchmarkRelayedReceive(b *testing.B) {
	s, m, _, peer, _ := benchRelayed(b)
	r := m.relays["aws"]
	pkt := make([]byte, 1312)
	pkt[0] = wireguard.MessageTransportType
	frames := make([][]byte, 1<<14)
	for i := range frames {
		frames[i] = relayproto.Deliver(r.key, uint64(i+1), peer, relayproto.ChannelWG, pkt)
	}
	buf := make([]byte, 2048)
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		if i == len(frames) {
			r.mu.Lock()
			r.rx = relayproto.Replay{}
			r.mu.Unlock()
			i = 0
		}
		if !m.HandleUDP(frames[i], r.udpAddr) {
			b.Fatal("not a relay frame")
		}
		i++
		if _, _, err := s.ReadFromUDPAddrPort(buf); err != nil {
			b.Fatal(err)
		}
	}
}
