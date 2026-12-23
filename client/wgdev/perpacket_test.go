// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/filter"
	"github.com/team-mirae/subspace/core/wireguard"
)

// nullConn is a socket that takes every datagram and brings none, and
// nullTUN an interface that does the same: what a benchmark over them
// measures is the device's own work per packet, not the system calls'.
type nullConn struct{ *memConn }

func (nullConn) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) { return len(b), nil }

type nullTUN struct{ *memTUN }

func (nullTUN) Write(p []byte) (int, error) { return len(p), nil }

func benchPacket(src, dst netip.Addr, size int) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(size))
	p[8], p[9] = 64, 17
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	return p
}

// benchDevices are a device on null ends with a live session to a peer
// that is its exit node (among n peers in all), and the peer's end of the
// session.
func benchDevices(b testing.TB, n int) (d *Device, p *peer, far *wireguard.Keypair) {
	ka, _ := wireguard.GeneratePrivateKey(nil)
	kb, _ := wireguard.GeneratePrivateKey(nil)
	d, err := newDevice(ka, nullConn{newMemNet().listen("192.0.2.1:1")}, nullTUN{newMemTUN()}, Options{}, time.Now)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { d.Close() })
	psk := wireguard.PresharedKey{7}
	mesh := []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}
	cfgs := []PeerConfig{{PublicKey: kb.Public(), PSK: psk, Endpoint: netip.MustParseAddrPort("192.0.2.2:2"),
		AllowedIPs: append([]netip.Prefix{netip.MustParsePrefix("10.96.0.2/32")}, filter.ExitRoutes(mesh)...)}}
	for i := 1; i < n; i++ {
		k, _ := wireguard.GeneratePrivateKey(nil)
		cfgs = append(cfgs, PeerConfig{PublicKey: k.Public(), PSK: psk,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 97, byte(i >> 8), byte(i)}), 32)}})
	}
	d.SetPeers(cfgs)
	p = d.peer(kb.Public())

	lb, err := wireguard.NewLocal(kb)
	if err != nil {
		b.Fatal(err)
	}
	hb := lb.NewPeer(ka.Public())
	hb.SetPresharedKey(psk)
	idx := d.newIndex(p)
	init, err := p.hs.CreateInitiation(idx)
	if err != nil {
		b.Fatal(err)
	}
	p.mu.Lock()
	// The initiation in flight, as initiate leaves it: one with no time is
	// long overdue, and the device's timer forgets it.
	p.pendingIndex, p.lastInitiation, p.retryAfter = idx, d.now(), wireguard.RekeyTimeout
	p.mu.Unlock()
	if _, err := lb.ConsumeInitiation(init, func(wireguard.PublicKey) *wireguard.Peer { return hb }); err != nil {
		b.Fatal(err)
	}
	resp, far, err := hb.CreateResponse(77)
	if err != nil {
		b.Fatal(err)
	}
	near, err := p.hs.ConsumeResponse(resp)
	if err != nil {
		b.Fatal(err)
	}
	d.sessionMade(p, near, p.dropCount(), netip.MustParseAddrPort("192.0.2.2:2"), &work{})
	ka0, err := near.SealMTU(nil, nil, 0)
	if err != nil {
		b.Fatal(err)
	}
	if _, err := far.Open(nil, ka0); err != nil { // confirms the far end
		b.Fatal(err)
	}
	return d, p, far
}

// BenchmarkSendPacket is what an outbound packet costs between the read of
// the TUN and the write to the socket: to a mesh host, and to a public
// address through the exit node.
func BenchmarkSendPacket(b *testing.B) {
	for _, tc := range []struct {
		name, dst string
		size      int
	}{{"mesh/100B", "10.96.0.2", 100}, {"mesh/1280B", "10.96.0.2", 1280}, {"exit/100B", "203.0.113.5", 100}, {"exit/1280B", "203.0.113.5", 1280}} {
		b.Run(tc.name, func(b *testing.B) {
			d, _, _ := benchDevices(b, 20)
			pkt := benchPacket(netip.MustParseAddr("10.96.0.1"), netip.MustParseAddr(tc.dst), tc.size)
			w := &work{}
			b.ReportAllocs()
			for b.Loop() {
				dst, _ := dstAddr(pkt)
				d.route(dst).send(pkt, w, false)
			}
		})
	}
}

// BenchmarkReceivePacket is what an inbound transport message costs between
// the read of the socket and the write to the TUN.
func BenchmarkReceivePacket(b *testing.B) {
	for _, tc := range []struct {
		name, src string
		size      int
	}{{"mesh/100B", "10.96.0.2", 100}, {"mesh/1280B", "10.96.0.2", 1280}, {"exit/100B", "203.0.113.5", 100}, {"exit/1280B", "203.0.113.5", 1280}} {
		b.Run(tc.name, func(b *testing.B) {
			d, p, far := benchDevices(b, 20)
			pkt := benchPacket(netip.MustParseAddr(tc.src), netip.MustParseAddr("10.96.0.1"), tc.size)
			from := netip.MustParseAddrPort("192.0.2.2:2")
			w := &work{}
			const batch = 512
			msgs := make([][]byte, batch)
			i := batch
			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				if i == batch {
					b.StopTimer()
					for j := range msgs {
						msgs[j], _ = far.SealMTU(msgs[j][:0], pkt, 1280)
					}
					i = 0
					b.StartTimer()
				}
				d.handleTransport(msgs[i], from, w)
				i++
			}
			b.StopTimer()
			if got := p.rx; got < uint64(b.N*tc.size) {
				b.Fatalf("%d bytes taken of %d packets", got, b.N)
			}
		})
	}
}

// BenchmarkRoute is one look-up of the peer an address belongs to.
func BenchmarkRoute(b *testing.B) {
	d, _, _ := benchDevices(b, 20)
	for _, tc := range []struct{ name, ip string }{{"mesh-host", "10.97.0.9"}, {"exit/8.8.8.8", "8.8.8.8"}, {"exit/203.0.113.5", "203.0.113.5"}, {"none", "10.98.0.1"}} {
		ip := netip.MustParseAddr(tc.ip)
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				d.route(ip)
			}
		})
		b.Run(tc.name+"/parallel", func(b *testing.B) {
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					d.route(ip)
				}
			})
		})
	}
}

// BenchmarkTimerPass is one firing of the timer for n peers of which one
// has a session.
func BenchmarkTimerPass(b *testing.B) {
	for _, n := range []int{20, 200, 2000} {
		b.Run(map[int]string{20: "20", 200: "200", 2000: "2000"}[n], func(b *testing.B) {
			d, _, _ := benchDevices(b, n)
			w := &work{}
			b.ReportAllocs()
			for b.Loop() {
				now := d.now()
				for _, p := range d.peerList() {
					p.tick(now, w)
				}
			}
		})
	}
}
