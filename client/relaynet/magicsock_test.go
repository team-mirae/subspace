// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// A punch answered from an IPv4 address must confirm the IPv4 candidate,
// although the dual-stack socket reports the sender as ::ffff:a.b.c.d.
func TestPunchConfirmsOnDualStackSocket(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified})
		if err != nil {
			t.Skip("no dual-stack UDP socket:", err)
		}
		return c
	}
	var ka, kb Key
	ka[0], kb[0] = 1, 2
	a, b := NewSock(listen(), ka), NewSock(listen(), kb)
	defer a.Close()
	defer b.Close()
	m := managerWith(t, "r")
	var p *Paths
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	a.SetRelay(m, p)
	bAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(b.LocalAddr().(*net.UDPAddr).Port))
	p.SetPeers(map[Key][]netip.AddrPort{kb: {bAddr}})
	p.mu.Lock()
	p.peers[kb].mode = ModeRelay
	p.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for {
		a.Probe(kb, []netip.AddrPort{bAddr})
		time.Sleep(50 * time.Millisecond)
		p.mu.Lock()
		got := p.peers[kb].confirmed
		p.mu.Unlock()
		if got == bAddr {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("punch to %v not confirmed (confirmed %v)", bAddr, got)
		}
	}
}
