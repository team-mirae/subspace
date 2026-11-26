// SPDX-License-Identifier: BSD-2-Clause

package relay

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/core/wireguard"
)

// udpProxy stands for a direct path that can break: it passes datagrams
// between two sockets until it is cut.
type udpProxy struct {
	c    *net.UDPConn
	addr netip.AddrPort
	cut  atomic.Bool
}

func newUDPProxy(t *testing.T, x, y netip.AddrPort) *udpProxy {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	p := &udpProxy{c: c, addr: c.LocalAddr().(*net.UDPAddr).AddrPort()}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if p.cut.Load() {
				continue
			}
			switch netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) {
			case x:
				c.WriteToUDPAddrPort(buf[:n], y)
			case y:
				c.WriteToUDPAddrPort(buf[:n], x)
			}
		}
	}()
	return p
}

// A direct path that carried a session stops passing packets. The node
// goes by what it sends and what comes back: after 20 s without an answer
// the relay takes over and the session goes on. Judged by the handshake's
// age it took 30 to 170 s (P3).
func TestBrokenDirectPathFallsBackToRelay(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 25 s")
	}
	t.Parallel()
	m := newMesh(t)
	a, b := m.wgNode("wg-a", "10.96.0.1"), m.wgNode("wg-b", "10.96.0.2")
	var psk wireguard.PresharedKey
	rand.Read(psk[:])
	direct := newUDPProxy(t, a.addr, b.addr)
	a.peer(m, b, psk, direct.addr)
	b.peer(m, a, psk)
	stop := make(chan struct{})
	defer close(stop)
	go a.evaluate(stop, true)
	go b.evaluate(stop, true)
	go func() {
		for {
			select {
			case <-stop:
				return
			case p := <-b.tun.out:
				b.tun.in <- ipv4(b.ip, a.ip, binary.BigEndian.Uint32(p[20:]))
			}
		}
	}()
	var sent, echoed atomic.Uint32
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-a.tun.out:
				echoed.Add(1)
			}
		}
	}()
	go func() {
		t := time.NewTicker(50 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				a.tun.in <- ipv4(a.ip, b.ip, sent.Add(1))
			}
		}
	}()
	waitFor(t, "the pair to be direct", func() bool {
		return echoed.Load() > 10 && a.endpoint() == direct.addr && b.endpoint() == direct.addr
	})
	time.Sleep(2 * time.Second) // a session that is plainly working

	direct.cut.Store(true)
	broke := time.Now()
	at := echoed.Load()
	deadline := broke.Add(40 * time.Second)
	for echoed.Load() < at+20 {
		if time.Now().After(deadline) {
			t.Fatalf("no traffic 40 s after the direct path broke (a sends to %v, b to %v)", a.endpoint(), b.endpoint())
		}
		time.Sleep(50 * time.Millisecond)
	}
	took := time.Since(broke)
	if !relaynet.IsVirtual(a.endpoint()) || !relaynet.IsVirtual(b.endpoint()) {
		t.Fatalf("traffic is back but a sends to %v and b to %v; want the relay", a.endpoint(), b.endpoint())
	}
	// 20 s without an answer, a second of sampling, a second of traffic.
	if took < 18*time.Second || took > 27*time.Second {
		t.Fatalf("the relay took over %v after the path broke, want about 21 s", took)
	}
	t.Logf("relayed %v after the direct path broke", took.Round(100*time.Millisecond))
}
