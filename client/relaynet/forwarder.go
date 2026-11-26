// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net"
	"net/netip"
	"sync"

	"github.com/team-mirae/subspace/core/relayproto"
)

// Forwarder relays for kernel WireGuard, which owns its UDP socket: a
// relayed peer's kernel endpoint is a loopback socket of ours. What the
// kernel sends there goes to the peer's relay; what relays deliver from
// the peer is sent to the kernel from that socket, so the kernel keeps
// seeing the same endpoint (and roams to a direct address by itself when
// the peer reaches it directly).
type Forwarder struct {
	wg    netip.AddrPort // the kernel's WireGuard port on loopback
	rel   *Manager
	paths func() *Paths

	mu    sync.Mutex
	socks map[Key]*net.UDPConn
	shut  bool
}

// NewForwarder forwards for a kernel interface listening on wgPort.
func NewForwarder(wgPort uint16, rel *Manager, paths func() *Paths) *Forwarder {
	return &Forwarder{wg: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), wgPort), rel: rel, paths: paths, socks: map[Key]*net.UDPConn{}}
}

// Endpoint returns (creating if needed) the loopback endpoint for peer.
func (f *Forwarder) Endpoint(peer Key) netip.AddrPort {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c, ok := f.socks[peer]; ok {
		return c.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	if f.shut {
		return netip.AddrPort{}
	}
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)))
	if err != nil {
		return netip.AddrPort{}
	}
	f.socks[peer] = c
	go f.pump(peer, c)
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (f *Forwarder) pump(peer Key, c *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if from.Addr().Unmap() != f.wg.Addr() || from.Port() != f.wg.Port() {
			continue // only the kernel may use this socket
		}
		p := f.paths()
		if p == nil {
			continue
		}
		if name, _, ok := p.relayFor(peer, true); ok {
			f.rel.Send(name, peer, relayproto.ChannelWG, buf[:n])
		}
	}
}

// Deliver hands the kernel a WireGuard datagram a relay forwarded from src.
// Only current peers get a socket: a stream of unknown source keys (from a
// misbehaving relay) must not open a socket and goroutine each.
func (f *Forwarder) Deliver(src Key, payload []byte) {
	if p := f.paths(); p == nil || !p.Has(src) {
		return
	}
	f.Endpoint(src) // make sure the socket exists
	f.mu.Lock()
	c := f.socks[src]
	f.mu.Unlock()
	if c != nil {
		c.WriteToUDPAddrPort(payload, f.wg)
	}
}

// Retain closes sockets of peers no longer in the map.
func (f *Forwarder) Retain(keep map[Key]bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, c := range f.socks {
		if !keep[k] {
			c.Close()
			delete(f.socks, k)
		}
	}
}

// Close closes every socket.
func (f *Forwarder) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.shut = true
	for k, c := range f.socks {
		c.Close()
		delete(f.socks, k)
	}
}
