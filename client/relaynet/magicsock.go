// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// Sock is the userspace datapath's socket (wgdev.PacketConn): WireGuard,
// relay frames, echo and punch probes share one UDP port, so the NAT
// mapping relays observe is the one WireGuard uses. A relayed peer appears
// to WireGuard as its virtual address; writes to it go through the relay
// Paths picks, and deliveries from the relay come back from it, so
// WireGuard roaming moves peers between paths without touching sessions.
type Sock struct {
	udp   *net.UDPConn
	paths *Paths
	rel   *Manager
	self  Key

	in     chan inPacket
	closed chan struct{}
	once   sync.Once

	mu     sync.Mutex
	probes map[[relayproto.TxIDLen]byte]probe
}

type inPacket struct {
	b    []byte
	from netip.AddrPort
}

type probe struct {
	peer Key
	to   netip.AddrPort
	sent time.Time
}

// ErrClosed is returned after Close.
var ErrClosed = errors.New("relaynet: socket closed")

// NewSock wraps udp. Call SetRelay before relayed traffic flows.
func NewSock(udp *net.UDPConn, self Key) *Sock {
	s := &Sock{udp: udp, self: self, in: make(chan inPacket, 256), closed: make(chan struct{}),
		probes: map[[relayproto.TxIDLen]byte]probe{}}
	go s.read()
	return s
}

// SetRelay connects the socket to the relay manager and path selector.
func (s *Sock) SetRelay(rel *Manager, paths *Paths) {
	s.mu.Lock()
	s.rel, s.paths = rel, paths
	s.mu.Unlock()
}

func (s *Sock) relays() (*Manager, *Paths) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rel, s.paths
}

// SendUDP sends raw bytes (relay control) from the WireGuard port.
func (s *Sock) SendUDP(b []byte, to netip.AddrPort) error {
	_, err := s.udp.WriteToUDPAddrPort(b, to)
	return err
}

func (s *Sock) read() {
	buf := make([]byte, 65535)
	for {
		n, from, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			s.Close()
			return
		}
		b := buf[:n]
		if relayproto.IsFrame(b) {
			s.handleControl(b, from)
			continue
		}
		s.push(append([]byte(nil), b...), from)
	}
}

func (s *Sock) push(b []byte, from netip.AddrPort) {
	select {
	case s.in <- inPacket{b, from}:
	case <-s.closed:
	default: // queue full: drop, like a busy socket would
	}
}

func (s *Sock) handleControl(b []byte, from netip.AddrPort) {
	// The datapath's socket is dual-stack: IPv4 senders show up as
	// ::ffff:a.b.c.d, while candidates and relay addresses are plain IPv4.
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	switch relayproto.Type(b) {
	case relayproto.TypePunch:
		_, tx, _, err := relayproto.ParsePunch(b)
		if err == nil {
			s.udp.WriteToUDPAddrPort(relayproto.PunchAck(s.self, tx, from), from)
		}
	case relayproto.TypePunchAck:
		peer, tx, _, err := relayproto.ParsePunch(b)
		if err != nil {
			return
		}
		s.mu.Lock()
		pr, ok := s.probes[tx]
		delete(s.probes, tx)
		_, paths := s.rel, s.paths
		s.mu.Unlock()
		// Only answers to our own probes, from where we sent them.
		if ok && pr.peer == peer && pr.to == from && paths != nil {
			paths.Confirmed(peer, from)
		}
	default:
		if rel, _ := s.relays(); rel != nil {
			rel.HandleUDP(b, from)
		}
	}
}

// Deliver injects a WireGuard datagram a relay forwarded from src; it
// appears to WireGuard as coming from src's virtual address, or from its
// punched direct address once we switched to it (see Paths.DeliverFrom).
func (s *Sock) Deliver(src Key, payload []byte) {
	_, paths := s.relays()
	if paths == nil {
		return
	}
	s.push(append([]byte(nil), payload...), paths.DeliverFrom(src))
}

// Probe sends punch probes to a peer's direct candidates.
func (s *Sock) Probe(peer Key, cands []netip.AddrPort) {
	now := time.Now()
	s.mu.Lock()
	for tx, p := range s.probes {
		if now.Sub(p.sent) > 30*time.Second {
			delete(s.probes, tx)
		}
	}
	s.mu.Unlock()
	for _, c := range cands {
		var tx [relayproto.TxIDLen]byte
		rand.Read(tx[:])
		s.mu.Lock()
		s.probes[tx] = probe{peer: peer, to: c, sent: now}
		s.mu.Unlock()
		s.udp.WriteToUDPAddrPort(relayproto.Punch(s.self, tx), c)
	}
}

// ReadFromUDPAddrPort implements wgdev.PacketConn.
func (s *Sock) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	select {
	case p := <-s.in:
		return copy(b, p.b), p.from, nil
	case <-s.closed:
		return 0, netip.AddrPort{}, ErrClosed
	}
}

// WriteToUDPAddrPort implements wgdev.PacketConn: virtual addresses go
// through the peer's current relay.
func (s *Sock) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	if IsVirtual(to) {
		rel, paths := s.relays()
		if rel == nil {
			return 0, ErrNoRelay
		}
		peer, ok := paths.PeerOf(to)
		if !ok {
			return 0, ErrNoRelay
		}
		name, ok := paths.RelayFor(peer)
		if !ok {
			return 0, ErrNoRelay
		}
		return len(b), rel.Send(name, peer, relayproto.ChannelWG, b)
	}
	return s.udp.WriteToUDPAddrPort(b, to)
}

// LocalAddr implements wgdev.PacketConn.
func (s *Sock) LocalAddr() net.Addr { return s.udp.LocalAddr() }

// Close implements wgdev.PacketConn.
func (s *Sock) Close() error {
	s.once.Do(func() {
		close(s.closed)
		s.udp.Close()
	})
	return nil
}
