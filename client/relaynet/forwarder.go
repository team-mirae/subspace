// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Forwarder relays for kernel WireGuard, which owns its UDP socket: a
// relayed peer's kernel endpoint is a loopback socket of ours. What the
// kernel sends there goes to the peer's relay; what relays deliver from
// the peer is sent to the kernel from that socket, so the kernel keeps
// seeing the same endpoint (and roams to a direct address by itself when
// the peer reaches it directly).
//
// A relay names the sender of what it delivers, and the kernel takes a
// session's packets from whichever socket they come from and moves the
// peer's endpoint there. So the forwarder checks the relay's word before
// the kernel sees a datagram: an initiation must carry the named peer's
// static key (SetIdentity), and a response, cookie reply or transport
// message must carry a receiver index the kernel used in a handshake
// message it sent to that peer through here. Anything else is dropped. A
// session made over a direct path has indexes the forwarder never saw:
// once it moves to a relay, its packets are dropped until either side
// handshakes again, through the relay, as WireGuard does within 15 s of
// getting no answer.
type Forwarder struct {
	wg    netip.AddrPort // the kernel's WireGuard port on loopback
	rel   *Manager
	paths func() *Paths

	mu    sync.Mutex
	socks map[Key]*net.UDPConn
	shut  bool

	// local decrypts the sender of relayed initiations (nil: not checked).
	local *wireguard.Local
	// owner maps the indexes the kernel sent in handshake messages through
	// here to the peer they went to; sent keeps each peer's, oldest first.
	owner map[uint32]Key
	sent  map[Key][]uint32
	// inits limits relayed initiations per peer: checking one costs a DH.
	inits map[Key]*tokens
}

// Indexes remembered per peer: a session lives at most 3 minutes, and a
// handshake that keeps failing tries a new index every 5 s.
const maxSentIndexes = 48

// Relayed initiations checked per peer: a burst, then a rate.
const (
	initBurst = 10
	initRate  = 5.0
)

// NewForwarder forwards for a kernel interface listening on wgPort.
func NewForwarder(wgPort uint16, rel *Manager, paths func() *Paths) *Forwarder {
	return &Forwarder{wg: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), wgPort), rel: rel, paths: paths, socks: map[Key]*net.UDPConn{},
		owner: map[uint32]Key{}, sent: map[Key][]uint32{}, inits: map[Key]*tokens{}}
}

// SetIdentity gives the forwarder this node's WireGuard key, with which it
// reads who sent a relayed handshake initiation.
func (f *Forwarder) SetIdentity(priv wireguard.PrivateKey) error {
	l, err := wireguard.NewLocal(priv)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.local = l
	f.mu.Unlock()
	return nil
}

// learn records the sender index of a handshake message the kernel sent to
// peer.
func (f *Forwarder) learn(peer Key, msg []byte) {
	if !(len(msg) == wireguard.MessageInitiationSize && msg[0] == wireguard.MessageInitiationType ||
		len(msg) == wireguard.MessageResponseSize && msg[0] == wireguard.MessageResponseType) {
		return
	}
	idx := binary.LittleEndian.Uint32(msg[4:8])
	f.mu.Lock()
	defer f.mu.Unlock()
	if old, ok := f.owner[idx]; ok && old == peer {
		return
	}
	f.owner[idx] = peer
	l := append(f.sent[peer], idx)
	if len(l) > maxSentIndexes {
		if f.owner[l[0]] == peer {
			delete(f.owner, l[0])
		}
		l = l[1:]
	}
	f.sent[peer] = l
}

// fromPeer reports whether a datagram a relay delivered as src's may go to
// the kernel as src's (see Forwarder).
func (f *Forwarder) fromPeer(src Key, msg []byte) bool {
	if len(msg) == 0 {
		return false
	}
	switch msg[0] {
	case wireguard.MessageInitiationType:
		f.mu.Lock()
		l := f.local
		now := time.Now()
		b := f.inits[src]
		if b == nil {
			b = &tokens{n: initBurst, at: now}
			f.inits[src] = b
		}
		ok := b.take(now, initRate, initBurst)
		f.mu.Unlock()
		if l == nil {
			return true
		}
		if !ok {
			return false
		}
		var sender wireguard.PublicKey
		_, err := l.ConsumeInitiation(msg, func(k wireguard.PublicKey) *wireguard.Peer {
			sender = k
			return nil
		})
		return errors.Is(err, wireguard.ErrUnknownPeer) && Key(sender) == src
	case wireguard.MessageResponseType, wireguard.MessageCookieReplyType, wireguard.MessageTransportType:
		idx, ok := wireguard.ReceiverIndex(msg)
		if !ok {
			return false
		}
		f.mu.Lock()
		owner, known := f.owner[idx]
		f.mu.Unlock()
		return known && owner == src
	}
	return true // not WireGuard: the kernel drops it
}

// Endpoint returns (creating if needed) the loopback endpoint for peer.
func (f *Forwarder) Endpoint(peer Key) netip.AddrPort {
	if c := f.sock(peer); c != nil {
		return c.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	return netip.AddrPort{}
}

// sock returns (creating if needed) peer's loopback socket; nil after
// Close or if none can be made.
func (f *Forwarder) sock(peer Key) *net.UDPConn {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c, ok := f.socks[peer]; ok {
		return c
	}
	if f.shut {
		return nil
	}
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)))
	if err != nil {
		return nil
	}
	f.socks[peer] = c
	go f.pump(peer, c)
	return c
}

func (f *Forwarder) pump(peer Key, c *net.UDPConn) {
	// One byte more than a relay carries: a read that fills it was
	// larger, and no relay would take it.
	buf := make([]byte, relayproto.MaxPayload+1)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if from.Addr().Unmap() != f.wg.Addr() || from.Port() != f.wg.Port() {
			continue // only the kernel may use this socket
		}
		if n > relayproto.MaxPayload {
			continue
		}
		f.learn(peer, buf[:n])
		p := f.paths()
		if p == nil {
			continue
		}
		now := time.Now()
		if name, _, ok := p.relayFor(peer, true, now); ok {
			f.rel.send(name, peer, relayproto.ChannelWG, buf[:n], now, f.rel.cfg.SendUDP)
		}
	}
}

// Deliver hands the kernel a WireGuard datagram a relay forwarded from src.
// Only current peers get a socket: a stream of unknown source keys (from a
// misbehaving relay) must not open a socket and goroutine each. A datagram
// that is not src's (see Forwarder) is dropped.
func (f *Forwarder) Deliver(src Key, payload []byte) {
	if p := f.paths(); p == nil || !p.Has(src) {
		return
	}
	if !f.fromPeer(src, payload) {
		return
	}
	if c := f.sock(src); c != nil {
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
	for k, l := range f.sent {
		if !keep[k] {
			for _, idx := range l {
				if f.owner[idx] == k {
					delete(f.owner, idx)
				}
			}
			delete(f.sent, k)
		}
	}
	for k := range f.inits {
		if !keep[k] {
			delete(f.inits, k)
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
