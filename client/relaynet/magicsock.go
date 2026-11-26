// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

// PunchAcks are paced: per peer, because an old-form probe can be replayed
// for as long as the pair's keys last, and per source address (IPv4
// address or IPv6 /64), which is where the answers go.
const (
	ackPeerRate, ackPeerBurst = 1, 16
	ackSrcRate, ackSrcBurst   = 2, 16
	maxAckSources             = 1024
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
	priv  Key // our WireGuard private key (punch authentication)
	self  Key

	in     chan inPacket
	closed chan struct{}
	once   sync.Once

	mu        sync.Mutex
	onFatal   func(error) // told when reading the socket keeps failing (SetOnFatal)
	fatal     bool        // it was told
	probes    map[[relayproto.TxIDLen]byte]probe
	punchKeys map[Key][]byte // per peer, see relayproto.PunchKey
	// Punch2: the tags current peers' probes carry now, the time values
	// already answered per peer, and the last one sent to each.
	tags      map[[relayproto.PunchTagLen]byte]Key
	tagsGen   uint64 // the peer set tags was built for (Paths.keys)
	tagsEpoch uint64
	tagsSet   bool
	seen      map[Key]*relayproto.Replay
	lastMs    map[Key]uint64
	ackPeer   map[Key]*tokens
	ackSrc    map[netip.Addr]*tokens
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

// tokens is a token bucket.
type tokens struct {
	n  float64
	at time.Time
}

func (t *tokens) take(now time.Time, rate, burst float64) bool {
	if d := now.Sub(t.at); d > 0 {
		t.n = min(burst, t.n+d.Seconds()*rate)
		t.at = now
	}
	if t.n < 1 {
		return false
	}
	t.n--
	return true
}

// ErrClosed is returned after Close.
var ErrClosed = errors.New("relaynet: socket closed")

// NewSock wraps udp; priv is the node's WireGuard private key, which
// authenticates punch probes. Call SetRelay before relayed traffic flows.
func NewSock(udp *net.UDPConn, priv wireguard.PrivateKey) *Sock {
	s := &Sock{udp: udp, priv: Key(priv), self: Key(priv.Public()), in: make(chan inPacket, 256), closed: make(chan struct{}),
		probes: map[[relayproto.TxIDLen]byte]probe{}, punchKeys: map[Key][]byte{},
		seen: map[Key]*relayproto.Replay{}, lastMs: map[Key]uint64{}, ackPeer: map[Key]*tokens{}, ackSrc: map[netip.Addr]*tokens{}}
	go s.read()
	return s
}

// SetRelay connects the socket to the relay manager and path selector.
func (s *Sock) SetRelay(rel *Manager, paths *Paths) {
	s.mu.Lock()
	s.rel, s.paths = rel, paths
	s.mu.Unlock()
	if paths != nil {
		// These peers can be found by punch probes: this socket sends and
		// answers them.
		paths.mu.Lock()
		paths.punches = true
		paths.mu.Unlock()
	}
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

// A read of the socket that fails is tried again after a pause that doubles
// up to maxReadPause, and after readFailuresFatal in a row the owner is
// told (SetOnFatal). The first failure used to close the socket for good,
// whatever it was, and the device above it then read a closed socket in a
// loop (findings P11).
const (
	readPause         = 10 * time.Millisecond
	maxReadPause      = time.Second
	readFailuresFatal = 8
)

// SetOnFatal sets what is called, once and on its own goroutine, when
// reading the socket keeps failing: nothing arrives any more, and the
// owner should replace the socket and the device on it (it may close this
// one from f). Without it the socket closes itself at that point, and the
// device's reads fail.
func (s *Sock) SetOnFatal(f func(error)) {
	s.mu.Lock()
	s.onFatal = f
	s.mu.Unlock()
}

func (s *Sock) read() {
	buf := make([]byte, 65535)
	fails := 0
	for {
		n, from, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			fails++
			if !s.readFailed(err, fails) {
				return
			}
			continue
		}
		fails = 0
		s.received(buf[:n], from)
	}
}

// readFailed is called after the fails-th failed read in a row. It waits
// before the next try and reports whether there is to be one.
func (s *Sock) readFailed(err error, fails int) bool {
	select {
	case <-s.closed:
		return false
	default:
	}
	if fails == readFailuresFatal {
		s.mu.Lock()
		f, told := s.onFatal, s.fatal
		s.fatal = true
		s.mu.Unlock()
		if f == nil {
			s.Close() // nobody to tell: the device's reads fail from here on
			return false
		}
		if !told {
			// On its own goroutine: the owner will close this socket.
			go f(fmt.Errorf("relaynet: reading the socket: %w", err))
		}
	}
	t := time.NewTimer(min(readPause<<min(fails-1, 10), maxReadPause))
	defer t.Stop()
	select {
	case <-s.closed:
		return false
	case <-t.C:
		return true
	}
}

// received takes one datagram that arrived on the socket.
func (s *Sock) received(b []byte, from netip.AddrPort) {
	// A virtual address stands for a peer reached through a relay, and
	// only what a relay delivered may have one for its source (Deliver).
	// A datagram that arrives with one was sent by someone on this
	// network who wrote it there, to be taken for that peer's relayed
	// traffic: the device accepts a relayed peer's packets by that address.
	if IsVirtual(from) {
		return
	}
	if relayproto.IsFrame(b) {
		s.handleControl(b, from)
		return
	}
	s.push(append([]byte(nil), b...), from)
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
		// Answer only current peers, and only with a valid MAC: anyone
		// else (scanners, v0.2.1 nodes' unauthenticated probes) gets
		// nothing, in particular not our WireGuard key. A peer on v0.5.8
		// or later sends Punch2: this form from it is a copy of an old
		// probe, which stays valid for as long as the keys do.
		peer, tx, err := relayproto.ParsePunch(b)
		_, paths := s.relays()
		if err != nil || paths == nil || paths.peerInfo(peer).Punch2 {
			return
		}
		if k := s.punchKey(peer); k != nil && relayproto.CheckMAC(k, b) {
			s.ack(k, peer, tx, from, time.Now())
		}
	case relayproto.TypePunch2:
		// The tag says which peer this claims to be from; the MAC, with
		// that pair's key, that it is. Then its time: close to our clock,
		// and a value not answered before, so a copy gets nothing.
		tag, ms, tx, err := relayproto.ParsePunch2(b)
		if err != nil {
			return
		}
		now := time.Now()
		peer, ok := s.peerOfTag(tag, now)
		if !ok {
			return
		}
		k := s.punchKey(peer)
		if k == nil || !relayproto.CheckMAC(k, b) {
			return
		}
		if d := int64(ms) - now.UnixMilli(); d > int64(relayproto.PunchWindow/time.Millisecond) || -d > int64(relayproto.PunchWindow/time.Millisecond) {
			return
		}
		s.mu.Lock()
		w := s.seen[peer]
		if w == nil {
			if len(s.seen) >= 4096 { // peers come and go
				clear(s.seen)
			}
			w = &relayproto.Replay{}
			s.seen[peer] = w
		}
		fresh := w.Accept(ms)
		s.mu.Unlock()
		if fresh {
			s.ack(k, peer, tx, from, now)
		}
	case relayproto.TypePunchAck:
		tx, _, err := relayproto.ParsePunchAck(b)
		if err != nil {
			return
		}
		s.mu.Lock()
		pr, ok := s.probes[tx]
		paths := s.paths
		s.mu.Unlock()
		// Only answers to our own probes, from where we sent them, and
		// MAC'd by the peer we probed.
		if !ok || pr.to != from || paths == nil {
			return
		}
		if k := s.punchKey(pr.peer); k == nil || !relayproto.CheckMAC(k, b) {
			return
		}
		s.mu.Lock()
		delete(s.probes, tx)
		s.mu.Unlock()
		paths.Confirmed(pr.peer, from)
	default:
		if rel, _ := s.relays(); rel != nil {
			rel.HandleUDP(b, from)
		}
	}
}

// ack answers an authenticated probe from peer, within the pace of that
// peer and of the address the answer goes to, and tells the path selector
// that the peer is looking for a direct path.
func (s *Sock) ack(key []byte, peer Key, tx [relayproto.TxIDLen]byte, from netip.AddrPort, now time.Time) {
	src := from.Addr()
	if src.Is6() {
		p, _ := src.Prefix(64)
		src = p.Addr()
	}
	s.mu.Lock()
	tp := s.ackPeer[peer]
	if tp == nil {
		if len(s.ackPeer) >= 4096 {
			clear(s.ackPeer)
		}
		tp = &tokens{n: ackPeerBurst, at: now}
		s.ackPeer[peer] = tp
	}
	ts := s.ackSrc[src]
	if ts == nil {
		if len(s.ackSrc) >= maxAckSources {
			// Full of sources a replayed probe named: those whose bucket
			// has refilled go; if none has, this one waits.
			for a, t := range s.ackSrc {
				if t.n+now.Sub(t.at).Seconds()*ackSrcRate >= ackSrcBurst {
					delete(s.ackSrc, a)
				}
			}
		}
		if len(s.ackSrc) < maxAckSources {
			ts = &tokens{n: ackSrcBurst, at: now}
			s.ackSrc[src] = ts
		}
	}
	ok := ts != nil && tp.take(now, ackPeerRate, ackPeerBurst) && ts.take(now, ackSrcRate, ackSrcBurst)
	paths := s.paths
	s.mu.Unlock()
	if !ok {
		return
	}
	s.udp.WriteToUDPAddrPort(relayproto.PunchAck(key, tx, from), from)
	if paths != nil {
		paths.probed(peer, now)
	}
}

// peerOfTag finds the current peer whose Punch2 probes carry tag now. The
// table (every peer's tag for this epoch and the ones next to it, for
// clocks that differ) is built when the peers or the epoch change, never
// per packet.
func (s *Sock) peerOfTag(tag [relayproto.PunchTagLen]byte, now time.Time) (Key, bool) {
	_, paths := s.relays()
	if paths == nil {
		return Key{}, false
	}
	keys, gen := paths.keys()
	epoch := relayproto.PunchEpochOf(now)
	s.mu.Lock()
	stale := !s.tagsSet || s.tagsGen != gen || s.tagsEpoch != epoch
	s.mu.Unlock()
	if stale {
		tags := make(map[[relayproto.PunchTagLen]byte]Key, 3*len(keys))
		for _, peer := range keys {
			k := s.punchKey(peer)
			if k == nil {
				continue
			}
			for e := epoch - 1; e <= epoch+1; e++ {
				tags[relayproto.PunchTag(k, e, peer)] = peer
			}
		}
		s.mu.Lock()
		s.tags, s.tagsGen, s.tagsEpoch, s.tagsSet = tags, gen, epoch, true
		s.mu.Unlock()
	}
	s.mu.Lock()
	peer, ok := s.tags[tag]
	s.mu.Unlock()
	return peer, ok
}

// punchKey returns the punch MAC key for peer, or nil if peer isn't a
// current peer.
func (s *Sock) punchKey(peer Key) []byte {
	_, paths := s.relays()
	if !paths.Has(peer) {
		return nil
	}
	s.mu.Lock()
	k, ok := s.punchKeys[peer]
	s.mu.Unlock()
	if ok {
		return k
	}
	k, err := relayproto.PunchKey(s.priv, s.self, peer)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	if len(s.punchKeys) >= 4096 { // peers come and go; keys are cheap to redo
		clear(s.punchKeys)
	}
	s.punchKeys[peer] = k
	s.mu.Unlock()
	return k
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

// Probe sends punch probes to a peer's direct candidates: Punch2 to a peer
// on v0.5.8 or later (PeerInfo.Punch2), which names a tag only that peer
// can read and the time, else Punch, which names this node's key.
func (s *Sock) Probe(peer Key, cands []netip.AddrPort) {
	now := time.Now()
	s.mu.Lock()
	for tx, p := range s.probes {
		if now.Sub(p.sent) > 30*time.Second {
			delete(s.probes, tx)
		}
	}
	s.mu.Unlock()
	key := s.punchKey(peer)
	if key == nil {
		return
	}
	_, paths := s.relays()
	tagged := paths != nil && paths.peerInfo(peer).Punch2
	var tag [relayproto.PunchTagLen]byte
	var ms uint64
	if tagged {
		tag = relayproto.PunchTag(key, relayproto.PunchEpochOf(now), s.self)
		// Every probe to a peer carries a later time than the one before:
		// the peer answers each value once.
		s.mu.Lock()
		ms = max(uint64(now.UnixMilli()), s.lastMs[peer]+1)
		if len(s.lastMs) >= 4096 {
			clear(s.lastMs)
		}
		s.lastMs[peer] = ms + uint64(len(cands))
		s.mu.Unlock()
	}
	for i, c := range cands {
		var tx [relayproto.TxIDLen]byte
		rand.Read(tx[:])
		s.mu.Lock()
		s.probes[tx] = probe{peer: peer, to: c, sent: now}
		s.mu.Unlock()
		if tagged {
			s.udp.WriteToUDPAddrPort(relayproto.Punch2(key, tag, ms+uint64(i), tx), c)
		} else {
			s.udp.WriteToUDPAddrPort(relayproto.Punch(key, s.self, tx), c)
		}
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
	rel, paths := s.relays()
	if IsVirtual(to) {
		if rel == nil {
			return 0, ErrNoRelay
		}
		peer, ok := paths.PeerOf(to)
		if !ok {
			return 0, ErrNoRelay
		}
		name, also, ok := paths.relayFor(peer, true)
		if !ok {
			return 0, ErrNoRelay
		}
		if also.IsValid() {
			// A try at a direct path: the same datagram goes there too
			// (see Paths.relayFor). Whether it arrives is the peer's to
			// show.
			s.udp.WriteToUDPAddrPort(b, also)
		}
		return len(b), rel.Send(name, peer, relayproto.ChannelWG, b)
	}
	if paths != nil {
		// The path selector goes by what is sent to a peer's endpoint, and
		// the datapath's counters leave handshake messages out.
		paths.noteSent(to, time.Now())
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
