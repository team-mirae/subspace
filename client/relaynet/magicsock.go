// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/client/meshtime"
	"github.com/team-mirae/subspace/core/ahead"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/udpio"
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

// A punch call is acted on (probes to the addresses it lists, and a call in
// answer) once every ten seconds per peer, three in a row at the most: a
// caller sends one per round of its search, thirty seconds apart or more.
const callRate, callBurst = 0.1, 3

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

	in      chan inPacket
	inBytes atomic.Int64 // what the datagrams in it take (queueBytes)
	closed  chan struct{}
	once    sync.Once

	batchMu sync.Mutex
	out     batch // what WriteBatch sends; batchMu

	date atomic.Pointer[func() time.Time] // SetDate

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
	seen      map[Key]*takenTimes
	lastMs    map[Key]uint64
	ackPeer   map[Key]*tokens
	ackSrc    map[netip.Addr]*tokens
	// Punch calls: where this node is (SetCallAddrs), which of a caller's
	// addresses are probed (SetCallFilter), the time values already taken
	// per caller and the pace calls are acted on.
	callAddrs  func(mappedOnly bool) []netip.AddrPort
	onExchange func(peer Key, frame []byte) // key-exchange frames (SetOnExchange)
	callFilter func([]netip.AddrPort) []netip.AddrPort
	callSeen   map[Key]*takenTimes
	callPace   map[Key]*tokens

	tests pathTests // tests of routes (pathtest.go)
	packs packs     // messages sent together in one datagram (packs.go)
}

type inPacket struct {
	b    *[]byte
	from netip.AddrPort
}

// inQueue is how many datagrams may wait for the device, and maxInBytes how
// much memory they may take: all of them in the usual buffers, or fewer
// larger ones (anyone can send this socket 64 KiB).
//
// One read of the socket can bring a thousand (package udpio: 16 messages
// of 64) while the device is still busy with the first, so the queue has
// room for more than that. The reader doesn't wait for room instead: the
// answers that show this node which relays and direct paths work arrive
// among the same datagrams, and would be held up, and in the end lost, with
// them whenever the device falls behind.
const (
	inQueue    = 2048
	maxInBytes = inQueue * inBufSize
)

// queueBytes is what a datagram of n bytes counts for in maxInBytes.
func queueBytes(n int) int64 { return int64(max(n, inBufSize)) }

// inBufSize fits every WireGuard datagram of a usual MTU. The queued
// datagrams' buffers are reused: one goes back to inPool once the device
// has read it, or when it is dropped, never while it is still queued.
// A larger datagram gets a buffer of its own that is not kept.
const inBufSize = 2048

var inPool = sync.Pool{New: func() any { b := make([]byte, 0, inBufSize); return &b }}

func queued(b []byte) *[]byte {
	if len(b) > inBufSize {
		c := append([]byte(nil), b...)
		return &c
	}
	bp := inPool.Get().(*[]byte)
	*bp = append((*bp)[:0], b...)
	return bp
}

func unqueued(bp *[]byte) {
	if cap(*bp) == inBufSize {
		inPool.Put(bp)
	}
}

type probe struct {
	peer Key
	to   netip.AddrPort
	sent time.Time
	rank int // Paths.rankOf of the address, among those probed with it
	// measure: the probe only asks whether the route answers, and how soon;
	// its answer is no reason to move the peer (Measure).
	measure bool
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
	s := &Sock{udp: udp, priv: Key(priv), self: Key(priv.Public()), in: make(chan inPacket, inQueue), closed: make(chan struct{}),
		probes: map[[relayproto.TxIDLen]byte]probe{}, punchKeys: map[Key][]byte{},
		seen: map[Key]*takenTimes{}, lastMs: map[Key]uint64{}, ackPeer: map[Key]*tokens{}, ackSrc: map[netip.Addr]*tokens{},
		callSeen: map[Key]*takenTimes{}, callPace: map[Key]*tokens{},
		tests: newPathTests()}
	s.out.w = udpio.NewWriter(udp)
	go s.read()
	return s
}

// punchWindow is relayproto.PunchWindow in the milliseconds punches carry.
// sentWindow is how far this node's clock must have been set back for its
// punches to go by it at once (nextMs): a little more, or a peer whose clock
// is ahead by a second would have taken the last one. takenWindow is how far
// ahead the times taken from a peer must be to be left behind (takeTime): in
// between, so that a correction by a second forgets nothing, and a peer whose
// times go back is heard. aheadWell is ahead.Well.
const (
	punchWindow = uint64(relayproto.PunchWindow / time.Millisecond)
	sentWindow  = punchWindow + 10_000
	takenWindow = punchWindow + 5_000
	aheadWell   = uint64(ahead.Well / time.Millisecond)
)

// SetDate sets the clock punches are dated by, and the peers' held against
// (client/meshtime). Without it that is the system's.
func (s *Sock) SetDate(f func() time.Time) { s.date.Store(&f) }

// Date is that clock's time.
func (s *Sock) Date() time.Time {
	if f := s.date.Load(); f != nil {
		return (*f)()
	}
	return time.Now()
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
	in := udpio.NewReader(s.udp, 65535)
	fails := 0
	for {
		if err := in.Read(s.received); err != nil {
			fails++
			if !s.readFailed(err, fails) {
				return
			}
			continue
		}
		fails = 0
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
		if relayproto.Type(b) == relayproto.TypePack {
			s.unpack(b, from)
			return
		}
		s.handleControl(b, from)
		return
	}
	if relayproto.IsCompact(b) { // no WireGuard message starts so
		if rel, _ := s.relays(); rel != nil {
			rel.HandleUDP(b, from)
		}
		return
	}
	if isExchange(b) {
		s.exchange(b, from)
		return
	}
	s.push(b, from)
}

// isExchange reports whether b is a frame of the key exchange (client/pq):
// "SQ" and a version. WireGuard's messages begin with a type from 1 to 4,
// the relay protocol's with "SR".
func isExchange(b []byte) bool { return len(b) > 3 && b[0] == 'S' && b[1] == 'Q' }

// SetOnExchange sets what takes the key-exchange frames that arrive on this
// socket from the direct path WireGuard has with a peer (api.PeerCapPQWGPort).
// It is called on the socket's reader: it must not block, and frame is only
// good during the call. Without it, and from any other address, such a frame
// is dropped: WireGuard has no use for it.
func (s *Sock) SetOnExchange(f func(peer Key, frame []byte)) {
	s.mu.Lock()
	s.onExchange = f
	s.mu.Unlock()
}

// exchange hands on a key-exchange frame that came from the address one
// peer's WireGuard session is at. That address says which way the frame
// came, not whose it is, which is for the exchange's own checks: anyone can
// write a source address. What it does is keep everybody else out before
// anything is done with the frame.
func (s *Sock) exchange(b []byte, from netip.AddrPort) {
	s.mu.Lock()
	f, paths := s.onExchange, s.paths
	s.mu.Unlock()
	if f == nil || paths == nil {
		return
	}
	if peer, ok := paths.directPeer(netip.AddrPortFrom(from.Addr().Unmap(), from.Port())); ok {
		f(peer, b)
	}
}

// SendExchange sends a key-exchange frame to peer on the direct path
// WireGuard has with it, from WireGuard's own port. It reports false, and
// sends nothing, when there is no such path. The frame doesn't count as a
// send for path selection, like one through a relay (Paths.relayFor):
// WireGuard isn't who would hear the answer.
func (s *Sock) SendExchange(peer Key, frame []byte) bool {
	_, paths := s.relays()
	if paths == nil {
		return false
	}
	to, ok := paths.Direct(peer)
	if !ok {
		return false
	}
	s.udp.WriteToUDPAddrPort(frame, to)
	return true
}

// push queues a copy of b for the device to read. It never waits: with the
// queue full b is dropped, like a busy socket would.
func (s *Sock) push(b []byte, from netip.AddrPort) {
	size := queueBytes(len(b))
	if s.inBytes.Add(size) > maxInBytes {
		s.inBytes.Add(-size)
		return
	}
	bp := queued(b)
	select {
	case s.in <- inPacket{bp, from}:
		return
	case <-s.closed:
	default:
	}
	s.inBytes.Add(-size)
	unqueued(bp)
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
			s.ack(k, peer, tx, from, time.Now(), false)
		}
	case relayproto.TypePunch2:
		// The tag says which peer this claims to be from; the MAC, with
		// that pair's key, that it is. Then its time: close to our clock,
		// and a value not answered before, so a copy gets nothing.
		tag, ms, tx, err := relayproto.ParsePunch2(b)
		if err != nil {
			return
		}
		date := s.Date()
		peer, ok := s.peerOfTag(tag, date)
		if !ok {
			return
		}
		k := s.punchKey(peer)
		if k == nil || !relayproto.CheckMAC(k, b) {
			return
		}
		s.mu.Lock()
		fresh := takeTime(s.seen, peer, ms, meshtime.Millis(date))
		s.mu.Unlock()
		if fresh {
			s.ack(k, peer, tx, from, time.Now(), true)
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
		now := time.Now()
		paths.answered(pr.peer, from, now.Sub(pr.sent), now)
		if !pr.measure {
			paths.confirmed(pr.peer, from, pr.rank)
		}
	case relayproto.TypePathMsg:
		s.handlePathMsg(b, from)
	case relayproto.TypePathData:
		s.handlePathData(b)
	default:
		if rel, _ := s.relays(); rel != nil {
			rel.HandleUDP(b, from)
		}
	}
}

// ack answers an authenticated probe from peer, within the pace of that
// peer and of the address the answer goes to, and tells the path selector
// that the peer is looking for a direct path. If the path selector has a
// use for the address the probe came from (Paths.reflexive), it is probed
// in turn, in the form the peer used (tagged: Punch2), unless a probe is
// on its way there already.
func (s *Sock) ack(key []byte, peer Key, tx [relayproto.TxIDLen]byte, from netip.AddrPort, now time.Time, tagged bool) {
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
	if paths == nil {
		return
	}
	paths.probed(peer, now)
	if !paths.reflexive(peer, from) {
		return
	}
	s.mu.Lock()
	for _, p := range s.probes {
		if p.peer == peer && p.to == from && now.Sub(p.sent) < reprobeAfter {
			ok = false
			break
		}
	}
	s.mu.Unlock()
	if ok {
		s.probe(peer, []netip.AddrPort{from}, tagged, false)
	}
}

// reprobeAfter is how long a probe sent to an address stands for one that
// a peer's probe from there would ask for.
const reprobeAfter = 5 * time.Second

// peerOfTag finds the current peer whose Punch2 probes carry tag now. The
// table (every peer's tag for this epoch and the ones next to it, for
// clocks that differ) is built when the peers or the epoch change, never
// per packet.
func (s *Sock) peerOfTag(tag [relayproto.PunchTagLen]byte, date time.Time) (Key, bool) {
	_, paths := s.relays()
	if paths == nil {
		return Key{}, false
	}
	keys, gen := paths.keys()
	epoch := relayproto.PunchEpochOf(date)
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
			// (Not e <= epoch+1: before epoch 0 comes 2^64-1.)
			for _, e := range [3]uint64{epoch - 1, epoch, epoch + 1} {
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

// Deliver takes what a relay forwarded from src on the WireGuard channel.
// A WireGuard datagram is injected: it appears to WireGuard as coming from
// src's virtual address, or from its punched direct address once we
// switched to it (see Paths.DeliverFrom). A frame of the relay protocol is
// a punch call (called) or one this release doesn't know, and never the
// device's to read.
func (s *Sock) Deliver(src Key, payload []byte) {
	_, paths := s.relays()
	if paths == nil {
		return
	}
	if relayproto.IsFrame(payload) {
		if relayproto.Type(payload) == relayproto.TypePunchCall {
			s.called(src, payload)
		}
		return
	}
	s.push(payload, paths.DeliverFrom(src))
}

// SetCallAddrs sets where the addresses of this node's punch calls come
// from: the addresses a peer may reach it at, best first (its interfaces',
// the mappings relays showed it), or with mappedOnly the mappings alone
// (PeerInfo.MappedOnly).
// Without it no call is sent or answered with one.
func (s *Sock) SetCallAddrs(f func(mappedOnly bool) []netip.AddrPort) {
	s.mu.Lock()
	s.callAddrs = f
	s.mu.Unlock()
}

// SetCallFilter sets what keeps, of the addresses a caller lists, those
// this node may send a probe to (not the mesh's own, not another peer's
// relay address). Without it calls are not acted on.
func (s *Sock) SetCallFilter(f func([]netip.AddrPort) []netip.AddrPort) {
	s.mu.Lock()
	s.callFilter = f
	s.mu.Unlock()
}

// Call sends peer a punch call through the relay its datagrams take: "probe
// me at these addresses" (relayproto.PunchCall, and Paths.Rounds for when).
// The answers to the peer's probes come from this socket like any other.
func (s *Sock) Call(peer Key) { s.call(peer, 0) }

func (s *Sock) call(peer Key, flags byte) {
	rel, paths := s.relays()
	s.mu.Lock()
	addrs := s.callAddrs
	s.mu.Unlock()
	key := s.punchKey(peer)
	if rel == nil || paths == nil || addrs == nil || key == nil {
		return
	}
	// A gate host that the map gives none of this node's addresses is told
	// none of its interfaces' here either (PeerInfo.MappedOnly): a call,
	// which this node sends unasked while the peer is on a relay and in
	// answer to any call of the peer's, handed a host on the public
	// internet the addresses of the node's LAN, bridges and other tunnels
	// (round 10). Any other peer that may only answer gets them: it may be
	// behind a NAT on this node's own network, where only they lead.
	list := addrs(paths.peerInfo(peer).MappedOnly)
	if len(list) > relayproto.MaxCallAddrs {
		list = list[:relayproto.MaxCallAddrs]
	}
	if len(list) == 0 {
		return
	}
	name, _, ok := paths.relayFor(peer, false, time.Now())
	if !ok {
		return
	}
	date := s.Date()
	s.mu.Lock()
	ms := s.nextMs(peer, date, 1)
	s.mu.Unlock()
	f, err := relayproto.PunchCall(relayproto.PunchCallKey(key, s.self), ms, flags, list)
	if err != nil {
		return
	}
	rel.Send(name, peer, relayproto.ChannelWG, f)
}

// nextMs takes n time values for frames to peer: each frame to a peer
// carries a later one than the frame before, and the peer takes each value
// once. Values the peer refused for being too far ahead of its clock, from
// when this node's was, are left behind. s.mu is held.
func (s *Sock) nextMs(peer Key, date time.Time, n int) uint64 {
	ms := meshtime.Next(meshtime.Millis(date), s.lastMs[peer], sentWindow)
	if len(s.lastMs) >= 4096 {
		clear(s.lastMs)
	}
	s.lastMs[peer] = ms + uint64(n) - 1
	return ms
}

// takenTimes are the times taken from one peer: a window up to the latest,
// and apart from it those that were well ahead of this node's clock, which
// would have the window leave out what the peer sends next (core/ahead).
type takenTimes struct {
	relayproto.Replay
	ahead ahead.Times[uint64]
}

// takeTime reports whether a frame of peer's dated ms is to be acted on, now
// being this node's time: whether it is within the window of that, and no
// frame of the peer's with that time was taken before (seen has the times
// taken).
//
// Times taken while this node's clock was far ahead are still to come once it
// is right, and would keep out all the peer sends until then. They are
// dropped for the end of the window, which comes after every time taken when
// the clock was right, and the peer is heard again within two minutes. The
// price: a frame from while the clock was ahead can be taken once more when
// its time comes, if the peer has sent nothing later by then. (What for? One
// more answer to a probe, or a call that has this node probe the addresses
// the peer was at. It keeps the peer's own out for no more than ahead.Well.)
func takeTime(seen map[Key]*takenTimes, peer Key, ms, now uint64) bool {
	if !meshtime.Near(ms, now, punchWindow) {
		return false
	}
	w := seen[peer]
	if w == nil {
		if len(seen) >= 4096 { // peers come and go
			clear(seen)
		}
		w = &takenTimes{}
		seen[peer] = w
	}
	if last := w.Last(); last > now+takenWindow {
		w.ahead.Add(last)
		w.Restart(now + punchWindow)
	}
	if last := w.ahead.Passed(now - min(now, punchWindow)); last > 0 {
		w.Pass(last)
	}
	switch {
	case w.ahead.Has(ms):
		return false
	case ms > now+aheadWell && ms > w.Last():
		w.ahead.Add(ms)
		return true
	}
	return w.Accept(ms)
}

// called takes a punch call a relay delivered as src's. A relay can name
// any peer as the sender: what says the call is src's is that it opens
// under the key only src and this node can derive, for calls src sends.
// Then its time, like a Punch2's: close to our clock, and a value not taken
// before.
//
// What a call makes this node do is send probes to the addresses it lists,
// which the map would have this node do for any peer it may open
// connections to; a call asks it of a node that may only answer the caller
// too. So the same addresses are left out as from a map's candidates
// (SetCallFilter), and calls are paced per caller.
func (s *Sock) called(src Key, b []byte) {
	_, paths := s.relays()
	s.mu.Lock()
	filter, mine := s.callFilter, s.callAddrs
	s.mu.Unlock()
	key := s.punchKey(src) // nil: no current peer
	if paths == nil || filter == nil || key == nil {
		return
	}
	now, date := time.Now(), meshtime.Millis(s.Date())
	ms, err := relayproto.PunchCallTime(b)
	if err != nil || !meshtime.Near(ms, date, punchWindow) {
		return
	}
	_, flags, addrs, err := relayproto.ParsePunchCall(b, relayproto.PunchCallKey(key, src))
	if err != nil {
		return
	}
	s.mu.Lock()
	tp := s.callPace[src]
	if tp == nil {
		if len(s.callPace) >= 4096 {
			clear(s.callPace)
		}
		tp = &tokens{n: callBurst, at: now}
		s.callPace[src] = tp
	}
	ok := takeTime(s.callSeen, src, ms, date) && tp.take(now, callRate, callBurst)
	s.mu.Unlock()
	if !ok {
		return
	}
	paths.called(src, now)
	// The caller understands calls, so it takes Punch2, whatever the map
	// says of it (it says nothing of a peer this node may only answer).
	if addrs = filter(addrs); len(addrs) > 0 {
		s.probe(src, addrs, true, false)
	}
	if flags&relayproto.CallAnswer == 0 && mine != nil {
		// Its own probes may only get in where ours went out a moment ago:
		// it is told where to send them now.
		s.call(src, relayproto.CallAnswer)
	}
}

// Probe sends punch probes to a peer's direct candidates, the best first:
// Punch2 to a peer on v0.5.8 or later (PeerInfo.Punch2), which names a tag
// only that peer can read and the time, else Punch, which names this
// node's key.
func (s *Sock) Probe(peer Key, cands []netip.AddrPort) {
	_, paths := s.relays()
	s.probe(peer, cands, paths != nil && paths.peerInfo(peer).Punch2, false)
}

// Measure sends punch probes on routes to a peer to see which answer, and how
// soon (Paths.RouteRounds, Paths.Routes). Unlike Probe it moves nothing: where
// the peer goes is for its order to say, if it has one. They are Punch2s for
// every peer: the older form shows this node's key to whoever is on the way,
// and a peer that takes only that goes without being measured.
func (s *Sock) Measure(peer Key, routes []netip.AddrPort) { s.probe(peer, routes, true, true) }

// probe sends the probes, in the form said (tagged: Punch2). Each is
// remembered with its rank (Paths.rankOf), for choosing among the addresses
// that answer.
func (s *Sock) probe(peer Key, cands []netip.AddrPort, tagged, measure bool) {
	now := time.Now()
	s.mu.Lock()
	for tx, p := range s.probes {
		if now.Sub(p.sent) > 30*time.Second {
			delete(s.probes, tx)
		}
	}
	s.mu.Unlock()
	key := s.punchKey(peer)
	_, paths := s.relays()
	if key == nil || paths == nil {
		return
	}
	var tag [relayproto.PunchTagLen]byte
	var ms uint64
	if tagged {
		date := s.Date()
		tag = relayproto.PunchTag(key, relayproto.PunchEpochOf(date), s.self)
		// Every probe to a peer carries a later time than the one before:
		// the peer answers each value once.
		s.mu.Lock()
		ms = s.nextMs(peer, date, len(cands)+1)
		s.mu.Unlock()
	}
	for i, c := range cands {
		var tx [relayproto.TxIDLen]byte
		rand.Read(tx[:])
		s.mu.Lock()
		s.probes[tx] = probe{peer: peer, to: c, sent: time.Now(), rank: paths.rankOf(peer, c, i), measure: measure}
		s.mu.Unlock()
		paths.asked(peer, c, now)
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
		n := copy(b, *p.b)
		s.inBytes.Add(-queueBytes(len(*p.b)))
		unqueued(p.b)
		return n, p.from, nil
	case <-s.closed:
		return 0, netip.AddrPort{}, ErrClosed
	}
}

// WriteToUDPAddrPort implements wgdev.PacketConn: virtual addresses go
// through the peer's current relay.
func (s *Sock) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	rel, paths := s.relays()
	now := time.Now()
	if IsVirtual(to) {
		peer, name, also, err := relayPath(rel, paths, to, now)
		if err != nil {
			return 0, err
		}
		if also.IsValid() {
			s.udp.WriteToUDPAddrPort(b, also)
		}
		return len(b), rel.send(name, peer, relayproto.ChannelWG, b, now, rel.cfg.SendUDP)
	}
	if paths != nil {
		// The path selector goes by what is sent to a peer's endpoint, and
		// the datapath's counters leave handshake messages out.
		paths.noteSent(to, b, now)
	}
	if len(b) > 0 && b[0] != wireguard.MessageTransportType {
		s.noPacks(to)
	}
	return s.udp.WriteToUDPAddrPort(b, to)
}

// relayPath is the way of a WireGuard datagram for the virtual address to:
// the peer it stands for and the relay to send it through. also, if valid,
// is a try at a direct path: the same datagram goes there too (see
// Paths.relayFor). Whether it arrives is the peer's to show.
func relayPath(rel *Manager, paths *Paths, to netip.AddrPort, now time.Time) (peer Key, name string, also netip.AddrPort, err error) {
	if rel == nil {
		return peer, "", also, ErrNoRelay
	}
	peer, ok := paths.PeerOf(to)
	if ok {
		name, also, ok = paths.relayFor(peer, true, now)
	}
	if !ok {
		return peer, "", netip.AddrPort{}, ErrNoRelay
	}
	return peer, name, also, nil
}

// batch is the datagrams one WriteBatch puts on the socket. frames holds
// those made for it, the relay's, whose buffers are used again.
type batch struct {
	w      *udpio.Writer
	ds     []udpio.Datagram
	of     []int // which of the caller's datagrams each is; -1: a copy sent beside it
	frames [][]byte
	// What becomes of ds where packs are taken (pack): the datagrams, which of
	// them each of ds is in, and the packs' memory.
	ps    []udpio.Datagram
	in    []int
	packs [][]byte
}

func (b *batch) add(d []byte, to netip.AddrPort, of int) {
	b.ds, b.of = append(b.ds, udpio.Datagram{B: d, Addr: to}), append(b.of, of)
}

// addFrame is add for a datagram that is not the batch's to keep.
func (b *batch) addFrame(d []byte, to netip.AddrPort, of int) {
	i := len(b.ds)
	for len(b.frames) <= i {
		b.frames = append(b.frames, nil)
	}
	b.frames[i] = append(b.frames[i][:0], d...)
	b.add(b.frames[i], to, of)
}

// Batches implements wgdev.BatchConn. Where the system has no batches there are
// still packs.
func (s *Sock) Batches() bool { return true }

// WriteBatch implements wgdev.BatchConn: it does for each datagram what
// WriteToUDPAddrPort does, and puts what goes out over UDP on the socket
// together, relayed and direct.
func (s *Sock) WriteBatch(ds []udpio.Datagram) {
	rel, paths := s.relays()
	now := time.Now()
	s.batchMu.Lock()
	defer s.batchMu.Unlock()
	o := &s.out
	for i := range ds {
		d := &ds[i]
		if !IsVirtual(d.Addr) {
			if paths != nil {
				paths.noteSent(d.Addr, d.B, now)
			}
			o.add(d.B, d.Addr, i)
			continue
		}
		var peer Key
		var name string
		var also netip.AddrPort
		if peer, name, also, d.Err = relayPath(rel, paths, d.Addr, now); d.Err != nil {
			continue
		}
		if also.IsValid() {
			o.add(d.B, also, -1)
		}
		d.Err = rel.send(name, peer, relayproto.ChannelWG, d.B, now, func(f []byte, to netip.AddrPort) error {
			o.addFrame(f, to, i)
			return nil
		})
	}
	s.send(o, now)
	for i, of := range o.of {
		if of >= 0 {
			ds[of].Err = o.ds[i].Err
		}
	}
	clear(o.ds) // the caller's again
	o.ds, o.of = o.ds[:0], o.of[:0]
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
