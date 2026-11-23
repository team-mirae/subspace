// SPDX-License-Identifier: BSD-2-Clause

// Package wgdev is the userspace WireGuard device (docs/spec.md §2, §1a):
// the datapath on macOS (utun) and the Linux fallback (/dev/net/tun) when
// kernel WireGuard is unavailable. It drives the protocol engine in
// core/wireguard: cryptokey routing, per-peer sessions, the timer state
// machine (rekey, retransmit, keepalive, expiry) and endpoint roaming. An
// optional filter hook enforces policy on decrypted inbound packets before
// they reach the OS (spec §4).
package wgdev

import (
	"crypto/rand"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// TUN is the OS packet interface (utun, /dev/net/tun, or a test pipe).
// Read and Write move one IP packet each.
type TUN interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Close() error
}

// Filter decides whether a decrypted inbound packet from peer may be
// delivered (inbound=true), and records outbound packets for connection
// tracking (inbound=false; the return value is ignored).
type Filter func(peer wireguard.PublicKey, pkt []byte, inbound bool) bool

// PeerConfig describes one peer.
type PeerConfig struct {
	PublicKey  wireguard.PublicKey
	PSK        wireguard.PresharedKey
	Endpoint   netip.AddrPort // may be zero until learned
	AllowedIPs []netip.Prefix
	Keepalive  time.Duration // persistent keepalive, 0 = off
}

// PeerStats reports a peer's state.
type PeerStats struct {
	PublicKey     wireguard.PublicKey
	Endpoint      netip.AddrPort
	LastHandshake time.Time
	RxBytes       uint64
	TxBytes       uint64
}

// Device is a running userspace WireGuard interface.
type Device struct {
	local  *wireguard.Local
	conn   PacketConn
	tun    TUN
	log    *slog.Logger
	filter Filter

	loadMu    sync.Mutex
	loadStart time.Time
	loadCount int

	// Lock order: mu, then a peer's mu, then idxMu. idxMu is a leaf: nothing
	// else is taken while it is held, so the session code can retire an
	// index with the peer locked. (When the index table shared mu, that
	// inverted the order against Stats and SetPeers and hung the device.)
	mu    sync.RWMutex
	peers map[wireguard.PublicKey]*peer

	idxMu   sync.RWMutex
	byIndex map[uint32]*peer

	closed    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

const (
	maxQueued     = 64
	tickInterval  = 250 * time.Millisecond
	maxPacketSize = 65535
)

type peer struct {
	d   *Device
	cfg PeerConfig
	hs  *wireguard.Peer

	mu                 sync.Mutex
	endpoint           netip.AddrPort
	current, previous  *wireguard.Keypair
	next               *wireguard.Keypair // responder side, awaiting confirmation
	queue              [][]byte
	handshakeStarted   time.Time // first attempt of the current handshake
	lastInitiation     time.Time
	pendingIndex       uint32
	lastHandshake      time.Time
	lastSent, lastRecv time.Time
	rx, tx             uint64
}

// PacketConn is the device's datagram socket. A plain *net.UDPConn works;
// client/magicsock wraps one to add relayed paths, which appear to the
// device as ordinary endpoints (so WireGuard roaming moves a peer between
// direct and relayed paths without touching sessions).
type PacketConn interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	LocalAddr() net.Addr
	Close() error
}

// New starts a device bound to a UDP listen address, reading from tun.
func New(priv wireguard.PrivateKey, listen netip.AddrPort, tun TUN, filter Filter, log *slog.Logger) (*Device, error) {
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(listen))
	if err != nil {
		return nil, err
	}
	d, err := NewWithConn(priv, conn, tun, filter, log)
	if err != nil {
		conn.Close()
	}
	return d, err
}

// NewWithConn starts a device on an existing socket.
func NewWithConn(priv wireguard.PrivateKey, conn PacketConn, tun TUN, filter Filter, log *slog.Logger) (*Device, error) {
	l, err := wireguard.NewLocal(priv)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	d := &Device{local: l, conn: conn, tun: tun, log: log, filter: filter,
		peers: map[wireguard.PublicKey]*peer{}, byIndex: map[uint32]*peer{}, closed: make(chan struct{})}
	d.wg.Add(3)
	go d.readUDP()
	go d.readTUN()
	go d.timers()
	return d, nil
}

// Port returns the UDP port the device listens on.
func (d *Device) Port() uint16 { return uint16(d.conn.LocalAddr().(*net.UDPAddr).Port) }

// Public returns the device's public key.
func (d *Device) Public() wireguard.PublicKey { return d.local.Public() }

// Close stops the device and wipes session state.
func (d *Device) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
		d.conn.Close()
		d.tun.Close()
	})
	d.wg.Wait()
	return nil
}

// SetPeers replaces the peer set. Peers whose public key is unchanged keep
// their sessions; their PSK, endpoint (if given) and allowed IPs update.
func (d *Device) SetPeers(cfgs []PeerConfig) {
	d.mu.Lock()
	defer d.mu.Unlock()
	keep := map[wireguard.PublicKey]bool{}
	for _, c := range cfgs {
		keep[c.PublicKey] = true
		p, ok := d.peers[c.PublicKey]
		if !ok {
			p = &peer{d: d, hs: d.local.NewPeer(c.PublicKey)}
			d.peers[c.PublicKey] = p
		}
		p.mu.Lock()
		p.cfg = c
		// Keep an endpoint learned by roaming while sessions are fresh; take
		// the map's otherwise.
		if c.Endpoint.IsValid() && (!p.endpoint.IsValid() || p.lastHandshake.IsZero() || time.Since(p.lastHandshake) > 3*time.Minute) {
			p.endpoint = c.Endpoint
		}
		p.mu.Unlock()
		p.hs.SetPresharedKey(c.PSK)
	}
	for k, p := range d.peers {
		if !keep[k] {
			// Drop session state now rather than leaving it to the GC.
			p.mu.Lock()
			p.current, p.previous, p.next, p.queue = nil, nil, nil, nil
			p.mu.Unlock()
			delete(d.peers, k)
			d.idxMu.Lock()
			for idx, q := range d.byIndex {
				if q == p {
					delete(d.byIndex, idx)
				}
			}
			d.idxMu.Unlock()
		}
	}
}

// SetPSK replaces one peer's pre-shared key for the next handshake (the
// post-quantum PSK rotation, spec §2). If rekey is true and this side has a
// session, a new handshake starts now so the new PSK takes effect.
func (d *Device) SetPSK(pub wireguard.PublicKey, psk wireguard.PresharedKey, rekey bool) bool {
	d.mu.RLock()
	p, ok := d.peers[pub]
	d.mu.RUnlock()
	if !ok {
		return false
	}
	p.hs.SetPresharedKey(psk)
	p.mu.Lock()
	p.cfg.PSK = psk
	p.mu.Unlock()
	if rekey {
		p.initiate(true)
	}
	return true
}

// SetEndpoint overrides a peer's endpoint (e.g. after NAT discovery).
func (d *Device) SetEndpoint(pub wireguard.PublicKey, ep netip.AddrPort) {
	d.mu.RLock()
	p, ok := d.peers[pub]
	d.mu.RUnlock()
	if ok {
		p.mu.Lock()
		p.endpoint = ep
		p.mu.Unlock()
	}
}

// Stats returns per-peer statistics.
func (d *Device) Stats() []PeerStats {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var out []PeerStats
	for k, p := range d.peers {
		p.mu.Lock()
		out = append(out, PeerStats{PublicKey: k, Endpoint: p.endpoint, LastHandshake: p.lastHandshake, RxBytes: p.rx, TxBytes: p.tx})
		p.mu.Unlock()
	}
	return out
}

// ---- outbound: TUN -> peer ----

func (d *Device) readTUN() {
	defer d.wg.Done()
	buf := make([]byte, maxPacketSize)
	for {
		n, err := d.tun.Read(buf)
		if err != nil {
			select {
			case <-d.closed:
				return
			default:
			}
			d.log.Debug("tun read", "err", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		pkt := buf[:n]
		dst, ok := dstAddr(pkt)
		if !ok {
			continue
		}
		p := d.route(dst)
		if p == nil {
			continue // no peer for this destination
		}
		if d.filter != nil {
			d.filter(p.hs.Remote(), pkt, false)
		}
		p.send(slices.Clone(pkt))
	}
}

// route finds the peer whose allowed IPs contain dst (longest prefix).
func (d *Device) route(dst netip.Addr) *peer {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var best *peer
	bestBits := -1
	for _, p := range d.peers {
		for _, pfx := range p.cfg.AllowedIPs {
			if pfx.Contains(dst) && pfx.Bits() > bestBits {
				best, bestBits = p, pfx.Bits()
			}
		}
	}
	return best
}

func (p *peer) usable(now time.Time) *wireguard.Keypair {
	kp := p.current
	if kp == nil || now.Sub(kp.Created) >= wireguard.RejectAfterTime || kp.SendCounter() >= wireguard.RejectAfterMessages-1 {
		return nil
	}
	return kp
}

func (p *peer) send(pkt []byte) {
	now := time.Now()
	p.mu.Lock()
	kp := p.usable(now)
	ep := p.endpoint
	if kp == nil || !ep.IsValid() {
		if len(p.queue) >= maxQueued {
			p.queue = p.queue[1:]
		}
		p.queue = append(p.queue, pkt)
		p.mu.Unlock()
		p.initiate(false)
		return
	}
	needRekey := kp.Initiator && now.Sub(kp.Created) >= wireguard.RekeyAfterTime || kp.SendCounter() >= wireguard.RekeyAfterMessages
	p.mu.Unlock()
	p.sealAndSend(kp, ep, pkt)
	if needRekey {
		p.initiate(false)
	}
}

func (p *peer) sealAndSend(kp *wireguard.Keypair, ep netip.AddrPort, pkt []byte) {
	msg, err := kp.Seal(nil, pkt)
	if err != nil {
		return
	}
	if _, err := p.d.conn.WriteToUDPAddrPort(msg, ep); err == nil {
		p.mu.Lock()
		p.lastSent = time.Now()
		p.tx += uint64(len(msg))
		p.mu.Unlock()
	}
}

// initiate sends a handshake initiation unless one was sent within
// RekeyTimeout (or force).
func (p *peer) initiate(force bool) {
	now := time.Now()
	p.mu.Lock()
	ep := p.endpoint
	if !ep.IsValid() || (!force && now.Sub(p.lastInitiation) < wireguard.RekeyTimeout) {
		p.mu.Unlock()
		return
	}
	if p.handshakeStarted.IsZero() {
		p.handshakeStarted = now
	}
	p.lastInitiation = now
	p.mu.Unlock()

	idx := p.d.newIndex(p)
	msg, err := p.hs.CreateInitiation(idx)
	if err != nil {
		p.d.log.Debug("create initiation", "err", err)
		return
	}
	p.mu.Lock()
	if p.pendingIndex != 0 {
		p.d.dropIndex(p.pendingIndex)
	}
	p.pendingIndex = idx
	p.mu.Unlock()
	if _, err := p.d.conn.WriteToUDPAddrPort(msg, ep); err == nil {
		p.mu.Lock()
		p.lastSent = now
		p.mu.Unlock()
	}
}

func (d *Device) newIndex(p *peer) uint32 {
	d.idxMu.Lock()
	defer d.idxMu.Unlock()
	for {
		var b [4]byte
		rand.Read(b[:])
		idx := binary.LittleEndian.Uint32(b[:])
		if _, used := d.byIndex[idx]; idx != 0 && !used {
			d.byIndex[idx] = p
			return idx
		}
	}
}

// dropIndex retires a session index. Callers may hold a peer's mu.
func (d *Device) dropIndex(idx uint32) {
	d.idxMu.Lock()
	delete(d.byIndex, idx)
	d.idxMu.Unlock()
}

// ---- inbound: UDP -> TUN ----

func (d *Device) readUDP() {
	defer d.wg.Done()
	buf := make([]byte, maxPacketSize)
	for {
		n, src, err := d.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-d.closed:
				return
			default:
			}
			continue
		}
		if n == 0 {
			continue
		}
		msg := buf[:n]
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		switch msg[0] {
		case wireguard.MessageInitiationType:
			d.handleInitiation(msg, src)
		case wireguard.MessageResponseType:
			d.handleResponse(msg, src)
		case wireguard.MessageCookieReplyType:
			if idx, ok := wireguard.ReceiverIndex(msg); ok {
				if p := d.peerByIndex(idx); p != nil {
					p.hs.ConsumeCookieReply(msg)
				}
			}
		case wireguard.MessageTransportType:
			d.handleTransport(msg, src)
		}
	}
}

func (d *Device) peerByIndex(idx uint32) *peer {
	d.idxMu.RLock()
	defer d.idxMu.RUnlock()
	return d.byIndex[idx]
}

func (d *Device) handleInitiation(msg []byte, src netip.AddrPort) {
	// Under load (a burst of initiations, e.g. a flood from spoofed
	// sources), demand a valid mac2: answer with a cookie reply bound to the
	// source address instead of doing the handshake's DH work.
	srcb := cookieSource(src)
	ok, needCookie := d.local.CheckMACs(msg, srcb, d.underLoad())
	if needCookie {
		if reply, err := d.local.CreateCookieReply(msg, srcb); err == nil {
			d.conn.WriteToUDPAddrPort(reply, src)
		}
		return
	}
	if !ok {
		return
	}
	var found *peer
	hp, err := d.local.ConsumeInitiation(msg, func(k wireguard.PublicKey) *wireguard.Peer {
		d.mu.RLock()
		defer d.mu.RUnlock()
		if p, ok := d.peers[k]; ok {
			found = p
			return p.hs
		}
		return nil
	})
	if err != nil || found == nil {
		return
	}
	p := found
	idx := d.newIndex(p)
	resp, kp, err := hp.CreateResponse(idx)
	if err != nil {
		d.dropIndex(idx)
		return
	}
	p.mu.Lock()
	if p.next != nil {
		d.dropIndex(p.next.LocalIndex)
	}
	p.next = kp
	p.endpoint = src // roaming: answer where the initiation came from
	p.mu.Unlock()
	if _, err := d.conn.WriteToUDPAddrPort(resp, src); err == nil {
		p.mu.Lock()
		p.lastSent = time.Now()
		p.mu.Unlock()
	}
}

func (d *Device) handleResponse(msg []byte, src netip.AddrPort) {
	idx, _ := wireguard.ReceiverIndex(msg)
	p := d.peerByIndex(idx)
	if p == nil {
		return
	}
	kp, err := p.hs.ConsumeResponse(msg)
	if err != nil {
		return
	}
	now := time.Now()
	p.mu.Lock()
	p.rotateIn(kp)
	p.pendingIndex = 0
	p.handshakeStarted = time.Time{}
	p.lastHandshake = now
	p.endpoint = src
	queue := p.queue
	p.queue = nil
	ep := p.endpoint
	p.mu.Unlock()
	if len(queue) == 0 {
		queue = [][]byte{nil} // keepalive, so the responder confirms the session
	}
	for _, pkt := range queue {
		p.sealAndSend(kp, ep, pkt)
	}
}

// rotateIn makes kp current and retires the old ones. Caller holds p.mu.
func (p *peer) rotateIn(kp *wireguard.Keypair) {
	if p.previous != nil {
		p.d.dropIndex(p.previous.LocalIndex)
	}
	p.previous, p.current = p.current, kp
}

func (d *Device) handleTransport(msg []byte, src netip.AddrPort) {
	idx, _ := wireguard.ReceiverIndex(msg)
	p := d.peerByIndex(idx)
	if p == nil {
		return
	}
	p.mu.Lock()
	var kp *wireguard.Keypair
	for _, k := range []*wireguard.Keypair{p.current, p.next, p.previous} {
		if k != nil && k.LocalIndex == idx {
			kp = k
		}
	}
	p.mu.Unlock()
	if kp == nil || time.Since(kp.Created) >= wireguard.RejectAfterTime {
		return
	}
	pt, err := kp.Open(nil, msg)
	if err != nil {
		return
	}
	now := time.Now()
	p.mu.Lock()
	if kp == p.next { // first packet from the initiator confirms the session
		p.next = nil
		p.rotateIn(kp)
		p.lastHandshake = now
		p.handshakeStarted = time.Time{}
	}
	p.endpoint = src // roaming
	p.lastRecv = now
	p.rx += uint64(len(msg))
	queue := p.queue
	p.queue = nil
	allowed := p.cfg.AllowedIPs
	p.mu.Unlock()
	for _, q := range queue {
		p.send(q)
	}
	if len(pt) == 0 {
		return // keepalive
	}
	pkt, ok := trimPacket(pt)
	if !ok {
		return
	}
	// Cryptokey routing: the inner source must be one of the peer's
	// allowed IPs, or the packet is dropped.
	srcIP, ok := srcAddr(pkt)
	if !ok || !slices.ContainsFunc(allowed, func(pfx netip.Prefix) bool { return pfx.Contains(srcIP) }) {
		return
	}
	if d.filter != nil && !d.filter(p.hs.Remote(), pkt, true) {
		return
	}
	d.tun.Write(pkt)
}

// ---- timers ----

func (d *Device) timers() {
	defer d.wg.Done()
	t := time.NewTicker(tickInterval)
	defer t.Stop()
	for {
		select {
		case <-d.closed:
			return
		case <-t.C:
		}
		d.mu.RLock()
		peers := make([]*peer, 0, len(d.peers))
		for _, p := range d.peers {
			peers = append(peers, p)
		}
		d.mu.RUnlock()
		now := time.Now()
		for _, p := range peers {
			p.tick(now)
		}
	}
}

func (p *peer) tick(now time.Time) {
	p.mu.Lock()
	// Give up a handshake after RekeyAttemptTime; drop queued packets.
	if !p.handshakeStarted.IsZero() && now.Sub(p.handshakeStarted) > wireguard.RekeyAttemptTime {
		p.handshakeStarted = time.Time{}
		p.queue = nil
	}
	retry := !p.handshakeStarted.IsZero() && now.Sub(p.lastInitiation) >= wireguard.RekeyTimeout
	// Expire sessions entirely after 3x RejectAfterTime (zeroize).
	for _, kp := range []**wireguard.Keypair{&p.current, &p.previous, &p.next} {
		if *kp != nil && now.Sub((*kp).Created) >= 3*wireguard.RejectAfterTime {
			p.d.dropIndex((*kp).LocalIndex)
			*kp = nil
		}
	}
	kp := p.usable(now)
	ep := p.endpoint
	// Passive keepalive: we received data but sent nothing for a while.
	keepalive := kp != nil && !p.lastRecv.IsZero() && p.lastRecv.After(p.lastSent) && now.Sub(p.lastSent) >= wireguard.KeepaliveTimeout
	// Persistent keepalive.
	if p.cfg.Keepalive > 0 && kp != nil && now.Sub(p.lastSent) >= p.cfg.Keepalive {
		keepalive = true
	}
	// Initiator rekey before the session ages out, even when idle traffic
	// keeps flowing only the other way.
	rekey := kp != nil && kp.Initiator && now.Sub(kp.Created) >= wireguard.RekeyAfterTime && p.handshakeStarted.IsZero()
	p.mu.Unlock()
	if retry || rekey {
		p.initiate(false)
	}
	if keepalive && ep.IsValid() {
		p.sealAndSend(kp, ep, nil)
	}
}

// ---- IP header helpers ----

func dstAddr(p []byte) (netip.Addr, bool) {
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(p[16:20])), true
	case len(p) >= 40 && p[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(p[24:40])), true
	}
	return netip.Addr{}, false
}

func srcAddr(p []byte) (netip.Addr, bool) {
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(p[12:16])), true
	case len(p) >= 40 && p[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(p[8:24])), true
	}
	return netip.Addr{}, false
}

// trimPacket removes WireGuard's zero padding using the IP length field.
func trimPacket(p []byte) ([]byte, bool) {
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		n := int(binary.BigEndian.Uint16(p[2:4]))
		if n < 20 || n > len(p) {
			return nil, false
		}
		return p[:n], true
	case len(p) >= 40 && p[0]>>4 == 6:
		n := 40 + int(binary.BigEndian.Uint16(p[4:6]))
		if n > len(p) {
			return nil, false
		}
		return p[:n], true
	}
	return nil, false
}

// Load detection for cookie replies: more than loadThreshold initiations
// within loadWindow means under load.
const (
	loadWindow    = time.Second
	loadThreshold = 64
)

func (d *Device) underLoad() bool {
	d.loadMu.Lock()
	defer d.loadMu.Unlock()
	now := time.Now()
	if now.Sub(d.loadStart) > loadWindow {
		d.loadStart, d.loadCount = now, 0
	}
	d.loadCount++
	return d.loadCount > loadThreshold
}

// cookieSource is the address bytes a cookie is bound to (IP, then port).
func cookieSource(src netip.AddrPort) []byte {
	a := src.Addr().Unmap().As16()
	return append(a[:], byte(src.Port()>>8), byte(src.Port()))
}
