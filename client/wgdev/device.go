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
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// TUN is the OS packet interface (utun, /dev/net/tun, or a test pipe).
// Read and Write move one IP packet each. Read is called from one
// goroutine, Write from several. Neither may keep p after it returns: the
// device reads and decrypts into buffers it uses again for the next packet.
type TUN interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Close() error
}

// Filter decides whether a decrypted inbound packet from peer may be
// delivered (inbound=true), and records outbound packets for connection
// tracking (inbound=false; the return value is ignored). pkt is the
// device's buffer: it must not be kept or changed.
type Filter func(peer wireguard.PublicKey, pkt []byte, inbound bool) bool

// PeerConfig describes one peer.
type PeerConfig struct {
	PublicKey  wireguard.PublicKey
	PSK        wireguard.PresharedKey
	Endpoint   netip.AddrPort // may be zero until learned
	AllowedIPs []netip.Prefix
	Keepalive  time.Duration // persistent keepalive, 0 = off
	// Candidates are addresses the peer may send from (the map's
	// candidate endpoints). Under a flood of initiations, those from a
	// peer's addresses are limited apart from strangers' (see
	// allowInitiation); its endpoint and the addresses its handshakes came
	// from count without this.
	Candidates []netip.AddrPort
}

// PeerStats reports a peer's state.
type PeerStats struct {
	PublicKey     wireguard.PublicKey
	Endpoint      netip.AddrPort
	LastHandshake time.Time
	RxBytes       uint64
	TxBytes       uint64
}

// Options are the optional parts of a device. The zero value works: no
// filter, no log, the default MTU, no relay paths.
type Options struct {
	// Filter is the policy hook.
	Filter Filter
	Log    *slog.Logger
	// MTU is the tunnel interface's MTU (0: wireguard.DefaultMTU).
	// Transport padding never grows a packet past it.
	MTU int

	// IsRelay reports whether a datagram's source or a peer's endpoint is a
	// relay path: the virtual address that stands for a peer reached
	// through a relay (client/relaynet). With it the device limits what it
	// answers through relays, whose daily cap the answers are charged to
	// (findings #101).
	IsRelay func(netip.AddrPort) bool
	// PeerOfRelayed returns the peer a relay address stands for. A relay
	// names the sender of what it delivers, and the device would take a
	// session's packets from whatever address they came from; with this,
	// packets from a relay address are accepted, and the endpoint moved,
	// only for the peer that address stands for, so a relay can't point
	// one peer's endpoint at another (findings #57).
	PeerOfRelayed func(netip.AddrPort) (wireguard.PublicKey, bool)

	// MayRoam reports whether a peer's endpoint may move to the address a
	// packet of the peer's came from; nil: always, as WireGuard has it. A peer
	// whose routes the user put in an order stays on the one it is on while
	// that works (relaynet.Paths.MayRoam). It is asked per packet.
	MayRoam func(peer wireguard.PublicKey, from netip.AddrPort) bool

	// OnInitiation is called when a valid handshake initiation arrived
	// from a peer: the peer is alive and wants a session. (The PQ manager
	// starts its retry backoff over on it: pq.Manager.Seen.)
	OnInitiation func(peer wireguard.PublicKey)
	// RotationDue reports when the peer's pre-shared key is next due to be
	// replaced (pq.Manager.RotationDue); zero if unknown. The new key
	// comes with a handshake (SetPSK with rekey), so a session whose own
	// rekey timer runs out within a couple of seconds of that waits for it
	// instead of handshaking twice (findings W3).
	RotationDue func(peer wireguard.PublicKey) time.Time
	// Date is the clock handshakes are dated by, and the peers' held against
	// (client/meshtime); nil: the system's.
	Date func() time.Time
	// OnFatal is called, once and on its own goroutine, when reading the
	// socket or the TUN keeps failing: the device can't carry traffic and
	// its owner should replace it.
	OnFatal func(err error)

	// jitter returns the random part of a wait, below max (tests replace it).
	jitter func(max time.Duration) time.Duration
}

// Device is a running userspace WireGuard interface.
type Device struct {
	local *wireguard.Local
	conn  PacketConn
	tun   TUN
	log   *slog.Logger
	opt   Options
	mtu   int
	now   func() time.Time

	loadMu    sync.Mutex
	loadStart time.Time
	loadCount int
	// The same for handshake responses (see respUnderLoad).
	respLoadStart time.Time
	respLoadCount int

	// Lock order: mu, then a peer's mu, then idxMu or timerMu. Those two
	// are leaves, as is the lock of a peer's handshake state (peer.hs):
	// nothing else is taken while one is held, so the session code can
	// retire an index or set the timer with the peer locked. (When
	// the index table shared mu, that inverted the order against Stats and
	// SetPeers and hung the device.) Options' functions are called with no
	// device lock held.
	mu    sync.RWMutex
	peers map[wireguard.PublicKey]*peer
	// routes is the cryptokey routing table, read without a lock and
	// replaced as a whole under mu (SetPeers).
	routes atomic.Pointer[routeTable]
	// configured: SetPeers was called. Before that the device knows of no
	// peer because nobody told it yet, which is not the same as there
	// being none (see unreachable).
	configured atomic.Bool

	idxMu   sync.RWMutex
	byIndex map[uint32]*peer

	// timer runs the timer pass at timerAt, the earliest time anything is
	// due for any peer (zero: nothing is, and nothing wakes). wakeups
	// counts its firings, for tests.
	timer   *time.Timer
	timerMu sync.Mutex
	timerAt time.Time
	wakeups atomic.Uint64

	limitMu     sync.Mutex
	unreach     bucket // ICMP errors written to the TUN
	relayCookie bucket // cookie replies through a relay nobody is named for

	// Handshake messages are handled on their own goroutine, so the DH
	// work they cost never holds up the transport packets that readUDP
	// carries for every peer. hsq is that goroutine's queue; a message
	// that finds it full is dropped, as a lost datagram would be.
	hsq chan hsMsg
	// Initiations with a valid mac2, under load, in two pools (see
	// allowInitiation): sources a peer is expected at, charged to the peer
	// (hsPeer, each refilled at hsShareRate up to hsShareBurst), and the
	// rest (hsSource, keyed by IPv4 address or IPv6 /64, and hsAll).
	// hsExpected is the addresses peers are expected at, with their
	// owners, as of hsExpectedAt; hsExpectedStale: they changed since.
	// hsSeen remembers initiations already worked on, so the same datagram
	// from the same source is not worked on twice (see seenInitiation).
	hsMu            sync.Mutex
	hsSource        map[netip.AddrPort]*bucket
	hsAll           bucket
	hsPeer          map[hsOwner]*bucket
	hsShareRate     float64
	hsShareBurst    float64
	hsExpected      map[netip.AddrPort][]hsOwner
	hsExpectedAt    time.Time
	hsExpectedStale atomic.Bool
	hsSeen          map[seenKey]struct{}
	hsRing          []seenKey
	hsNext          int
	// hsWorked counts initiations that went on to the DH work, respWorked
	// responses (for tests).
	hsWorked   atomic.Uint64
	respWorked atomic.Uint64

	fatalOnce sync.Once
	closed    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// hsMsg is a handshake message waiting for the handshake goroutine.
type hsMsg struct {
	n   int
	b   [wireguard.MessageInitiationSize]byte
	src netip.AddrPort
}

// seenKey names an initiation by its mac1, which covers the whole message
// before it, and the address it came from.
type seenKey struct {
	mac [16]byte
	src netip.AddrPort
}

const (
	maxQueued     = 64
	maxPacketSize = 65535

	// minTimerGap keeps two timer passes apart, should a deadline ever be
	// one the pass doesn't act on.
	minTimerGap = 20 * time.Millisecond
	// A timer-driven rekey that comes due within rotationLead before the
	// peer's PSK rotation, or up to rotationGrace after the rotation was
	// due, waits for the rotation's handshake until rotationGrace after
	// that time, and goes ahead if it didn't come.
	rotationLead  = 2 * time.Second
	rotationGrace = 3 * time.Second

	// A handshake is tried again RekeyTimeout after the last initiation
	// plus a random time below retryJitter, as in the kernel and
	// wireguard-go. Two nodes whose initiations crossed each drop their own
	// handshake for the other's, and both responses are refused; without
	// the random part they would try again at the same moment, and cross
	// again, until they gave up. The random part doubles with each retry of
	// a handshake, up to retryJitterGrowth times: a third of a second
	// doesn't separate two nodes whose packets take longer than that to
	// arrive, as they can through a relay.
	retryJitter       = 334 * time.Millisecond
	retryJitterGrowth = 3 // doublings
	// forcedGap is how far the handshake for a new PSK keeps from the
	// initiation before it (see SetPSK): the 20 ms a responder insists on,
	// and room for the two to arrive closer together than they left.
	forcedGap = 50 * time.Millisecond

	// clockSlack is how far the wall clock must be ahead of the monotonic
	// one, over a session's life, to count as having jumped (see expire).
	// A wall clock that is being slewed runs a little fast, well under a
	// second in three minutes; that is no jump.
	clockSlack = 10 * time.Second

	// Handshake responses and cookie replies that go back through a relay,
	// per peer: a burst, then one a second. A peer could draw 50 a second,
	// charged to this node's share of the relay's daily cap (findings
	// #101); an honest peer sends an initiation every few seconds at most.
	relayAnswerBurst = 3
	relayAnswerRate  = 1.0
	// ICMP errors for packets to addresses no peer has, in all.
	unreachBurst = 10
	unreachRate  = 10.0

	// Under load, initiations that carry a valid mac2 (whose source
	// address answered a cookie reply), per source and in all. An honest
	// peer sends one every few seconds at most; each costs a DH.
	initSourceBurst = 5
	initSourceRate  = 20.0
	initAllBurst    = 100
	initAllRate     = 1000.0
	// maxInitSources bounds the per-source table of sources no peer is
	// expected at. A new source that finds it full takes the place of the
	// least recently admitted of initEvictSample entries. It used to be
	// refused, which let anyone with that many sources lock every other
	// source out (round-6 #181).
	maxInitSources  = 4096
	initEvictSample = 8
	// expectedRefresh is how old the list of addresses peers are expected
	// at may grow before it is made again (for an endpoint that roamed).
	expectedRefresh = time.Second
	// fromHistory is how many addresses a peer's handshakes came from are
	// remembered as addresses it is expected at.
	fromHistory = 4
	// seenInitiations is how many recent initiations are remembered.
	seenInitiations = 4096
	// hsQueue is how many handshake messages may wait for the handshake
	// goroutine.
	hsQueue = 1024

	// A failed read of the socket or the TUN is tried again after a pause
	// that doubles up to maxReadPause, and after readFailuresFatal in a row
	// the owner is told (Options.OnFatal). The socket's used to be tried
	// again at once: a socket that failed for good spun a core (findings
	// P11).
	readPause         = 10 * time.Millisecond
	maxReadPause      = time.Second
	readFailuresFatal = 8
)

type peer struct {
	d   *Device
	key wireguard.PublicKey
	hs  *wireguard.Peer

	// making is held while an initiation is made and noted. hs keeps the
	// state of the last one only: of two made at once (a packet that wants
	// a session, a new PSK) the other could be the one noted, and the
	// response to neither would be taken. Before mu.
	making sync.Mutex

	mu  sync.Mutex
	cfg PeerConfig
	// gone: the peer was removed from the device. Whatever still holds it
	// (a reader mid-packet, an index in the table) makes no new session
	// for it and accepts nothing from it.
	gone              bool
	endpoint          netip.AddrPort
	current, previous *wireguard.Keypair
	next              *wireguard.Keypair // responder side, awaiting confirmation
	// nextFrom is the direct address next's initiation came from (not
	// valid: a relay address).
	nextFrom         netip.AddrPort
	queue            [][]byte
	handshakeStarted time.Time // first attempt of the current handshake
	lastInitiation   time.Time
	// retryAfter is how long after lastInitiation the next initiation may
	// follow: RekeyTimeout and a random part (see retryJitter). attempts
	// counts the initiations of the current handshake.
	retryAfter   time.Duration
	attempts     int
	pendingIndex uint32
	// pendingInit is the initiation in flight, kept to be sent again with a
	// mac2 if the peer answers it with a cookie. cookieRetried: it was;
	// the next retry is the timer's.
	pendingInit   []byte
	cookieRetried bool
	lastHandshake time.Time
	// lastSent is when something was last sent to the peer, or would have
	// been had the socket taken it: a failed write counts, as it does in
	// the kernel and wireguard-go, or what is due would stay due and be
	// tried again without a pause.
	lastSent time.Time
	// unanswered is when data arrived that nothing has been sent since
	// (zero: none). A keepalive is owed KeepaliveTimeout after it.
	unanswered time.Time
	// rekeyHeld: the timer-driven rekey of the current session waits for a
	// PSK rotation until then (zero: it doesn't).
	rekeyHeld time.Time
	drops     uint64 // see dropCount
	rx, tx    uint64
	relayHS   bucket // answers that may still go through a relay
	// from is the direct addresses (with ports) the latest confirmed
	// handshakes came from, newest first: the peer is expected there (see
	// allowInitiation).
	from [fromHistory]netip.AddrPort
}

// handshakeFrom remembers that a handshake with the peer came from src, a
// direct address. p.mu is held.
func (p *peer) handshakeFrom(src netip.AddrPort) {
	a := unmapped(src)
	if p.from[0] == a {
		return
	}
	i := slices.Index(p.from[:], a)
	if i < 0 {
		i = len(p.from) - 1
		p.d.hsExpectedStale.Store(true)
	}
	copy(p.from[1:i+1], p.from[:i])
	p.from[0] = a
}

// work is one goroutine's scratch space: packets are sealed into out and
// ICMP errors built in icmp, both used again for the next packet. With a
// batch, packets go there instead, until the goroutine flushes it.
type work struct {
	out, icmp []byte
	batch     *sendBatch
}

// bucket is a token bucket.
type bucket struct {
	tokens float64
	last   time.Time
}

// take takes one token from a bucket refilled at rate per second up to
// burst, and reports whether there was one. A refusal leaves the bucket as
// it was (what it refilled to is worked out again next time), so last is
// when a token was last taken: a source that is only ever refused grows
// idle.
func (b *bucket) take(now time.Time, rate, burst float64) bool {
	tokens := burst
	if !b.last.IsZero() {
		tokens = b.tokens
		if d := now.Sub(b.last); d > 0 {
			tokens = min(burst, tokens+d.Seconds()*rate)
		}
	}
	if tokens < 1 {
		return false
	}
	b.tokens, b.last = tokens-1, now
	return true
}

// idle reports whether a bucket has refilled since it was last taken from,
// so that dropping it loses nothing.
func (b *bucket) idle(now time.Time, rate, burst float64) bool {
	return now.Sub(b.last).Seconds()*rate >= burst
}

// PacketConn is the device's datagram socket. A plain *net.UDPConn works;
// client/magicsock wraps one to add relayed paths, which appear to the
// device as ordinary endpoints (so WireGuard roaming moves a peer between
// direct and relayed paths without touching sessions). WriteToUDPAddrPort
// must not keep b after it returns.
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
	return NewWithOptions(priv, conn, tun, Options{Filter: filter, Log: log})
}

// NewWithOptions starts a device on an existing socket, with options.
func NewWithOptions(priv wireguard.PrivateKey, conn PacketConn, tun TUN, o Options) (*Device, error) {
	return newDevice(priv, conn, tun, o, time.Now)
}

func newDevice(priv wireguard.PrivateKey, conn PacketConn, tun TUN, o Options, now func() time.Time) (*Device, error) {
	l, err := wireguard.NewLocal(priv)
	if err != nil {
		return nil, err
	}
	l.Now, l.Date = now, o.Date
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.jitter == nil {
		o.jitter = jitter
	}
	d := &Device{local: l, conn: conn, tun: tun, log: o.Log, opt: o, mtu: o.MTU, now: now,
		peers: map[wireguard.PublicKey]*peer{}, byIndex: map[uint32]*peer{}, closed: make(chan struct{}),
		hsq: make(chan hsMsg, hsQueue), hsSource: map[netip.AddrPort]*bucket{}, hsPeer: map[hsOwner]*bucket{}, hsSeen: map[seenKey]struct{}{}, hsRing: make([]seenKey, seenInitiations)}
	if d.mtu <= 0 {
		d.mtu = wireguard.DefaultMTU
	}
	d.routes.Store(newRouteTable(nil, nil))
	d.timer = time.NewTimer(time.Hour)
	d.timer.Stop() // nothing is due until there is a peer
	d.wg.Add(4)
	go d.readUDP()
	go d.readTUN()
	go d.timers()
	go d.handshakes()
	return d, nil
}

// jitter returns a random duration below max.
func jitter(max time.Duration) time.Duration {
	var b [8]byte
	rand.Read(b[:])
	return time.Duration(binary.LittleEndian.Uint64(b[:]) % uint64(max))
}

// since is how long ago then was: by the wall clock as well as the
// monotonic one, so a session that was live when the system went to sleep
// is as old as it is when it wakes (findings P1).
func (d *Device) since(now, then time.Time) time.Duration { return wireguard.Elapsed(now, then) }

// passed reports whether since(now, then) >= limit. It is what is asked per
// packet: it takes no lock unless the clocks disagree about the answer.
func (d *Device) passed(now, then time.Time, limit time.Duration) bool {
	return wireguard.Passed(now, then, limit)
}

// Port returns the UDP port the device listens on.
func (d *Device) Port() uint16 { return uint16(d.conn.LocalAddr().(*net.UDPAddr).Port) }

// Public returns the device's public key.
func (d *Device) Public() wireguard.PublicKey { return d.local.Public() }

// Close stops the device and overwrites the keys of every session.
func (d *Device) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
		d.conn.Close()
		d.tun.Close()
	})
	d.wg.Wait()
	d.timer.Stop()
	d.mu.RLock()
	for _, p := range d.peers {
		p.mu.Lock()
		p.dropSessions()
		p.forgetInitiation()
		p.queue = nil
		p.mu.Unlock()
	}
	d.mu.RUnlock()
	return nil
}

func (d *Device) isClosed() bool {
	select {
	case <-d.closed:
		return true
	default:
		return false
	}
}

// SetPeers replaces the peer set. Peers whose public key is unchanged keep
// their sessions; their PSK, endpoint (if given) and allowed IPs update.
// A peer that is no longer listed loses its sessions, whose keys are
// overwritten.
func (d *Device) SetPeers(cfgs []PeerConfig) {
	now := d.now()
	d.mu.Lock()
	keep := map[wireguard.PublicKey]bool{}
	hosts := make(map[netip.Addr]*peer, len(cfgs))
	var nets []route
	for _, c := range cfgs {
		keep[c.PublicKey] = true
		p, ok := d.peers[c.PublicKey]
		if !ok {
			p = &peer{d: d, key: c.PublicKey, hs: d.local.NewPeer(c.PublicKey)}
			d.peers[c.PublicKey] = p
		}
		p.mu.Lock()
		p.cfg = c
		// Keep an endpoint learned by roaming while sessions are fresh; take
		// the map's otherwise.
		if c.Endpoint.IsValid() && (!p.endpoint.IsValid() || p.lastHandshake.IsZero() || d.since(now, p.lastHandshake) > 3*time.Minute) {
			p.endpoint = c.Endpoint
		}
		p.mu.Unlock()
		p.hs.SetPresharedKey(c.PSK)
		for _, pfx := range c.AllowedIPs {
			if pfx.IsSingleIP() {
				hosts[pfx.Addr()] = p
			} else if pfx.IsValid() {
				nets = append(nets, route{pfx.Masked(), p})
			}
		}
	}
	d.routes.Store(newRouteTable(hosts, nets))
	d.configured.Store(true)
	d.hsExpectedStale.Store(true)
	for k, p := range d.peers {
		if !keep[k] {
			p.mu.Lock()
			p.gone = true
			p.dropSessions()
			p.queue = nil
			p.forgetInitiation()
			p.handshakeStarted = time.Time{}
			p.mu.Unlock()
			delete(d.peers, k)
		}
	}
	d.mu.Unlock()
	d.arm(now) // keepalive intervals and endpoints may have changed
}

// dropSessions ends every session with the peer: their indexes are retired
// and their keys overwritten. p.mu is held.
func (p *peer) dropSessions() {
	for _, kp := range []**wireguard.Keypair{&p.current, &p.previous, &p.next} {
		if *kp != nil {
			p.d.dropIndex((*kp).LocalIndex)
			(*kp).Wipe()
			*kp = nil
		}
	}
	p.unanswered, p.rekeyHeld = time.Time{}, time.Time{}
	p.drops++
}

// forgetInitiation gives up the initiation in flight, if there is one: its
// index is retired, and the state a response to it needs is wiped. p.mu is
// held.
func (p *peer) forgetInitiation() {
	if p.pendingIndex != 0 {
		p.d.dropIndex(p.pendingIndex)
	}
	p.pendingIndex, p.pendingInit = 0, nil
	p.hs.Forget()
}

// dropCount is how often the peer's sessions were dropped. A handshake
// reads the pre-shared key and makes its session without the peer's lock;
// one that was at that when the sessions were dropped (the PSK had just
// ended: DropSessions) made a session under the PSK that ended, and the
// count having moved tells its handler not to keep it.
func (p *peer) dropCount() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.drops
}

// SetPSK replaces one peer's pre-shared key for the next handshake (the
// post-quantum PSK rotation, spec §2). If rekey is true a new handshake
// starts now, so the new PSK takes effect.
//
// Now, unless an initiation went to the peer a moment ago: a WireGuard
// responder takes no two initiations less than 20 ms apart, so this one
// would be thrown away and the next not sent for RekeyTimeout. On a fast
// path that is the usual case when a packet is waiting: the device has
// just tried a handshake (under the PSK that is being replaced), and the
// PQ exchange that brings the new one takes a few milliseconds. The
// handshake then starts when forcedGap has passed since that initiation,
// if the one it began has not meanwhile ended in a session under the new
// PSK.
func (d *Device) SetPSK(pub wireguard.PublicKey, psk wireguard.PresharedKey, rekey bool) bool {
	p := d.peer(pub)
	if p == nil {
		return false
	}
	p.hs.SetPresharedKey(psk)
	now := d.now()
	p.mu.Lock()
	p.cfg.PSK = psk
	wait := forcedGap - d.since(now, p.lastInitiation)
	p.mu.Unlock()
	switch {
	case !rekey:
	case wait <= 0:
		p.initiate(initForced)
	default:
		time.AfterFunc(wait, func() {
			p.mu.Lock()
			// A handshake reads the PSK when it is completed: a session
			// made since was made under this one.
			done := p.current != nil && p.current.Created.After(now)
			p.mu.Unlock()
			if !done && !d.isClosed() {
				p.initiate(initForced)
			}
		})
	}
	return true
}

// DropSessions ends every session with a peer at once and overwrites their
// keys. A new pre-shared key only applies to the next handshake, so when a
// peer's PSK ended without a successor (the PQ exchange failed closed:
// pq.Manager.SetOnFailClosed), the caller sets the new PSK and then drops
// the sessions that were agreed under the old one; they used to run on for
// up to three minutes (findings #46). Packets queued for the peer wait for
// the next handshake. It reports whether the peer exists.
func (d *Device) DropSessions(pub wireguard.PublicKey) bool {
	p := d.peer(pub)
	if p == nil {
		return false
	}
	p.mu.Lock()
	p.dropSessions()
	p.mu.Unlock()
	return true
}

// DropStaleSessions ends, now, every session that is older than a session
// may be (wireguard.RejectAfterTime), by the wall clock as well as the
// monotonic one, and returns how many it ended. The device does this by
// itself on its timers and before it uses a session; the timers, though,
// run on the monotonic clock, which stops while the system sleeps, so
// after a wake the caller that noticed it calls this instead of leaving
// the keys of long-dead sessions in memory until the timers get to them
// (findings P1). A peer whose session in use ended this way gets a
// handshake at once: after a short sleep the tunnel is back in one round
// trip, and after a long one the handshake that follows the peer's new
// pre-shared key (SetPSK) replaces this one.
func (d *Device) DropStaleSessions() int {
	now := d.now()
	n := 0
	for _, p := range d.peerList() {
		p.mu.Lock()
		ended, jumped := p.expire(now)
		again := jumped && p.handshakeStarted.IsZero()
		p.mu.Unlock()
		n += ended
		if again {
			p.initiate(initNormal)
		}
	}
	d.arm(now)
	return n
}

// expire ends the peer's sessions that are past RejectAfterTime and returns
// how many there were. jumped: the one in use was among them although the
// monotonic clock makes it younger than that. The clocks disagree, after a
// sleep or a step of the wall clock, so the session did not end the way
// sessions do, replaced in time by the side that started it, and the peer
// may still think it alive: the caller starts the handshake that replaces
// it, where it would otherwise wait for a packet to send. p.mu is held.
func (p *peer) expire(now time.Time) (n int, jumped bool) {
	for _, kp := range []**wireguard.Keypair{&p.current, &p.previous, &p.next} {
		if *kp != nil && p.d.passed(now, (*kp).Created, wireguard.RejectAfterTime) {
			if kp == &p.current && now.Sub((*kp).Created) < wireguard.RejectAfterTime-clockSlack {
				jumped = true
			}
			// Neither direction accepts the session any more: its keys go
			// now, not when the garbage collector gets to them.
			p.d.dropIndex((*kp).LocalIndex)
			(*kp).Wipe()
			*kp = nil
			n++
		}
	}
	if p.current == nil {
		p.unanswered, p.rekeyHeld = time.Time{}, time.Time{}
	}
	return n, jumped
}

// SetEndpoint overrides a peer's endpoint (e.g. after NAT discovery).
func (d *Device) SetEndpoint(pub wireguard.PublicKey, ep netip.AddrPort) {
	p := d.peer(pub)
	if p == nil {
		return
	}
	p.mu.Lock()
	first := ep.IsValid() && !p.endpoint.IsValid()
	p.endpoint = ep
	waiting := len(p.queue) > 0
	p.mu.Unlock()
	// (Path selection calls this often: nothing is woken for an endpoint
	// that merely changed.)
	if first {
		if waiting {
			p.initiate(initNormal) // packets were waiting for somewhere to handshake with
		}
		d.arm(d.now())
	}
}

// mayRoam is Options.MayRoam. No lock is held.
func (d *Device) mayRoam(p *peer, src netip.AddrPort) bool {
	return d.opt.MayRoam == nil || d.opt.MayRoam(p.key, src)
}

// Nudge sends a keepalive to a peer there is a session with. The peer's
// WireGuard follows it to the endpoint this node moved to: with nothing to say
// here, what the peer has to say would go on taking the route this node left.
func (d *Device) Nudge(pub wireguard.PublicKey) {
	p := d.peer(pub)
	if p == nil {
		return
	}
	now := d.now()
	p.mu.Lock()
	kp, ep := p.usable(now), p.endpoint
	p.mu.Unlock()
	if kp != nil && ep.IsValid() {
		p.sealAndSend(kp, ep, nil, &work{}, now)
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

func (d *Device) peer(pub wireguard.PublicKey) *peer {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.peers[pub]
}

func (d *Device) peerList() []*peer {
	d.mu.RLock()
	defer d.mu.RUnlock()
	peers := make([]*peer, 0, len(d.peers))
	for _, p := range d.peers {
		peers = append(peers, p)
	}
	return peers
}

// readFailed is called after the fails-th failed read in a row of what
// (the socket or the TUN). It waits before the next try and reports
// whether there is to be one: not once the device is closed.
func (d *Device) readFailed(what string, err error, fails int) bool {
	if d.isClosed() {
		return false
	}
	d.log.Debug(what+" read", "err", err)
	if fails == readFailuresFatal {
		d.fatalOnce.Do(func() {
			d.log.Error("the tunnel's "+what+" keeps failing; the device carries nothing until it is replaced", "err", err)
			if d.opt.OnFatal != nil {
				// On its own goroutine: the owner will close the device,
				// and Close waits for the reader this is called from.
				go d.opt.OnFatal(fmt.Errorf("wgdev: reading the %s: %w", what, err))
			}
		})
	}
	t := time.NewTimer(min(readPause<<min(fails-1, 10), maxReadPause))
	defer t.Stop()
	select {
	case <-d.closed:
		return false
	case <-t.C:
		return true
	}
}

// ---- outbound: TUN -> peer ----

func (d *Device) readTUN() {
	defer d.wg.Done()
	buf := make([]byte, maxPacketSize)
	w := &work{}
	var waiting WaitingTUN
	waiting, w.batch = d.newSendBatch()
	fails := 0
	for {
		n, err := d.tun.Read(buf)
		if err != nil {
			fails++
			if !d.readFailed("TUN", err, fails) {
				return
			}
			continue
		}
		fails = 0
		d.outbound(buf[:n], w)
		if w.batch != nil {
			// With what is already behind it, as far as it goes at once.
			// (A packet that is not to be sent is empty, and counts.)
			for i := 1; i < maxSendBatch; i++ {
				n, ok := waiting.ReadWaiting(buf)
				if !ok {
					break
				}
				d.outbound(buf[:n], w)
			}
			w.batch.flush()
		}
	}
}

// outbound sends a packet read from the TUN to the peer it is for.
func (d *Device) outbound(pkt []byte, w *work) {
	dst, ok := dstAddr(pkt)
	if !ok {
		return
	}
	p := d.route(dst)
	if p == nil {
		d.unreachable(pkt, w) // no peer for this destination
		return
	}
	if d.opt.Filter != nil {
		d.opt.Filter(p.key, pkt, false)
	}
	p.send(pkt, w, false)
}

// route finds the peer whose allowed IPs contain dst (longest prefix): the
// peer packets to dst are sent to, and the only one packets from dst are
// taken from. It takes no lock: a packet that is on its way while SetPeers
// puts another table in place goes by the one it found, as it did when it
// had come a moment sooner, and a peer that was removed (gone) sends and
// accepts nothing whichever table named it.
func (d *Device) route(dst netip.Addr) *peer { return d.routes.Load().find(dst) }

func (p *peer) usable(now time.Time) *wireguard.Keypair {
	kp := p.current
	if kp == nil || p.d.passed(now, kp.Created, wireguard.RejectAfterTime) || kp.SendCounter() >= wireguard.RejectAfterMessages-1 {
		return nil
	}
	return kp
}

// send encrypts pkt to the peer, or queues it and starts a handshake if
// there is no session. owned: pkt is the caller's to give away; otherwise
// it is the reader's buffer, and is copied only if it has to be queued.
func (p *peer) send(pkt []byte, w *work, owned bool) {
	now := p.d.now()
	p.mu.Lock()
	kp := p.usable(now)
	ep := p.endpoint
	if kp == nil || !ep.IsValid() {
		if !owned {
			pkt = slices.Clone(pkt)
		}
		if len(p.queue) >= maxQueued {
			p.queue = p.queue[1:]
		}
		p.queue = append(p.queue, pkt)
		p.mu.Unlock()
		p.initiate(initNormal)
		return
	}
	// Rekeying by age is the timer's job: it knows when a PSK rotation is
	// about to bring a handshake anyway. Here only if the timer is late (a
	// timer set before a sleep), and for the message limit.
	needRekey := kp.SendCounter() >= wireguard.RekeyAfterMessages ||
		(kp.Initiator && p.d.passed(now, kp.Created, wireguard.RekeyAfterTime+rotationLead+rotationGrace+time.Second))
	p.mu.Unlock()
	p.sealAndSend(kp, ep, pkt, w, now)
	if needRekey {
		p.initiate(initNormal)
	}
}

// sealAndSend encrypts pkt (nil: a keepalive) into the caller's scratch
// buffer and sends it, with the rest of the caller's batch if it has one.
func (p *peer) sealAndSend(kp *wireguard.Keypair, ep netip.AddrPort, pkt []byte, w *work, now time.Time) {
	if w.batch != nil {
		w.batch.seal(p, kp, ep, pkt)
		return
	}
	msg, err := kp.SealMTU(w.out[:0], pkt, p.d.mtu)
	if err != nil {
		return
	}
	w.out = msg[:0] // keep what it grew to
	_, err = p.d.conn.WriteToUDPAddrPort(msg, ep)
	p.wrote(len(msg), err, now)
}

// wrote notes that a message of n bytes was sent to the peer, or failed to
// be. at is just before that: data that arrived later is not answered by it
// (others of the batch were sent in the meantime) and is owed a keepalive
// still.
func (p *peer) wrote(n int, err error, at time.Time) {
	p.mu.Lock()
	p.lastSent = at // sent or not: see lastSent
	if !p.unanswered.After(at) {
		p.unanswered = time.Time{}
	}
	if err == nil {
		p.tx += uint64(n)
	}
	p.mu.Unlock()
}

// Why an initiation is sent.
const (
	initNormal = iota // traffic or a timer: not within the retry time of the last one
	initForced        // a new PSK: now
)

// initiate sends a handshake initiation.
func (p *peer) initiate(why int) {
	d := p.d
	now := d.now()
	p.mu.Lock()
	ep := p.endpoint
	if p.gone || !ep.IsValid() || (why == initNormal && d.since(now, p.lastInitiation) < p.retryAfter) {
		p.mu.Unlock()
		return
	}
	if p.handshakeStarted.IsZero() {
		p.handshakeStarted = now
		p.attempts = 0
	}
	p.attempts++
	p.lastInitiation = now
	retry := wireguard.RekeyTimeout + d.opt.jitter(retryJitter<<min(p.attempts-1, retryJitterGrowth))
	p.retryAfter = retry
	p.mu.Unlock()

	msg, err := p.newInitiation(now)
	if err != nil {
		d.log.Debug("create initiation", "err", err)
		d.arm(now.Add(retry)) // tried again, and given up in time
		return
	}
	if msg == nil {
		return // the peer went
	}
	d.conn.WriteToUDPAddrPort(msg, ep)
	d.arm(now.Add(retry)) // the retry
}

// newInitiation makes an initiation and notes it as the one in flight, in
// place of the one before it. It returns nil if the peer was removed.
func (p *peer) newInitiation(now time.Time) ([]byte, error) {
	d := p.d
	p.making.Lock()
	defer p.making.Unlock()
	idx := d.newIndex(p)
	msg, err := p.hs.CreateInitiation(idx)
	if err != nil {
		// The index must not stay in the table: nothing would ever retire
		// it (findings #126).
		d.dropIndex(idx)
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gone {
		d.dropIndex(idx)
		p.hs.Forget()
		return nil, nil
	}
	if p.pendingIndex != 0 {
		d.dropIndex(p.pendingIndex)
	}
	p.pendingIndex, p.pendingInit, p.cookieRetried = idx, msg, false
	p.lastSent, p.unanswered = now, time.Time{}
	return msg, nil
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
	w := &work{}
	fails := 0
	for {
		n, src, err := d.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			fails++
			if !d.readFailed("socket", err, fails) {
				return
			}
			continue
		}
		fails = 0
		if n == 0 {
			continue
		}
		msg := buf[:n]
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		switch msg[0] {
		case wireguard.MessageInitiationType, wireguard.MessageResponseType:
			d.queueHandshake(msg, src)
		case wireguard.MessageCookieReplyType:
			d.handleCookieReply(msg, w)
		case wireguard.MessageTransportType:
			d.handleTransport(msg, src, w)
		}
	}
}

// queueHandshake hands an initiation or a response to the handshake
// goroutine, or drops it if that one is behind.
func (d *Device) queueHandshake(msg []byte, src netip.AddrPort) {
	if len(msg) != wireguard.MessageInitiationSize && len(msg) != wireguard.MessageResponseSize {
		return
	}
	m := hsMsg{n: len(msg), src: src}
	copy(m.b[:], msg)
	select {
	case d.hsq <- m:
	default:
	}
}

// handshakes works on queued handshake messages until the device closes.
func (d *Device) handshakes() {
	defer d.wg.Done()
	w := &work{}
	for {
		select {
		case <-d.closed:
			return
		case m := <-d.hsq:
			msg := m.b[:m.n]
			switch msg[0] {
			case wireguard.MessageInitiationType:
				d.handleInitiation(msg, m.src)
			case wireguard.MessageResponseType:
				d.handleResponse(msg, m.src, w)
			}
		}
	}
}

// initSource is the key initiations from src, a source no peer is
// expected at, are limited under: the address for IPv4, the /64 for IPv6.
func (d *Device) initSource(src netip.AddrPort) netip.AddrPort {
	a := src.Addr()
	if a.Is4() {
		return netip.AddrPortFrom(a, 0)
	}
	p, _ := a.Prefix(64)
	return netip.AddrPortFrom(p.Addr(), 0)
}

// allowInitiation reports whether one more initiation with a valid mac2
// from src may be worked on, while under load. A response with a valid
// mac2 draws on the same budgets while responses are under load
// (handleResponse): both cost the DH work, and a source has one share of it.
//
// There are two pools. A source a peer is expected at (a relay address,
// or a peer's endpoint, candidate or an address and port its confirmed
// handshakes came from)
// is charged to that peer: each peer has one budget for all its direct
// addresses and another for its relay address, and each budget is a
// fixed share of initAllRate, so the peers' sources can't take more than
// that between them and no peer's can take another's share. Every other
// source is limited per IPv4 address or IPv6 /64 and shares hsAll. With
// one table and one budget for all, strangers holding a few thousand
// addresses that answer cookie replies took every slot and every token,
// and locked the peers out of handshakes (round-6 #181). With a budget
// per expected address sharing one pool, a few peers listing many
// candidate addresses each did the same (round-7 #200). Strangers can
// still crowd each other out, and a peer that roamed to an address not
// known yet, but not the addresses peers are known at.
func (d *Device) allowInitiation(src netip.AddrPort, now time.Time) bool {
	owners := d.expectedOwners(src, now)
	if owners != nil {
		return d.allowExpected(owners, now)
	}
	key := d.initSource(src)
	d.hsMu.Lock()
	defer d.hsMu.Unlock()
	b := d.hsSource[key]
	if b == nil {
		if len(d.hsSource) >= maxInitSources {
			d.evictInitSource()
		}
		b = &bucket{}
		d.hsSource[key] = b
	}
	if !b.take(now, initSourceRate, initSourceBurst) {
		return false
	}
	return d.hsAll.take(now, initAllRate, initAllBurst)
}

// evictInitSource makes room in hsSource: of a few entries (map order is
// random), the one least recently let through goes. hsMu is held.
func (d *Device) evictInitSource() {
	var victim netip.AddrPort
	var oldest time.Time
	n := 0
	for k, v := range d.hsSource {
		if n == 0 || v.last.Before(oldest) {
			victim, oldest = k, v.last
		}
		if n++; n == initEvictSample {
			break
		}
	}
	delete(d.hsSource, victim)
}

// hsOwner is what an initiation from a source a peer is expected at is
// charged to: a peer's direct addresses, or its relay address (relay).
// Relay addresses no peer is named for share the zero key.
type hsOwner struct {
	key   wireguard.PublicKey
	relay bool
}

// allowExpected is allowInitiation for a source a peer is expected at,
// charged to the first of its owners with a token left. (An address more
// than one peer is expected at, such as one NAT's, may draw on each of
// their budgets.)
func (d *Device) allowExpected(owners []hsOwner, now time.Time) bool {
	d.hsMu.Lock()
	defer d.hsMu.Unlock()
	for _, o := range owners {
		b := d.hsPeer[o]
		if b == nil {
			b = &bucket{}
			d.hsPeer[o] = b
		}
		if b.take(now, d.hsShareRate, d.hsShareBurst) {
			return true
		}
	}
	return false
}

// expectedOwners returns what an initiation from src is charged to if a
// peer is expected there, and nil if none is: for a relay address, the
// peer it stands for; for a direct address and port, every peer whose
// endpoint or candidate it is or one of whose recent handshakes came from
// it. The port counts: another port on a peer's address (the same NAT, a
// CGNAT or VPN exit, a shared host) is a stranger, limited with the other
// strangers per address, not charged to the peer. Matching the address
// alone let a stranger sharing it spend the peer's share, and keep the
// peer's own initiations out for minutes (round 8).
func (d *Device) expectedOwners(src netip.AddrPort, now time.Time) []hsOwner {
	if d.isRelay(src) {
		d.refreshExpected(now)
		o := hsOwner{relay: true}
		if d.opt.PeerOfRelayed != nil {
			o.key, _ = d.opt.PeerOfRelayed(src)
		}
		return []hsOwner{o}
	}
	set := d.refreshExpected(now)
	return set[unmapped(src)]
}

// unmapped is a with an IPv4-mapped address as the IPv4 address.
func unmapped(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// refreshExpected returns the addresses peers are expected at, with the
// owners of each, made again when the peers changed or the list is a
// second old. Making it again also sets each owner's share of initAllRate
// and drops budgets that are full again or whose peer left.
func (d *Device) refreshExpected(now time.Time) map[netip.AddrPort][]hsOwner {
	d.hsMu.Lock()
	age := now.Sub(d.hsExpectedAt)
	if d.hsExpected != nil && age >= 0 && age < expectedRefresh && !d.hsExpectedStale.Load() {
		set := d.hsExpected
		d.hsMu.Unlock()
		return set
	}
	d.hsMu.Unlock()
	d.hsExpectedStale.Store(false)
	set := map[netip.AddrPort][]hsOwner{}
	add := func(a netip.AddrPort, o hsOwner) {
		if !slices.Contains(set[a], o) {
			set[a] = append(set[a], o)
		}
	}
	d.mu.RLock()
	peers := map[wireguard.PublicKey]bool{}
	for k, p := range d.peers {
		peers[k] = true
		o := hsOwner{key: k}
		p.mu.Lock()
		if p.endpoint.IsValid() {
			add(unmapped(p.endpoint), o)
		}
		for _, c := range p.cfg.Candidates {
			add(unmapped(c), o)
		}
		for _, f := range p.from {
			if f.IsValid() {
				add(f, o)
			}
		}
		p.mu.Unlock()
	}
	d.mu.RUnlock()
	// Each peer has two budgets (direct and relay), and the relay addresses
	// no peer is named for one between them: a share each of initAllRate
	// and initAllBurst, up to what one source may have.
	owners := float64(2*len(peers) + 1)
	rate := min(initSourceRate, initAllRate/owners)
	burst := min(initSourceBurst, max(1, math.Floor(initAllBurst/owners)))
	d.hsMu.Lock()
	defer d.hsMu.Unlock()
	d.hsExpected, d.hsExpectedAt = set, now
	d.hsShareRate, d.hsShareBurst = rate, burst
	for o, b := range d.hsPeer {
		if (o.key != (wireguard.PublicKey{}) && !peers[o.key]) || b.idle(now, rate, burst) {
			delete(d.hsPeer, o)
		}
	}
	return set
}

// seenInitiation reports whether the same initiation already came from
// src recently, and remembers it if not. A datagram repeated byte for byte
// can only fail again (its timestamp is no longer new) or be refused as a
// replay, and finding that out costs a DH; this costs a map lookup. An
// honest peer's retransmission is a new initiation, but for the one it
// sends again with a mac2 after a cookie reply, which the device had not
// worked on: it is remembered only when it is worked on.
func (d *Device) seenInitiation(msg []byte, src netip.AddrPort) bool {
	k := seenKey{src: src}
	copy(k.mac[:], msg[wireguard.MessageInitiationSize-32:])
	d.hsMu.Lock()
	defer d.hsMu.Unlock()
	if _, ok := d.hsSeen[k]; ok {
		return true
	}
	if old := d.hsRing[d.hsNext]; old != (seenKey{}) {
		delete(d.hsSeen, old)
	}
	d.hsRing[d.hsNext] = k
	d.hsNext = (d.hsNext + 1) % len(d.hsRing)
	d.hsSeen[k] = struct{}{}
	return false
}

func (d *Device) peerByIndex(idx uint32) *peer {
	d.idxMu.RLock()
	defer d.idxMu.RUnlock()
	return d.byIndex[idx]
}

func (d *Device) isRelay(a netip.AddrPort) bool { return d.opt.IsRelay != nil && d.opt.IsRelay(a) }

// fromPeer reports whether a packet from src may be p's: always from a
// direct address (the session's keys decide), and from a relay address
// only if that address stands for p. A relay names the sender of what it
// delivers; taking its word would let it move p's endpoint to another
// peer's relay address, and p's traffic with it (findings #57).
func (d *Device) fromPeer(src netip.AddrPort, p *peer) bool {
	if d.opt.PeerOfRelayed == nil || !d.isRelay(src) {
		return true
	}
	who, ok := d.opt.PeerOfRelayed(src)
	return ok && who == p.key
}

// relayAnswer reports whether one more handshake answer may go to the peer
// through a relay.
func (p *peer) relayAnswer(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.relayHS.take(now, relayAnswerRate, relayAnswerBurst)
}

func (d *Device) handleInitiation(msg []byte, src netip.AddrPort) {
	// Only a message whose sender knows this node's public key is an
	// initiation, and only those count towards being under load. Anything
	// whose first byte was 1 used to count, so a thousand one-byte
	// datagrams a second, from anyone, put a node in cookie mode (findings
	// #99).
	if !d.local.CheckMAC1(msg) {
		return
	}
	now := d.now()
	relay := d.isRelay(src)
	var named wireguard.PublicKey // the peer a relay address stands for
	isNamed := false
	if relay && d.opt.PeerOfRelayed != nil {
		if named, isNamed = d.opt.PeerOfRelayed(src); !isNamed {
			return
		}
	}
	// Under load (a burst of initiations, e.g. a flood from spoofed
	// sources), demand a valid mac2: answer with a cookie reply bound to
	// the source address instead of doing the handshake's DH work.
	srcb := cookieSource(src)
	load := d.underLoad(now)
	if load && !d.local.CheckMAC2(msg, srcb) {
		if relay {
			ok := false
			if p := d.peer(named); isNamed && p != nil {
				ok = p.relayAnswer(now)
			} else if !isNamed {
				d.limitMu.Lock()
				ok = d.relayCookie.take(now, relayAnswerRate, relayAnswerBurst)
				d.limitMu.Unlock()
			}
			if !ok {
				return
			}
		}
		if reply, err := d.local.CreateCookieReply(msg, srcb); err == nil {
			d.conn.WriteToUDPAddrPort(reply, src)
		}
		return
	}
	// A valid mac2 shows the source address is real, not that its sender
	// is honest: it gets a share of the DH work, not all of it.
	if load && !d.allowInitiation(src, now) {
		return
	}
	if d.seenInitiation(msg, src) {
		return
	}
	d.hsWorked.Add(1)
	var found *peer
	hp, err := d.local.ConsumeInitiation(msg, func(k wireguard.PublicKey) *wireguard.Peer {
		if isNamed && k != named {
			return nil // the relay says another peer sent this (see fromPeer)
		}
		if p := d.peer(k); p != nil {
			found = p
			return p.hs
		}
		return nil
	})
	if err != nil || found == nil {
		return
	}
	p := found
	if d.opt.OnInitiation != nil {
		d.opt.OnInitiation(p.key)
	}
	if relay && !p.relayAnswer(now) {
		return
	}
	drops := p.dropCount()
	idx := d.newIndex(p)
	resp, kp, err := hp.CreateResponse(idx)
	if err != nil {
		d.dropIndex(idx)
		return
	}
	p.mu.Lock()
	if p.gone || p.drops != drops { // see dropCount
		p.mu.Unlock()
		d.dropIndex(idx)
		kp.Wipe()
		return
	}
	if p.next != nil {
		d.dropIndex(p.next.LocalIndex)
		p.next.Wipe()
	}
	p.next = kp
	// The response goes where the initiation came from, but the peer is
	// taken to be there (its endpoint, and an address it is expected at
	// under load) only once the session is confirmed: its first transport
	// packet (handleTransport). An initiation can be replayed by anyone
	// who saw it; after a restart, which forgets the latest timestamps,
	// a replay was accepted and moved the endpoint to the replayer.
	p.nextFrom = netip.AddrPort{}
	if !relay {
		p.nextFrom = src
	}
	p.lastSent, p.unanswered = now, time.Time{}
	// The unconfirmed session's end, and whatever waited for the peer to
	// have an endpoint if this is its first.
	wake := p.deadline(now)
	p.mu.Unlock()
	d.conn.WriteToUDPAddrPort(resp, src)
	d.arm(wake)
}

func (d *Device) handleResponse(msg []byte, src netip.AddrPort, w *work) {
	idx, ok := wireguard.ReceiverIndex(msg)
	if !ok {
		return
	}
	p := d.peerByIndex(idx)
	if p == nil || !d.fromPeer(src, p) {
		return
	}
	// A response is worked on only if it names the initiation in flight
	// and its sender knows this node's public key: anything else would be
	// refused further on, and is no sign of load.
	p.mu.Lock()
	inFlight := !p.gone && p.pendingIndex == idx
	p.mu.Unlock()
	if !inFlight || !d.local.CheckMAC1(msg) {
		return
	}
	// A response costs its receiver two DH operations before it can be
	// told from one that is not the peer's. While many fail, a response is
	// treated as an initiation is under load: it needs a valid mac2 (a
	// cookie reply bound to the source address answers one without, and
	// the peer's next response carries it), and then has the share of the
	// DH work its source has. A response is never held against a count of
	// failures for its own handshake: the peer's own would be turned away
	// with the rest.
	now := d.now()
	if d.respUnderLoad(now, false) {
		srcb := cookieSource(src)
		if !d.local.CheckMAC2(msg, srcb) {
			if d.isRelay(src) && !p.relayAnswer(now) {
				return
			}
			if reply, err := d.local.CreateCookieReply(msg, srcb); err == nil {
				d.conn.WriteToUDPAddrPort(reply, src)
			}
			return
		}
		if !d.allowInitiation(src, now) {
			return
		}
	}
	drops := p.dropCount()
	d.respWorked.Add(1)
	kp, err := p.hs.ConsumeResponse(msg)
	if err != nil {
		d.respUnderLoad(now, true)
		return
	}
	d.sessionMade(p, kp, drops, src, w)
}

// sessionMade takes the session a handshake we started ended in. drops is
// the peer's dropCount from before the response was looked at.
func (d *Device) sessionMade(p *peer, kp *wireguard.Keypair, drops uint64, src netip.AddrPort, w *work) {
	now := d.now()
	direct := !d.isRelay(src)
	roam := d.mayRoam(p, src)
	p.mu.Lock()
	if p.gone || p.drops != drops || p.pendingIndex != kp.LocalIndex {
		// (The handshake goes on being tried, under the PSK there is now;
		// or an initiation made since the response was accepted took the
		// place of the one it answers, and its index, and goes on.)
		p.mu.Unlock()
		d.dropIndex(kp.LocalIndex)
		kp.Wipe()
		return
	}
	p.rotateIn(kp)
	p.pendingIndex, p.pendingInit = 0, nil
	p.handshakeStarted, p.cookieRetried = time.Time{}, false
	p.lastHandshake = now
	if roam || !p.endpoint.IsValid() {
		p.endpoint = src
	}
	if direct {
		p.handshakeFrom(src)
	}
	queue := p.queue
	p.queue = nil
	next := p.deadline(now)
	p.mu.Unlock()
	d.arm(next)
	if len(queue) == 0 {
		p.sealAndSend(kp, src, nil, w, now) // keepalive, so the responder confirms the session
		return
	}
	for _, pkt := range queue {
		p.sealAndSend(kp, src, pkt, w, now)
	}
}

// handleCookieReply takes the cookie of a reply to our initiation and
// sends that initiation again at once, now with a valid mac2: the peer is
// under load, not gone, and waiting for the next retry cost five seconds
// (findings #99). Once per initiation; a second reply waits for the timer.
//
// It is the same initiation that goes again, not a new one. A cookie reply
// proves only that its sender saw the initiation and knows the peer's
// public key, and a new initiation would give up the state the response to
// the first one needs: one forged reply per initiation would then stop
// every handshake. As it is, a forged reply costs one more datagram, which
// the peer drops as a replay while its response completes the handshake.
func (d *Device) handleCookieReply(msg []byte, w *work) {
	idx, ok := wireguard.ReceiverIndex(msg)
	if !ok {
		return
	}
	p := d.peerByIndex(idx)
	if p == nil || p.hs.ConsumeCookieReply(msg) != nil {
		return
	}
	p.mu.Lock()
	ep := p.endpoint
	again := !p.gone && p.pendingIndex == idx && !p.handshakeStarted.IsZero() && !p.cookieRetried && ep.IsValid() && p.pendingInit != nil
	if again {
		p.cookieRetried = true
		w.out = append(w.out[:0], p.pendingInit...)
	}
	p.mu.Unlock()
	if again && p.hs.AddMAC2(w.out) {
		d.conn.WriteToUDPAddrPort(w.out, ep)
	}
}

// rotateIn makes kp current and retires the old ones. Caller holds p.mu.
func (p *peer) rotateIn(kp *wireguard.Keypair) {
	if p.previous != nil {
		p.d.dropIndex(p.previous.LocalIndex)
		p.previous.Wipe() // replaced twice over: nothing uses it again
	}
	p.previous, p.current = p.current, kp
	p.rekeyHeld = time.Time{}
}

func (d *Device) handleTransport(msg []byte, src netip.AddrPort, w *work) {
	idx, ok := wireguard.ReceiverIndex(msg)
	if !ok {
		return
	}
	p := d.peerByIndex(idx)
	if p == nil || !d.fromPeer(src, p) {
		return
	}
	now := d.now()
	p.mu.Lock()
	var kp *wireguard.Keypair
	switch {
	case p.current != nil && p.current.LocalIndex == idx:
		kp = p.current
	case p.next != nil && p.next.LocalIndex == idx:
		kp = p.next
	case p.previous != nil && p.previous.LocalIndex == idx:
		kp = p.previous
	}
	again := false
	if kp != nil && d.passed(now, kp.Created, wireguard.RejectAfterTime) {
		// Over, and so are the peer's others of that age. If it is the one
		// in use and only the wall clock ends it, the peer doesn't know
		// (here it is, using it): replace it now rather than drop what the
		// peer sends until one of its own timers runs out.
		_, jumped := p.expire(now)
		again = jumped && p.handshakeStarted.IsZero()
		kp = nil
	}
	p.mu.Unlock()
	if again {
		p.initiate(initNormal)
	}
	if kp == nil {
		return
	}
	// Decrypted in place, in the reader's buffer: nothing is allocated, and
	// nothing below keeps the packet.
	pt, err := kp.Open(msg[wireguard.MessageTransportHeaderSize:][:0], msg)
	if err != nil {
		return
	}
	data := len(pt) > 0
	roam := d.mayRoam(p, src)
	var wake time.Time
	p.mu.Lock()
	if p.gone {
		p.mu.Unlock()
		return
	}
	confirmed := kp == p.next
	if confirmed { // first packet from the initiator confirms the session
		p.next = nil
		p.rotateIn(kp)
		p.lastHandshake = now
		p.handshakeStarted = time.Time{}
		if p.nextFrom.IsValid() && p.nextFrom == src {
			p.handshakeFrom(src) // a direct address: see handleInitiation
		}
		p.nextFrom = netip.AddrPort{}
	}
	first := !p.endpoint.IsValid()
	if roam || first {
		p.endpoint = src // roaming
	}
	p.rx += uint64(len(msg))
	// Data that nothing was sent since is owed a keepalive. A keepalive is
	// not data: counting it, two nodes answered each other's keepalives
	// for as long as the session lived (findings W3).
	if data && p.unanswered.IsZero() {
		p.unanswered = now
		wake = now.Add(wireguard.KeepaliveTimeout)
	}
	if confirmed || first {
		// The new session's timers, that keepalive among them; or the
		// timers that waited for the peer to have an endpoint.
		wake = p.deadline(now)
	}
	queue := p.queue
	p.queue = nil
	p.mu.Unlock()
	if !wake.IsZero() {
		d.arm(wake)
	}
	for _, q := range queue {
		p.send(q, w, true)
	}
	if !data {
		return // keepalive
	}
	pkt, ok := trimPacket(pt)
	if !ok {
		return
	}
	// Cryptokey routing: a packet is taken from a peer only if packets to
	// its inner source would be sent to that same peer, by the longest
	// matching prefix over every peer's allowed IPs, as kernel WireGuard
	// does. The source being somewhere in the sender's own allowed IPs is
	// not enough once one peer holds more than single addresses (an exit
	// node's share of IPv4): another peer's address would lie inside it.
	srcIP, ok := srcAddr(pkt)
	if !ok || d.route(srcIP) != p {
		return
	}
	if d.opt.Filter != nil && !d.opt.Filter(p.key, pkt, true) {
		return
	}
	d.tun.Write(pkt)
}

// ---- timers ----

// arm makes the timer pass run at at, if it isn't set to run before. It is
// called whenever something becomes due sooner than before: an initiation
// was sent (its retry), a session was made (its rekey and its end), data
// arrived (the keepalive owed), the peers changed.
func (d *Device) arm(at time.Time) {
	if at.IsZero() {
		return
	}
	d.timerMu.Lock()
	if d.timerAt.IsZero() || at.Before(d.timerAt) {
		d.timerAt = at
		d.timer.Reset(max(at.Sub(d.now()), 0))
	}
	d.timerMu.Unlock()
}

// timers runs the timer pass when something is due. It used to run four
// times a second whether or not there was a session, or a peer (findings
// W1).
func (d *Device) timers() {
	defer d.wg.Done()
	w := &work{}
	for {
		select {
		case <-d.closed:
			return
		case <-d.timer.C:
		}
		d.wakeups.Add(1)
		d.timerMu.Lock()
		d.timerAt = time.Time{}
		d.timerMu.Unlock()
		now := d.now()
		var next time.Time
		for _, p := range d.peerList() {
			if t := p.tick(now, w); !t.IsZero() && (next.IsZero() || t.Before(next)) {
				next = t
			}
		}
		if !next.IsZero() {
			if soonest := now.Add(minTimerGap); next.Before(soonest) {
				next = soonest
			}
			d.arm(next)
		}
	}
}

// tick does what is due for the peer and returns when something next is
// (zero: nothing).
func (p *peer) tick(now time.Time, w *work) time.Time {
	d := p.d
	p.mu.Lock()
	inHandshake := !p.handshakeStarted.IsZero()
	// Give up a handshake after RekeyAttemptTime; drop queued packets.
	if inHandshake && d.since(now, p.handshakeStarted) >= wireguard.RekeyAttemptTime {
		p.handshakeStarted, p.queue, inHandshake = time.Time{}, nil, false
	}
	// The last initiation of a handshake that is not tried again has the
	// time to be answered that one followed by another has.
	if p.pendingIndex != 0 && !inHandshake && d.since(now, p.lastInitiation) >= p.retryAfter {
		p.forgetInitiation()
	}
	retry := inHandshake && p.endpoint.IsValid() && d.since(now, p.lastInitiation) >= p.retryAfter
	// A session past RejectAfterTime is over in both directions: its keys
	// are overwritten. One that a jump of the clock ended is replaced.
	if _, jumped := p.expire(now); jumped && !inHandshake {
		retry = true
	}
	kp := p.usable(now)
	ep := p.endpoint
	// Passive keepalive: data arrived and nothing was sent since. And the
	// persistent one.
	keepalive := kp != nil && ep.IsValid() &&
		((!p.unanswered.IsZero() && d.since(now, p.unanswered) >= wireguard.KeepaliveTimeout) ||
			(p.cfg.Keepalive > 0 && d.since(now, p.lastSent) >= p.cfg.Keepalive))
	// Initiator rekey before the session ages out, with traffic or without.
	rekey := kp != nil && kp.Initiator && !inHandshake && ep.IsValid() && d.since(now, kp.Created) >= wireguard.RekeyAfterTime
	held := p.rekeyHeld
	p.mu.Unlock()

	if rekey && held.IsZero() && d.opt.RotationDue != nil {
		// The PSK's rotation brings a handshake of its own (SetPSK with
		// rekey). If it is due about now, wait for it rather than
		// handshake now and again a second later; if it doesn't come, go
		// ahead.
		if due := d.opt.RotationDue(p.key); !due.IsZero() {
			if in := due.Sub(now); in <= rotationLead && in > -rotationGrace {
				held = due.Add(rotationGrace)
				p.mu.Lock()
				if p.current == kp {
					p.rekeyHeld = held
				}
				p.mu.Unlock()
			}
		}
	}
	if rekey && now.Before(held) {
		rekey = false
	}
	if retry || rekey {
		p.initiate(initNormal)
	}
	if keepalive {
		p.sealAndSend(kp, ep, nil, w, now)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.deadline(d.now())
}

// deadline is when tick next has something to do for the peer (zero:
// never, as things stand). p.mu is held.
func (p *peer) deadline(now time.Time) time.Time {
	d := p.d
	const none = time.Duration(-1)
	next := none
	want := func(in time.Duration) {
		if in = max(in, 0); next == none || in < next {
			next = in
		}
	}
	inHandshake := !p.handshakeStarted.IsZero()
	if inHandshake {
		want(wireguard.RekeyAttemptTime - d.since(now, p.handshakeStarted))
		if p.endpoint.IsValid() {
			want(p.retryAfter - d.since(now, p.lastInitiation))
		}
	} else if p.pendingIndex != 0 {
		want(p.retryAfter - d.since(now, p.lastInitiation)) // forgotten then
	}
	for _, kp := range []*wireguard.Keypair{p.current, p.previous, p.next} {
		if kp != nil {
			want(wireguard.RejectAfterTime - d.since(now, kp.Created))
		}
	}
	if kp := p.usable(now); kp != nil && p.endpoint.IsValid() {
		if !p.unanswered.IsZero() {
			want(wireguard.KeepaliveTimeout - d.since(now, p.unanswered))
		}
		if p.cfg.Keepalive > 0 {
			want(p.cfg.Keepalive - d.since(now, p.lastSent))
		}
		if kp.Initiator && !inHandshake {
			if now.Before(p.rekeyHeld) {
				want(p.rekeyHeld.Sub(now))
			} else {
				want(max(wireguard.RekeyAfterTime-d.since(now, kp.Created), p.retryAfter-d.since(now, p.lastInitiation)))
			}
		}
	}
	if next == none {
		return time.Time{}
	}
	return now.Add(next)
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

// underLoad counts one initiation (with a valid mac1) and reports whether
// that makes more than the threshold in the window.
func (d *Device) underLoad(now time.Time) bool {
	d.loadMu.Lock()
	defer d.loadMu.Unlock()
	if now.Sub(d.loadStart) > loadWindow {
		d.loadStart, d.loadCount = now, 0
	}
	d.loadCount++
	return d.loadCount > loadThreshold
}

// respUnderLoad reports whether handshake responses are under load: more
// than loadThreshold of them, each naming an initiation in flight and with
// a valid mac1, failed the handshake within loadWindow. failed counts one
// more. Responses that complete a handshake don't count, however many: a
// node with many peers gets as many at once when it starts, and none of
// them is load. It is counted apart from initiations, so that neither kind
// changes how the other is treated.
func (d *Device) respUnderLoad(now time.Time, failed bool) bool {
	d.loadMu.Lock()
	defer d.loadMu.Unlock()
	if now.Sub(d.respLoadStart) > loadWindow {
		if !failed {
			return false
		}
		d.respLoadStart, d.respLoadCount = now, 0
	}
	if failed {
		d.respLoadCount++
	}
	return d.respLoadCount > loadThreshold
}

// cookieSource is the address bytes a cookie is bound to (IP, then port).
func cookieSource(src netip.AddrPort) []byte {
	a := src.Addr().Unmap().As16()
	return append(a[:], byte(src.Port()>>8), byte(src.Port()))
}
