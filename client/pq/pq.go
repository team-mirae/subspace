// SPDX-License-Identifier: BSD-2-Clause

// Package pq runs the post-quantum PSK exchange (core/pqpsk) with every peer
// and injects the results into the datapath (docs/spec.md §2).
//
// The exchange uses its own UDP port: the kernel datapath owns WireGuard's
// port, so PQ messages can't share it there; using a separate port on every
// platform keeps one behavior. Messages (~2.3 KB) are split into fragments
// below typical path MTUs instead of relying on IP fragmentation.
//
// Rotation follows WireGuard's rekey interval (120 s). The peer with the
// lower WireGuard key is the designated initiator; either side initiates
// when it has no PSK yet, and simultaneous initiations are resolved in favor
// of the lower key. If no exchange succeeds for MaxPSKAge the peer's PSK is
// replaced with a random one, so the tunnel fails closed instead of ever
// falling back to a zero PSK.
package pq

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/pqpsk"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Timing and limits.
const (
	Rotate     = 120 * time.Second
	RetryEvery = 5 * time.Second
	// After quickRetries attempts RetryEvery apart with no sign of the peer,
	// the wait doubles up to maxRetryEvery (see retryWait).
	quickRetries  = 3
	maxRetryEvery = 5 * time.Minute
	MaxPSKAge     = 10 * time.Minute

	pendingTTL      = 10 * time.Second // initiator: give up waiting for a Resp
	confirmTTL      = 10 * time.Second // responder: wait this long for InitConf
	confResend      = time.Second      // initiator: resend InitConf until acked
	confTries       = 5
	minInitInterval = time.Second // responder: at most one Init per peer per second
	// maxCopies is how many other paths a copy of one Init is answered on,
	// each once (see answerCopy).
	maxCopies = 8
	// maxReAcks is how often the Ack of a finished exchange is sent again
	// for a retransmitted InitConf.
	maxReAcks = 8
)

// Peer is someone to exchange PSKs with.
type Peer struct {
	WG        wireguard.PublicKey
	SPK       []byte           // static ML-KEM public key, from the signed map
	Endpoints []netip.AddrPort // candidate PQ addresses (IP + peer's PQ port)
	// AuthInit is no longer read. Every Init is authenticated with a MAC
	// keyed from the X25519 secret of both WireGuard keys (and a
	// timestamp), which responders check before any ML-KEM work (findings
	// #25); the unauthenticated Init of clients older than v0.3.0 is
	// refused since v0.5.8 (#47). The field stays so callers compile.
	AuthInit bool
}

// Installer receives each new PSK (and random ones on expiry). rekey asks
// the datapath to start a WireGuard handshake now.
type Installer func(peer wireguard.PublicKey, psk wireguard.PresharedKey, rekey bool)

// Manager runs exchanges for a set of peers.
type Manager struct {
	static  *pqpsk.Static
	conn    *net.UDPConn
	install Installer
	log     *slog.Logger
	now     func() time.Time

	frags  fragTable   // messages in assembly (its own lock)
	trials trialBudget // scans for an Init's sender (its own lock)

	// timer wakes the loop when the next thing is due (see schedule), and
	// not otherwise: with no peer nothing ever wakes. ticks counts its
	// firings, for tests.
	timer *time.Timer
	ticks atomic.Uint64

	mu      sync.Mutex
	via     func(to netip.AddrPort, frame []byte) bool
	onFatal func(error)
	fatal   bool // onFatal was called
	peers   map[wireguard.PublicKey]*peerState
	// auth and known are what openInit reads to find an Init's sender; see
	// reindex.
	auth  []authKey
	known map[netip.Addr][]authKey
	// failClose lists peers whose static key changed: tick installs a
	// random PSK for them (SetPeers runs under the daemon's lock, where
	// installing would deadlock).
	failClose map[wireguard.PublicKey]bool
	wgPriv    *ecdh.PrivateKey // our WireGuard key, for Init authentication
	installMu sync.Mutex       // serializes check-and-install (see installIfCurrent)
	closed    chan struct{}
	wg        sync.WaitGroup
}

type peerState struct {
	Peer
	pskAt       time.Time // when the current PSK was established (zero = none)
	pending     *pqpsk.Pending
	lastAttempt time.Time
	tries       int // attempts since the peer last showed itself (retryWait)
	// kicked: the next attempt needn't wait out the backoff (Kick).
	kicked    bool
	lastFrom  netip.AddrPort // where the peer last reached us (authenticated exchanges only)
	failedAt  time.Time      // the PSK expired without renewal (failed closed); zero once renewed
	pendingAt time.Time      // when pending was sent

	// v2 initiator: Resp2 checked, InitConf sent, waiting for the Ack.
	confirming *pqpsk.Confirmed
	confTo     netip.AddrPort
	confSent   time.Time
	confCount  int

	// v2 responder: Init2 answered, waiting for InitConf (by session id);
	// acked keeps recent Acks to answer InitConf retransmissions.
	awaiting   map[[8]byte]*awaitConf
	acked      map[[8]byte]*ackedConf
	lastInit   time.Time
	authKey    []byte // MAC key for authenticated Inits (from the X25519 static-static secret)
	lastTS     int64  // newest authenticated Init timestamp seen from this peer (replay guard)
	lastMAC    []byte // that Init's MAC: other copies of it (other paths) get lastResp again
	lastResp   []byte // our Resp2 to it
	lastRespAt time.Time
	dupFrom    []netip.AddrPort // copies that arrived before lastResp existed
	respTo     []netip.AddrPort // where lastResp went: each source is answered once
	skewLogged time.Time        // when this peer's clock was last reported as off
	// seq numbers PSK decisions; an install happens only if no newer
	// decision was made meanwhile (a fresh PSK is never overwritten by a
	// stale fail-closed one).
	seq uint64
	// gen counts changes of the peer's static key. Work done without the
	// lock (answering an Init, checking a response) is dropped if the key
	// changed meanwhile: nothing agreed with the old key may be kept.
	gen uint64
}

type awaitConf struct {
	c  *pqpsk.Confirmed
	at time.Time
}

// ackedConf is a finished exchange, kept to acknowledge its InitConf again
// if the Ack was lost.
type ackedConf struct {
	conf   []byte // the InitConf that was accepted
	ack    []byte
	at     time.Time
	resent int
}

// New starts a manager listening on listen.
func New(static *pqpsk.Static, listen netip.AddrPort, install Installer, log *slog.Logger) (*Manager, error) {
	return newManager(static, listen, install, log, time.Now)
}

func newManager(static *pqpsk.Static, listen netip.AddrPort, install Installer, log *slog.Logger, now func() time.Time) (*Manager, error) {
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(listen))
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	m := &Manager{static: static, conn: conn, install: install, log: log, now: now,
		peers: map[wireguard.PublicKey]*peerState{}, closed: make(chan struct{})}
	m.timer = time.NewTimer(time.Hour)
	m.timer.Stop() // nothing is due until there are peers
	m.wg.Add(2)
	go m.read()
	go m.loop()
	return m, nil
}

// since is how long ago then was, as of now: by the wall clock too, so
// that a node that slept sees its PSKs as old as they are. On the
// monotonic clock alone, which stops during a sleep, a laptop woke
// believing its keys as fresh as when the lid closed, while its peers had
// failed closed long before and backed off (findings P1).
func (m *Manager) since(now, then time.Time) time.Duration { return wireguard.Elapsed(now, then) }

// Port returns the UDP port.
func (m *Manager) Port() uint16 { return uint16(m.conn.LocalAddr().(*net.UDPAddr).Port) }

// Close stops the manager.
func (m *Manager) Close() {
	select {
	case <-m.closed:
		return
	default:
	}
	close(m.closed)
	m.conn.Close()
	m.wg.Wait()
	// Nothing reads the exchanges in progress any more: wipe their secrets.
	m.mu.Lock()
	defer m.mu.Unlock()
	m.timer.Stop()
	for _, st := range m.peers {
		if st.pending != nil {
			st.pending.Wipe()
		}
		st.dropExchanges()
	}
}

// SetPeers replaces the peer set, keeping state for peers that remain.
func (m *Manager) SetPeers(peers []Peer) {
	var wipe []*pqpsk.Pending
	m.mu.Lock()
	keep := map[wireguard.PublicKey]bool{}
	for _, p := range peers {
		keep[p.WG] = true
		if st, ok := m.peers[p.WG]; ok {
			if !slices.Equal(st.Endpoints, p.Endpoints) {
				st.tries = 0 // new addresses to try: the peer may be back
			}
			if !bytes.Equal(st.SPK, p.SPK) {
				// Key changed: start over, and fail closed now: the old PSK
				// must not outlive the key it was agreed with.
				if st.pending != nil {
					wipe = append(wipe, st.pending)
				}
				st.dropExchanges()
				st.pskAt = time.Time{}
				st.gen++
				if m.failClose == nil {
					m.failClose = map[wireguard.PublicKey]bool{}
				}
				m.failClose[p.WG] = true
			}
			st.Peer = p
			continue
		}
		m.peers[p.WG] = &peerState{Peer: p, authKey: m.initKey(p.WG)}
	}
	for k, st := range m.peers {
		if !keep[k] {
			if st.pending != nil {
				wipe = append(wipe, st.pending)
			}
			st.dropExchanges()
			delete(m.peers, k)
		}
	}
	m.reindex()
	m.schedule() // new peers and new addresses are tried at once
	m.mu.Unlock()
	// Outside the lock: wiping waits for a response being checked.
	for _, p := range wipe {
		p.Wipe()
	}
}

// Kick makes the next exchange with a peer start as soon as it is due,
// whatever the retry backoff had reached: for when the caller has reason
// to think the path is back (the system woke, the network changed). An
// exchange is due when there is no PSK or the PSK is at its rotation
// time; a fresh PSK is left alone. Attempts stay a second apart.
func (m *Manager) Kick(peer wireguard.PublicKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st := m.peers[peer]; st != nil {
		st.tries, st.kicked = 0, true
		m.schedule()
	}
}

// KickAll is Kick for every peer.
func (m *Manager) KickAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, st := range m.peers {
		st.tries, st.kicked = 0, true
	}
	m.schedule()
}

// Seen tells the manager the datapath saw the peer alive: a valid
// WireGuard handshake initiation arrived from it. The retry backoff starts
// over, as it does for the peer's own PQ messages, so a peer that was
// switched off or asleep is tried again within RetryEvery of coming back
// instead of at the next step of a backoff that had reached minutes. It
// can't make attempts more frequent than RetryEvery, however often it is
// called: a peer chooses when its initiations arrive.
func (m *Manager) Seen(peer wireguard.PublicKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st := m.peers[peer]; st != nil && st.tries != 0 {
		st.tries = 0
		m.schedule()
	}
}

// SetOnFatal sets what is called, once, when the manager's socket keeps
// failing: PSKs can no longer rotate, and the owner should start over with
// a new manager.
func (m *Manager) SetOnFatal(f func(error)) {
	m.mu.Lock()
	m.onFatal = f
	m.mu.Unlock()
}

// dropExchanges forgets every exchange in progress with the peer, wiping
// the PSK copies they hold. The pending one is the caller's to wipe,
// outside the manager's lock.
func (st *peerState) dropExchanges() {
	st.pending = nil
	if st.confirming != nil {
		st.confirming.Wipe()
		st.confirming = nil
	}
	for _, a := range st.awaiting {
		a.c.Wipe()
	}
	st.awaiting, st.acked = nil, nil
	st.lastResp, st.dupFrom, st.respTo = nil, nil, nil
}

// Established reports when the current PSK with a peer was set up.
func (m *Manager) Established(peer wireguard.PublicKey) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.peers[peer]; ok {
		return st.pskAt
	}
	return time.Time{}
}

// retryWait is how long after an attempt the next one may follow when
// tries were made since the peer last showed itself: RetryEvery for the
// first few, then doubling up to maxRetryEvery. Each attempt is a 2.3 kB
// Init to up to four of the peer's addresses; every RetryEvery forever, to
// every peer that is switched off, that was nearly all the traffic of an
// idle node (and went to addresses that may no longer be the peer's). A
// peer that comes back starts its own exchange at once, and new addresses
// for it in a map start over here.
func retryWait(tries int) time.Duration {
	if tries <= quickRetries {
		return RetryEvery
	}
	return min(RetryEvery<<min(tries-quickRetries, 16), maxRetryEvery)
}

func (m *Manager) designated(peer wireguard.PublicKey) bool {
	return bytes.Compare(m.static.WG[:], peer[:]) < 0
}

// ownWins reports whether our own v2 exchange with st's peer is in flight
// and takes precedence over the peer's (we hold the lower key). m.mu is
// held.
func (m *Manager) ownWins(st *peerState) bool {
	return (st.pending != nil || st.confirming != nil) && m.designated(st.WG)
}

// loop runs tick when something is due. It used to run it every second,
// peers or not (findings W1).
func (m *Manager) loop() {
	defer m.wg.Done()
	for {
		select {
		case <-m.closed:
			return
		case <-m.timer.C:
		}
		m.ticks.Add(1)
		m.tick()
	}
}

// retryIn is how long until the next attempt may follow the last one.
func (m *Manager) retryIn(st *peerState, now time.Time) time.Duration {
	wait := retryWait(st.tries)
	if st.kicked {
		wait = minInitInterval
	}
	return wait - m.since(now, st.lastAttempt)
}

// attemptIn reports how long until an exchange with st is to be started
// (zero or less: now), and whether one is to be started at all as things
// stand. m.mu is held.
func (m *Manager) attemptIn(st *peerState, now time.Time) (time.Duration, bool) {
	if st.confirming != nil || st.authKey == nil || (len(st.Endpoints) == 0 && !st.lastFrom.IsValid()) {
		return 0, false
	}
	var due time.Duration // until the PSK wants renewing
	switch {
	case st.pskAt.IsZero():
	case m.designated(st.WG):
		due = Rotate - m.since(now, st.pskAt)
	default:
		return 0, false
	}
	return max(due, m.retryIn(st, now)), true
}

// schedule sets the timer for the earliest thing tick has to do, or stops
// it when there is nothing. It is called whenever that may have changed.
// m.mu is held.
func (m *Manager) schedule() {
	now := m.now()
	const none = time.Duration(-1)
	next := none
	want := func(d time.Duration) {
		if d = max(d, 0); next == none || d < next {
			next = d
		}
	}
	if len(m.failClose) > 0 {
		want(0)
	}
	for _, st := range m.peers {
		if !st.pskAt.IsZero() {
			want(MaxPSKAge - m.since(now, st.pskAt))
		}
		if st.pending != nil {
			want(pendingTTL - m.since(now, st.pendingAt))
		}
		for _, a := range st.awaiting {
			want(confirmTTL - m.since(now, a.at))
		}
		if st.confirming != nil {
			want(confResend - m.since(now, st.confSent))
		}
		if d, ok := m.attemptIn(st, now); ok {
			want(d)
		}
	}
	if next == none {
		m.timer.Stop()
		return
	}
	m.timer.Reset(next)
}

// tick does what is due and sets the timer for what comes next.
func (m *Manager) tick() {
	now := m.now()
	type job struct {
		st      *peerState
		wg      wireguard.PublicKey
		spk     []byte
		authKey []byte
		eps     []netip.AddrPort
	}
	var jobs []job
	type resend struct {
		msg []byte
		to  netip.AddrPort
	}
	var resends []resend
	var installs []install
	// Pending exchanges are wiped once the lock is released: Wipe waits
	// for a response being checked against them.
	var wipe []*pqpsk.Pending
	m.mu.Lock()
	for k := range m.failClose {
		if st, ok := m.peers[k]; ok {
			installs = append(installs, m.decide(st, randomPSK(), false))
		}
	}
	m.failClose = nil
	for k, st := range m.peers {
		// Every comparison here is "at or past" what schedule set the
		// timer for, so a wake at exactly that time does the work.
		if !st.pskAt.IsZero() && m.since(now, st.pskAt) >= MaxPSKAge {
			st.pskAt, st.failedAt = time.Time{}, now
			m.log.Warn("PQ PSK expired without renewal; failing closed", "peer", k.String())
			installs = append(installs, m.decide(st, randomPSK(), false))
		}
		if st.pending != nil && m.since(now, st.pendingAt) >= pendingTTL {
			wipe = append(wipe, st.pending)
			st.pending = nil
		}
		for sid, a := range st.awaiting {
			if m.since(now, a.at) >= confirmTTL {
				a.c.Wipe()
				delete(st.awaiting, sid)
			}
		}
		// (Nothing wakes for these: they hold no secret, and go the next
		// time something else is due.)
		for sid, a := range st.acked {
			if m.since(now, a.at) >= confirmTTL {
				delete(st.acked, sid)
			}
		}
		if c := st.confirming; c != nil && m.since(now, st.confSent) >= confResend {
			if st.confCount >= confTries {
				c.Wipe()
				st.confirming = nil // the next attempt starts over
			} else {
				st.confSent, st.confCount = now, st.confCount+1
				resends = append(resends, resend{c.InitConf(), st.confTo})
			}
		}
		if d, ok := m.attemptIn(st, now); !ok || d > 0 {
			continue
		}
		eps := st.Endpoints
		if st.lastFrom.IsValid() {
			eps = append([]netip.AddrPort{st.lastFrom}, eps...)
			// A rotation goes first only to where the peer last reached
			// us; every address if that gets no answer.
			if st.tries == 0 && !st.pskAt.IsZero() {
				eps = eps[:1]
			}
		}
		st.lastAttempt, st.kicked = now, false
		st.tries++
		jobs = append(jobs, job{st: st, wg: st.WG, spk: st.SPK, authKey: st.authKey, eps: eps})
	}
	m.schedule()
	m.mu.Unlock()
	for _, p := range wipe {
		p.Wipe()
	}
	for _, in := range installs {
		m.installIfCurrent(in)
	}
	for _, r := range resends {
		m.send(r.msg, r.to)
	}
	for _, j := range jobs {
		init, pend, err := m.static.Initiate2(j.wg, j.spk)
		if err != nil {
			continue
		}
		msg := m.sealInit(j.authKey, init)
		m.mu.Lock()
		old := j.st.pending
		j.st.pending, j.st.pendingAt = pend, now
		m.schedule()
		m.mu.Unlock()
		if old != nil {
			old.Wipe()
		}
		seen := map[netip.AddrPort]bool{}
		for i, ep := range j.eps {
			if seen[ep] || i >= 4 {
				continue
			}
			seen[ep] = true
			m.send(msg, ep)
		}
	}
}

// SetVia routes frames for some addresses (relayed peers' virtual
// addresses) elsewhere: via returns true if it took the frame.
func (m *Manager) SetVia(via func(to netip.AddrPort, frame []byte) bool) {
	m.mu.Lock()
	m.via = via
	m.mu.Unlock()
}

// Inject handles a frame that arrived another way (through a relay), as if
// it came from from: the sender's virtual address, which the relay code
// derives from the peer the relay named.
func (m *Manager) Inject(frame []byte, from netip.AddrPort) {
	if msg := m.frags.add(frame, from, true, m.now()); msg != nil {
		m.handle(msg, from, true)
	}
}

// FailedClosed reports whether the peer's PSK expired without renewal and
// hasn't been renewed since (its tunnel is down until an exchange succeeds).
func (m *Manager) FailedClosed(peer wireguard.PublicKey) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.peers[peer]
	return ok && !st.failedAt.IsZero()
}

func (m *Manager) send(msg []byte, to netip.AddrPort) {
	m.mu.Lock()
	via := m.via
	m.mu.Unlock()
	var id [4]byte
	rand.Read(id[:])
	count := (len(msg) + fragPayload - 1) / fragPayload
	for i := 0; i < count; i++ {
		part := msg[i*fragPayload : min((i+1)*fragPayload, len(msg))]
		frame := append([]byte{'S', 'Q', 1}, id[:]...)
		frame = append(frame, byte(i), byte(count))
		frame = append(frame, part...)
		if via != nil && via(to, frame) {
			continue
		}
		m.conn.WriteToUDPAddrPort(frame, to)
	}
}

// A read that fails is tried again after a pause that doubles up to a
// second, and after readFailuresFatal in a row the owner is told. It used
// to be tried again at once: a socket that failed for good spun a core and
// nobody learned of it (findings P11).
const (
	readPause         = 10 * time.Millisecond
	maxReadPause      = time.Second
	readFailuresFatal = 8
)

func (m *Manager) read() {
	defer m.wg.Done()
	buf := make([]byte, 2048)
	fails := 0
	for {
		n, from, err := m.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-m.closed:
				return
			default:
			}
			fails++
			if fails == readFailuresFatal {
				m.mu.Lock()
				f, told := m.onFatal, m.fatal
				m.fatal = true
				m.mu.Unlock()
				m.log.Error("PQ socket keeps failing; PSKs can't rotate", "err", err)
				if f != nil && !told {
					f(err)
				}
			}
			select {
			case <-m.closed:
				return
			case <-time.After(min(readPause<<min(fails-1, 10), maxReadPause)):
			}
			continue
		}
		fails = 0
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if msg := m.frags.add(buf[:n], from, false, m.now()); msg != nil {
			m.handle(msg, from, false)
		}
	}
}

// handle processes one message. relayed: it came through a relay (Inject).
func (m *Manager) handle(msg []byte, from netip.AddrPort, relayed bool) {
	if len(msg) == 0 {
		return
	}
	switch msg[0] {
	case TypeInitAuth:
		// Authenticated before any ML-KEM work. (A bare Init2, which
		// clients older than v0.3.0 sent, is not handled at all any more:
		// anyone could send one, and each cost a decapsulation and two
		// encapsulations and used the peer's one-per-second slot; findings
		// #47.)
		o, ok := m.openInit(msg, from, relayed)
		switch {
		case !ok:
		case o.dup:
			m.answerCopy(o.peer, from)
		default:
			m.handleInit(o, from)
		}
	case pqpsk.TypeInitConf:
		m.handleInitConf(msg, from)
	case pqpsk.TypeResp2:
		m.handleResp(msg, from)
	case pqpsk.TypeAck:
		m.handleAck(msg, from)
	}
}

// answerCopy answers another copy of the Init we last accepted from peer,
// which arrived from from, with the response that Init got: once per
// source, so a recorded Init can't be used to send our response to an
// address again and again (findings #79).
func (m *Manager) answerCopy(peer wireguard.PublicKey, from netip.AddrPort) {
	m.mu.Lock()
	st := m.peers[peer]
	if st == nil {
		m.mu.Unlock()
		return
	}
	resp := st.lastResp
	switch {
	case resp == nil:
		// The response is still being made: answered once it exists.
		if len(st.dupFrom) < maxCopies && !slices.Contains(st.dupFrom, from) {
			st.dupFrom = append(st.dupFrom, from)
		}
	case m.since(m.now(), st.lastRespAt) >= confirmTTL, len(st.respTo) >= maxCopies, slices.Contains(st.respTo, from):
		resp = nil
	default:
		st.respTo = append(st.respTo, from)
	}
	m.mu.Unlock()
	if resp != nil {
		m.send(resp, from)
	}
}

// handleInit answers a fresh authenticated Init.
func (m *Manager) handleInit(o opened, from netip.AddrPort) {
	if len(o.inner) == 0 || o.inner[0] != pqpsk.TypeInit2 {
		return
	}
	// openInit identified the sender by its MAC; the encrypted identity
	// inside must be the same peer.
	var gen uint64
	lookup := func(k wireguard.PublicKey) ([]byte, bool) {
		if k != o.peer {
			return nil, false
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if st, ok := m.peers[k]; ok {
			gen = st.gen
			return st.SPK, true
		}
		return nil, false
	}
	resp, c, err := m.static.Respond2(o.inner, lookup)
	if err != nil {
		m.log.Debug("PQ init rejected", "from", from, "err", err)
		return
	}
	now := m.now()
	m.mu.Lock()
	st, ok := m.peers[c.Peer]
	if !ok || c.Peer != o.peer || st.gen != gen {
		m.mu.Unlock()
		c.Wipe()
		return
	}
	st.tries = 0 // the peer is there
	// Both sides initiated at once: the lower key's exchange wins, for
	// as long as it is in flight (Init sent, or InitConf sent and not
	// yet acked). Answering the other side's Init in the second half
	// let both exchanges finish, in a different order at each end.
	if m.ownWins(st) {
		m.schedule()
		m.mu.Unlock()
		c.Wipe()
		return
	}
	if st.awaiting == nil {
		st.awaiting = map[[8]byte]*awaitConf{}
	}
	if len(st.awaiting) >= 4 { // keep the newest few
		for sid := range st.awaiting {
			st.awaiting[sid].c.Wipe()
			delete(st.awaiting, sid)
			break
		}
	}
	st.awaiting[c.SessionID] = &awaitConf{c: c, at: now}
	st.lastResp, st.lastRespAt = resp, now
	// Copies that came by other paths while the response was being made
	// are answered too.
	to := []netip.AddrPort{from}
	for _, a := range st.dupFrom {
		if !slices.Contains(to, a) {
			to = append(to, a)
		}
	}
	st.dupFrom, st.respTo = nil, to
	m.schedule()
	m.mu.Unlock()
	// Nothing changes until the initiator proves the key (InitConf).
	for _, a := range to {
		m.send(resp, a)
	}
}

func (m *Manager) handleInitConf(msg []byte, from netip.AddrPort) {
	sid, ok := pqpsk.ConfSession(msg)
	if !ok {
		return
	}
	now := m.now()
	m.mu.Lock()
	var st *peerState
	var a *awaitConf
	var again []byte
	// Session ids travel in clear, so another peer can use one it saw:
	// every peer waiting on this id is tried, not only the first found
	// (which made the right peer's InitConf miss; findings #78).
	for _, s := range m.peers {
		if x, ok := s.awaiting[sid]; ok && x.c.CheckInitConf(msg) {
			st, a = s, x
			break
		}
		// A retransmission of the InitConf of a finished exchange: its Ack
		// was lost, so it is sent again. Only for that very InitConf, and
		// not without end (findings #79).
		if x, ok := s.acked[sid]; ok && x.resent < maxReAcks && subtle.ConstantTimeCompare(x.conf, msg) == 1 {
			x.resent++
			again = x.ack
		}
	}
	if a == nil {
		m.mu.Unlock()
		if again != nil {
			m.send(again, from)
		}
		return
	}
	delete(st.awaiting, sid)
	if m.ownWins(st) {
		// An Init we answered before starting our own exchange: ours
		// wins, so this one must not install here either (the peer gets
		// no Ack and takes ours).
		a.c.Wipe()
		m.schedule()
		m.mu.Unlock()
		return
	}
	// Our own attempt lost the race; drop all of it, so a late Ack
	// can't put our PSK back over the one both ends now hold.
	lost := st.pending
	st.pending = nil
	if st.confirming != nil {
		st.confirming.Wipe()
		st.confirming = nil
	}
	st.pskAt, st.failedAt, st.tries = now, time.Time{}, 0
	m.heardFrom(st, from)
	if st.acked == nil {
		st.acked = map[[8]byte]*ackedConf{}
	}
	ack := a.c.Ack()
	st.acked[sid] = &ackedConf{conf: bytes.Clone(msg), ack: ack, at: now}
	in := m.decide(st, a.c.PSK, false)
	a.c.Wipe()
	m.schedule()
	m.mu.Unlock()
	if lost != nil {
		lost.Wipe()
	}
	m.installIfCurrent(in)
	m.send(ack, from)
	m.log.Debug("PQ PSK established (responder)", "peer", in.peer.String())
}

func (m *Manager) handleResp(msg []byte, from netip.AddrPort) {
	sid, ok := pqpsk.SessionOf(msg)
	if !ok {
		return
	}
	m.mu.Lock()
	var st *peerState
	for _, s := range m.peers {
		if s.pending != nil && s.pending.SessionID == sid {
			st = s
		}
	}
	if st == nil {
		m.mu.Unlock()
		return
	}
	pend, gen := st.pending, st.gen
	m.mu.Unlock()
	// The pending state survives a failed check: a forged response
	// (the session id is visible on the wire) can't cancel it. It is
	// checked without the manager's lock; the timer may wipe it meanwhile,
	// which the pending state's own lock makes safe.
	c, err := m.static.Finish2(pend, msg)
	if err != nil {
		m.log.Debug("PQ response rejected", "from", from, "err", err)
		return
	}
	m.mu.Lock()
	if m.peers[c.Peer] != st || st.gen != gen {
		m.mu.Unlock()
		c.Wipe()
		return // the peer went, or its key changed, while this was checked
	}
	if st.pending == pend {
		st.pending = nil
	}
	if st.confirming != nil {
		st.confirming.Wipe()
	}
	st.confirming, st.confTo, st.confSent, st.confCount = c, from, m.now(), 1
	st.tries = 0
	m.heardFrom(st, from)
	conf := c.InitConf()
	m.schedule()
	m.mu.Unlock()
	m.send(conf, from)
}

func (m *Manager) handleAck(msg []byte, from netip.AddrPort) {
	sid, ok := pqpsk.ConfSession(msg)
	if !ok {
		return
	}
	m.mu.Lock()
	var st *peerState
	for _, s := range m.peers {
		if s.confirming != nil && s.confirming.SessionID == sid {
			st = s
		}
	}
	if st == nil || !st.confirming.CheckAck(msg) {
		m.mu.Unlock()
		return
	}
	c := st.confirming
	st.confirming = nil
	// Our exchange is the one both ends hold now: an Init of the peer's
	// that we answered meanwhile must not complete after it.
	for sid, a := range st.awaiting {
		a.c.Wipe()
		delete(st.awaiting, sid)
	}
	st.pskAt, st.failedAt, st.tries = m.now(), time.Time{}, 0
	m.heardFrom(st, from)
	in := m.decide(st, c.PSK, true)
	c.Wipe()
	m.schedule()
	m.mu.Unlock()
	m.installIfCurrent(in)
	m.log.Debug("PQ PSK established (initiator)", "peer", in.peer.String())
}

// heardFrom records where an authenticated message of the peer's came
// from. m.mu is held.
func (m *Manager) heardFrom(st *peerState, from netip.AddrPort) {
	if st.lastFrom == from {
		return
	}
	st.lastFrom = from
	m.reindex() // its Inits are expected from there now
}

type install struct {
	peer  wireguard.PublicKey
	psk   wireguard.PresharedKey
	rekey bool
	seq   uint64
}

// decide records a new PSK decision for st (m.mu held) and returns it.
func (m *Manager) decide(st *peerState, psk wireguard.PresharedKey, rekey bool) install {
	st.seq++
	return install{peer: st.WG, psk: psk, rekey: rekey, seq: st.seq}
}

// installIfCurrent installs a decision unless a newer one superseded it.
// Never called with m.mu held: the installer takes the daemon's lock.
func (m *Manager) installIfCurrent(in install) {
	m.installMu.Lock()
	defer m.installMu.Unlock()
	m.mu.Lock()
	st, ok := m.peers[in.peer]
	current := ok && st.seq == in.seq
	m.mu.Unlock()
	if current {
		m.install(in.peer, in.psk, in.rekey)
	}
}

func randomPSK() wireguard.PresharedKey {
	var r wireguard.PresharedKey
	rand.Read(r[:])
	return r
}
