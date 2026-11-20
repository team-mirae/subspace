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
	"crypto/rand"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/pqpsk"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Timing and limits.
const (
	Rotate        = 120 * time.Second
	RetryEvery    = 5 * time.Second
	MaxPSKAge     = 10 * time.Minute
	fragPayload   = 1100
	reassemblyTTL = 10 * time.Second

	pendingTTL      = 10 * time.Second // initiator: give up waiting for a Resp
	confirmTTL      = 10 * time.Second // responder: wait this long for InitConf
	confResend      = time.Second      // initiator: resend InitConf until acked
	confTries       = 5
	minInitInterval = time.Second // responder: at most one Init per peer per second
	maxFragsPerSrc  = 4           // in-progress reassemblies per source address
	maxFrags        = 256         // in-progress reassemblies in total (oldest evicted)
	initsPerSecond  = 20          // responder: Inits processed per second from all sources
)

// Peer is someone to exchange PSKs with.
type Peer struct {
	WG        wireguard.PublicKey
	SPK       []byte           // static ML-KEM public key, from the signed map
	Endpoints []netip.AddrPort // candidate PQ addresses (IP + peer's PQ port)
	// Legacy marks a peer running a client older than the v2 exchange: we
	// use (and accept from it) the v1 exchange, whose responder installs
	// without key confirmation. Only for the rollout; the map says which.
	Legacy bool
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

	mu    sync.Mutex
	via   func(to netip.AddrPort, frame []byte) bool
	peers map[wireguard.PublicKey]*peerState
	frags map[string]*reassembly
	inits []time.Time // recent Inits processed (global CPU budget)
	// failClose lists peers whose static key changed: tick installs a
	// random PSK for them (SetPeers runs under the daemon's lock, where
	// installing would deadlock).
	failClose map[wireguard.PublicKey]bool
	installMu sync.Mutex // serializes check-and-install (see installIfCurrent)
	closed    chan struct{}
	wg        sync.WaitGroup
}

type peerState struct {
	Peer
	pskAt       time.Time // when the current PSK was established (zero = none)
	pending     *pqpsk.Pending
	lastAttempt time.Time
	lastFrom    netip.AddrPort // where the peer last reached us (authenticated exchanges only)
	failedAt    time.Time      // the PSK expired without renewal (failed closed); zero once renewed
	pendingAt   time.Time      // when pending was sent

	// v2 initiator: Resp2 checked, InitConf sent, waiting for the Ack.
	confirming *pqpsk.Confirmed
	confTo     netip.AddrPort
	confSent   time.Time
	confCount  int

	// v2 responder: Init2 answered, waiting for InitConf (by session id);
	// acked keeps recent Acks to answer InitConf retransmissions.
	awaiting map[[8]byte]*awaitConf
	acked    map[[8]byte]ackedConf
	lastInit time.Time
	// seq numbers PSK decisions; an install happens only if no newer
	// decision was made meanwhile (a fresh PSK is never overwritten by a
	// stale fail-closed one).
	seq uint64
}

type awaitConf struct {
	c  *pqpsk.Confirmed
	at time.Time
}

type ackedConf struct {
	ack []byte
	at  time.Time
}

type reassembly struct {
	src     netip.AddrPort
	parts   [][]byte
	got     int
	started time.Time
	expires time.Time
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
		peers: map[wireguard.PublicKey]*peerState{}, frags: map[string]*reassembly{}, closed: make(chan struct{})}
	m.wg.Add(2)
	go m.read()
	go m.loop()
	return m, nil
}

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
}

// SetPeers replaces the peer set, keeping state for peers that remain.
func (m *Manager) SetPeers(peers []Peer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keep := map[wireguard.PublicKey]bool{}
	for _, p := range peers {
		keep[p.WG] = true
		if st, ok := m.peers[p.WG]; ok {
			if !bytes.Equal(st.SPK, p.SPK) {
				// Key changed: start over, and fail closed now: the old PSK
				// must not outlive the key it was agreed with.
				st.pskAt, st.pending, st.confirming = time.Time{}, nil, nil
				st.awaiting, st.acked = nil, nil
				if m.failClose == nil {
					m.failClose = map[wireguard.PublicKey]bool{}
				}
				m.failClose[p.WG] = true
			}
			st.Peer = p
			continue
		}
		m.peers[p.WG] = &peerState{Peer: p}
	}
	for k, st := range m.peers {
		if !keep[k] {
			if st.pending != nil {
				st.pending.Wipe()
			}
			delete(m.peers, k)
		}
	}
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

func (m *Manager) designated(peer wireguard.PublicKey) bool {
	return bytes.Compare(m.static.WG[:], peer[:]) < 0
}

func (m *Manager) loop() {
	defer m.wg.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		m.tick()
		select {
		case <-m.closed:
			return
		case <-t.C:
		}
	}
}

func (m *Manager) tick() {
	now := m.now()
	type job struct {
		st     *peerState
		wg     wireguard.PublicKey
		spk    []byte
		legacy bool
		eps    []netip.AddrPort
	}
	var jobs []job
	type resend struct {
		msg []byte
		to  netip.AddrPort
	}
	var resends []resend
	var installs []install
	m.mu.Lock()
	for k := range m.failClose {
		if st, ok := m.peers[k]; ok {
			installs = append(installs, m.decide(st, randomPSK(), false))
		}
	}
	m.failClose = nil
	for k, st := range m.peers {
		if !st.pskAt.IsZero() && now.Sub(st.pskAt) > MaxPSKAge {
			st.pskAt, st.failedAt = time.Time{}, now
			m.log.Warn("PQ PSK expired without renewal; failing closed", "peer", k.String())
			installs = append(installs, m.decide(st, randomPSK(), false))
		}
		if st.pending != nil && now.Sub(st.pendingAt) > pendingTTL {
			st.pending.Wipe()
			st.pending = nil
		}
		for sid, a := range st.awaiting {
			if now.Sub(a.at) > confirmTTL {
				a.c.Wipe()
				delete(st.awaiting, sid)
			}
		}
		for sid, a := range st.acked {
			if now.Sub(a.at) > confirmTTL {
				delete(st.acked, sid)
			}
		}
		if c := st.confirming; c != nil && now.Sub(st.confSent) >= confResend {
			if st.confCount >= confTries {
				c.Wipe()
				st.confirming = nil // the next attempt starts over
			} else {
				st.confSent, st.confCount = now, st.confCount+1
				resends = append(resends, resend{c.InitConf(), st.confTo})
			}
		}
		due := st.pskAt.IsZero() || (m.designated(k) && now.Sub(st.pskAt) >= Rotate)
		if !due || st.confirming != nil || now.Sub(st.lastAttempt) < RetryEvery {
			continue
		}
		eps := st.Endpoints
		if st.lastFrom.IsValid() {
			eps = append([]netip.AddrPort{st.lastFrom}, eps...)
		}
		if len(eps) == 0 {
			continue
		}
		st.lastAttempt = now
		jobs = append(jobs, job{st: st, wg: st.WG, spk: st.SPK, legacy: st.Legacy, eps: eps})
	}
	m.mu.Unlock()
	for _, in := range installs {
		m.installIfCurrent(in)
	}
	for _, r := range resends {
		m.send(r.msg, r.to)
	}
	for _, j := range jobs {
		initiate := m.static.Initiate2
		if j.legacy {
			initiate = m.static.Initiate
		}
		msg, pend, err := initiate(j.wg, j.spk)
		if err != nil {
			continue
		}
		m.mu.Lock()
		if j.st.pending != nil {
			j.st.pending.Wipe()
		}
		j.st.pending, j.st.pendingAt = pend, now
		m.mu.Unlock()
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

// ---- framing: "SQ" | version 1 | msg id (4) | index | count | payload ----

// SetVia routes frames for some addresses (relayed peers' virtual
// addresses) elsewhere: via returns true if it took the frame.
func (m *Manager) SetVia(via func(to netip.AddrPort, frame []byte) bool) {
	m.mu.Lock()
	m.via = via
	m.mu.Unlock()
}

// Inject handles a frame that arrived another way (through a relay), as if
// it came from from.
func (m *Manager) Inject(frame []byte, from netip.AddrPort) {
	if msg := m.reassemble(frame, from); msg != nil {
		m.handle(msg, from)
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

func (m *Manager) read() {
	defer m.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, from, err := m.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-m.closed:
				return
			default:
				continue
			}
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if msg := m.reassemble(buf[:n], from); msg != nil {
			m.handle(msg, from)
		}
	}
}

func (m *Manager) reassemble(f []byte, from netip.AddrPort) []byte {
	if len(f) < 9 || f[0] != 'S' || f[1] != 'Q' || f[2] != 1 {
		return nil
	}
	idx, count := int(f[7]), int(f[8])
	if !validCount(count) || idx >= count {
		return nil
	}
	// The first fragment's first payload byte is the message type: its
	// fragment count is fixed.
	if idx == 0 && (len(f) < 10 || expectedCount(f[9]) != count) {
		return nil
	}
	if count == 1 {
		return bytes.Clone(f[9:])
	}
	key := from.String() + "/" + string(f[3:7])
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	perSrc := 0
	var oldestKey, oldestSrcKey string
	var oldest, oldestSrc time.Time
	for k, r := range m.frags {
		if now.After(r.expires) {
			delete(m.frags, k)
			continue
		}
		if oldestKey == "" || r.started.Before(oldest) {
			oldestKey, oldest = k, r.started
		}
		if r.src == from {
			perSrc++
			if oldestSrcKey == "" || r.started.Before(oldestSrc) {
				oldestSrcKey, oldestSrc = k, r.started
			}
		}
	}
	r, ok := m.frags[key]
	if !ok {
		// Make room by evicting the oldest (of this source first), so a
		// flood of first fragments can't lock everyone out.
		if perSrc >= maxFragsPerSrc {
			delete(m.frags, oldestSrcKey)
		} else if len(m.frags) >= maxFrags {
			delete(m.frags, oldestKey)
		}
		r = &reassembly{src: from, parts: make([][]byte, count), started: now, expires: now.Add(reassemblyTTL)}
		m.frags[key] = r
	}
	if len(r.parts) != count || r.parts[idx] != nil {
		return nil
	}
	r.parts[idx] = bytes.Clone(f[9:])
	r.got++
	if r.got < count {
		return nil
	}
	delete(m.frags, key)
	msg := bytes.Join(r.parts, nil)
	if expectedCount(msg[0]) != count {
		return nil
	}
	return msg
}

func fragCount(size int) int { return (size + fragPayload - 1) / fragPayload }

func expectedCount(t byte) int {
	switch t {
	case pqpsk.TypeInit, pqpsk.TypeInit2:
		return fragCount(pqpsk.InitSize)
	case pqpsk.TypeResp, pqpsk.TypeResp2:
		return fragCount(pqpsk.RespSize)
	case pqpsk.TypeInitConf, pqpsk.TypeAck:
		return fragCount(pqpsk.ConfSize)
	}
	return -1
}

func validCount(n int) bool {
	return n == fragCount(pqpsk.InitSize) || n == fragCount(pqpsk.RespSize) || n == fragCount(pqpsk.ConfSize)
}

func (m *Manager) handle(msg []byte, from netip.AddrPort) {
	lookup := func(k wireguard.PublicKey) ([]byte, bool) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if st, ok := m.peers[k]; ok {
			return st.SPK, true
		}
		return nil, false
	}
	switch msg[0] {
	case pqpsk.TypeInit, pqpsk.TypeInit2:
		if !m.allowInit() {
			return
		}
		if msg[0] == pqpsk.TypeInit {
			m.handleLegacyInit(msg, from, lookup)
			return
		}
		resp, c, err := m.static.Respond2(msg, lookup)
		if err != nil {
			m.log.Debug("PQ init rejected", "from", from, "err", err)
			return
		}
		m.mu.Lock()
		st, ok := m.peers[c.Peer]
		if !ok || m.now().Sub(st.lastInit) < minInitInterval {
			m.mu.Unlock()
			c.Wipe()
			return
		}
		st.lastInit = m.now()
		// Both sides initiated at once: the lower key's exchange wins.
		if st.pending != nil && m.designated(c.Peer) {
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
		st.awaiting[c.SessionID] = &awaitConf{c: c, at: m.now()}
		m.mu.Unlock()
		// Nothing changes until the initiator proves the key (InitConf).
		m.send(resp, from)
	case pqpsk.TypeInitConf:
		sid, ok := pqpsk.ConfSession(msg)
		if !ok {
			return
		}
		m.mu.Lock()
		var st *peerState
		var a *awaitConf
		var again []byte
		for _, s := range m.peers {
			if x, ok := s.awaiting[sid]; ok {
				st, a = s, x
				break
			}
			if x, ok := s.acked[sid]; ok && len(msg) == pqpsk.ConfSize {
				again = x.ack // a retransmitted InitConf: just ack again
			}
		}
		if a == nil || !a.c.CheckInitConf(msg) {
			m.mu.Unlock()
			if again != nil {
				m.send(again, from)
			}
			return
		}
		delete(st.awaiting, sid)
		if st.pending != nil { // our own attempt lost the race; drop it
			st.pending.Wipe()
			st.pending = nil
		}
		st.pskAt, st.lastFrom, st.failedAt = m.now(), from, time.Time{}
		if st.acked == nil {
			st.acked = map[[8]byte]ackedConf{}
		}
		ack := a.c.Ack()
		st.acked[sid] = ackedConf{ack: ack, at: m.now()}
		in := m.decide(st, a.c.PSK, false)
		a.c.Wipe()
		m.mu.Unlock()
		m.installIfCurrent(in)
		m.send(ack, from)
		m.log.Debug("PQ PSK established (responder)", "peer", in.peer.String())
	case pqpsk.TypeResp, pqpsk.TypeResp2:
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
		pend := st.pending
		m.mu.Unlock()
		// The pending state survives a failed check: a forged response
		// (the session id is visible on the wire) can't cancel it.
		if msg[0] == pqpsk.TypeResp {
			if !pend.V2 {
				m.finishLegacy(st, pend, msg, from)
			}
			return
		}
		if !pend.V2 {
			return
		}
		c, err := m.static.Finish2(pend, msg)
		if err != nil {
			m.log.Debug("PQ response rejected", "from", from, "err", err)
			return
		}
		m.mu.Lock()
		if st.pending == pend {
			st.pending = nil
		}
		if st.confirming != nil {
			st.confirming.Wipe()
		}
		st.confirming, st.confTo, st.confSent, st.confCount = c, from, m.now(), 1
		st.lastFrom = from
		m.mu.Unlock()
		m.send(c.InitConf(), from)
	case pqpsk.TypeAck:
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
		st.pskAt, st.lastFrom, st.failedAt = m.now(), from, time.Time{}
		in := m.decide(st, c.PSK, true)
		c.Wipe()
		m.mu.Unlock()
		m.installIfCurrent(in)
		m.log.Debug("PQ PSK established (initiator)", "peer", in.peer.String())
	}
}

// allowInit enforces the global Init budget (each costs a decapsulation
// and two encapsulations; the source may be spoofed).
func (m *Manager) allowInit() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	keep := m.inits[:0]
	for _, t := range m.inits {
		if now.Sub(t) < time.Second {
			keep = append(keep, t)
		}
	}
	m.inits = keep
	if len(m.inits) >= initsPerSecond {
		return false
	}
	m.inits = append(m.inits, now)
	return true
}

// handleLegacyInit answers a v1 Init, only from peers the map marks as
// legacy (older clients): v1 has no initiator confirmation.
func (m *Manager) handleLegacyInit(msg []byte, from netip.AddrPort, lookup func(wireguard.PublicKey) ([]byte, bool)) {
	resp, psk, who, err := m.static.Respond(msg, lookup)
	if err != nil {
		m.log.Debug("PQ init rejected", "from", from, "err", err)
		return
	}
	m.mu.Lock()
	st, ok := m.peers[who]
	if !ok || !st.Legacy || m.now().Sub(st.lastInit) < minInitInterval {
		m.mu.Unlock()
		return
	}
	st.lastInit = m.now()
	if st.pending != nil && m.designated(who) {
		m.mu.Unlock()
		return
	}
	if st.pending != nil {
		st.pending.Wipe()
		st.pending = nil
	}
	st.pskAt, st.lastFrom, st.failedAt = m.now(), from, time.Time{}
	in := m.decide(st, psk, false)
	m.mu.Unlock()
	m.send(resp, from)
	m.installIfCurrent(in)
}

func (m *Manager) finishLegacy(st *peerState, pend *pqpsk.Pending, msg []byte, from netip.AddrPort) {
	psk, err := m.static.Finish(pend, msg)
	if err != nil {
		m.log.Debug("PQ response rejected", "from", from, "err", err)
		return
	}
	m.mu.Lock()
	if st.pending == pend {
		st.pending = nil
	}
	st.pskAt, st.lastFrom, st.failedAt = m.now(), from, time.Time{}
	in := m.decide(st, psk, true)
	m.mu.Unlock()
	m.installIfCurrent(in)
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
