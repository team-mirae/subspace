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

// Timing.
const (
	Rotate        = 120 * time.Second
	RetryEvery    = 5 * time.Second
	MaxPSKAge     = 10 * time.Minute
	fragPayload   = 1100
	reassemblyTTL = 10 * time.Second
)

// Peer is someone to exchange PSKs with.
type Peer struct {
	WG        wireguard.PublicKey
	SPK       []byte           // static ML-KEM public key, from the signed map
	Endpoints []netip.AddrPort // candidate PQ addresses (IP + peer's PQ port)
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

	mu     sync.Mutex
	via    func(to netip.AddrPort, frame []byte) bool
	peers  map[wireguard.PublicKey]*peerState
	frags  map[string]*reassembly
	closed chan struct{}
	wg     sync.WaitGroup
}

type peerState struct {
	Peer
	pskAt       time.Time // when the current PSK was established (zero = none)
	pending     *pqpsk.Pending
	lastAttempt time.Time
	lastFrom    netip.AddrPort // where the peer last reached us
	failedAt    time.Time      // the PSK expired without renewal (failed closed); zero once renewed
}

type reassembly struct {
	parts   [][]byte
	got     int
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
			if !bytes.Equal(st.SPK, p.SPK) { // key changed: start over
				st.pskAt, st.pending = time.Time{}, nil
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
		st  *peerState
		eps []netip.AddrPort
	}
	var jobs []job
	var expired []wireguard.PublicKey
	m.mu.Lock()
	for k, st := range m.peers {
		if !st.pskAt.IsZero() && now.Sub(st.pskAt) > MaxPSKAge {
			st.pskAt, st.failedAt = time.Time{}, now
			expired = append(expired, k)
		}
		due := st.pskAt.IsZero() || (m.designated(k) && now.Sub(st.pskAt) >= Rotate)
		if !due || now.Sub(st.lastAttempt) < RetryEvery {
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
		jobs = append(jobs, job{st, eps})
	}
	m.mu.Unlock()
	for _, k := range expired {
		m.log.Warn("PQ PSK expired without renewal; failing closed", "peer", k.String())
		var r wireguard.PresharedKey
		rand.Read(r[:])
		m.install(k, r, false)
	}
	for _, j := range jobs {
		msg, pend, err := m.static.Initiate(j.st.WG, j.st.SPK)
		if err != nil {
			continue
		}
		m.mu.Lock()
		if j.st.pending != nil {
			j.st.pending.Wipe()
		}
		j.st.pending = pend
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
	if count == 0 || count > 4 || idx >= count {
		return nil
	}
	if count == 1 {
		return bytes.Clone(f[9:])
	}
	key := from.String() + "/" + string(f[3:7])
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for k, r := range m.frags {
		if now.After(r.expires) {
			delete(m.frags, k)
		}
	}
	if len(m.frags) > 256 {
		return nil
	}
	r, ok := m.frags[key]
	if !ok {
		r = &reassembly{parts: make([][]byte, count), expires: now.Add(reassemblyTTL)}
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
	return bytes.Join(r.parts, nil)
}

func (m *Manager) handle(msg []byte, from netip.AddrPort) {
	switch msg[0] {
	case pqpsk.TypeInit:
		resp, psk, who, err := m.static.Respond(msg, func(k wireguard.PublicKey) ([]byte, bool) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if st, ok := m.peers[k]; ok {
				return st.SPK, true
			}
			return nil, false
		})
		if err != nil {
			m.log.Debug("PQ init rejected", "from", from, "err", err)
			return
		}
		m.mu.Lock()
		st, ok := m.peers[who]
		if !ok {
			m.mu.Unlock()
			return
		}
		// Both sides initiated at once: the lower key's exchange wins.
		if st.pending != nil && m.designated(who) {
			m.mu.Unlock()
			return
		}
		if st.pending != nil {
			st.pending.Wipe()
			st.pending = nil
		}
		st.pskAt, st.lastFrom, st.failedAt = m.now(), from, time.Time{}
		m.mu.Unlock()
		m.send(resp, from)
		m.install(who, psk, false)
		m.log.Debug("PQ PSK established (responder)", "peer", who.String())
	case pqpsk.TypeResp:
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
		st.pending = nil
		m.mu.Unlock()
		psk, err := m.static.Finish(pend, msg)
		if err != nil {
			m.log.Debug("PQ response rejected", "from", from, "err", err)
			return
		}
		m.mu.Lock()
		st.pskAt, st.lastFrom, st.failedAt = m.now(), from, time.Time{}
		m.mu.Unlock()
		m.install(st.WG, psk, true)
		m.log.Debug("PQ PSK established (initiator)", "peer", st.WG.String())
	}
}
