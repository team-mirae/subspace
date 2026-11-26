// SPDX-License-Identifier: BSD-2-Clause

// Package engine is the relay itself (docs/relay.md "Relay binary"): node
// registration over mutual TLS, the UDP listener (echo, bind, keepalive,
// data), forwarding between registered nodes under coordinator-signed
// tickets, the daily egress cap, and the configuration the coordinator
// pushes (ticket key, denylist, enabled).
//
// The relay only ever sees WireGuard ciphertext and PQ exchange messages;
// payloads are forwarded opaquely, channel byte preserved.
package engine

import (
	"bytes"
	"container/list"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/relay/state"
)

const (
	// BindFresh is how long a UDP binding is used after its last keepalive.
	BindFresh = 60 * time.Second
	// handshakeTimeout bounds the TLS handshake, and registerTimeout the
	// registration message after it.
	handshakeTimeout = 3 * time.Second
	registerTimeout  = 5 * time.Second
	// maxRegisterFrame bounds the registration message. It is larger than
	// relayproto.MaxStreamFrame because the ticket bundle grows with the
	// node's peer set (about 64 bytes per peer); the 2-byte length prefix
	// allows up to 65535.
	maxRegisterFrame = 0xffff
	// streamQueue is the per-stream delivery backlog; deliveries beyond
	// it are dropped like a full UDP socket would.
	streamQueue  = 512
	writeTimeout = 10 * time.Second
	// maxConns bounds concurrent connections of authenticated nodes (TLS
	// handshake done, client certificate verified), maxConnsPerNode those
	// of one node (a re-registration briefly needs two).
	maxConns        = 4096
	maxConnsPerNode = 4
	// Before the handshake completes, connections use a separate, small
	// budget, maxPerSource of it per source address (IPv4 address or
	// IPv6 /64), so idle connects can't lock nodes out. When the budget
	// is full, the oldest of them makes room for a new connection.
	maxPreHandshake = 256
	maxPerSource    = 8

	// DefaultNodeShare is the part of the daily cap one node may use.
	DefaultNodeShare = 0.25
	// DefaultNodeRate is the egress rate (bytes per second) one node may
	// cause, with nodeBurst of slack.
	DefaultNodeRate = 12_500_000 // 100 Mbit/s
	nodeBurst       = 2_000_000

	// Per source address (IPv4 address or IPv6 /64): all datagrams, before
	// any MAC is computed; and Echo, the only frame answered without
	// authentication.
	sourceRate, sourceBurst = 20_000, 20_000
	echoRate, echoBurst     = 10, 20
	// Status answers per node over UDP.
	statusRate, statusBurst = 20, 20
	// maxLimited bounds each limiter's table.
	maxLimited = 1 << 16
)

// Options configures a Relay.
type Options struct {
	Cert      *tls.Certificate // relay identity (leaf + intermediate); SetCertificate swaps it
	Roots     *x509.CertPool   // pinned mesh root: node certificates must chain to it
	Cap       uint64           // daily egress cap in bytes; 0 refuses all relaying
	DayOffset time.Duration    // the cap day's fixed UTC offset
	Usage     state.Usage      // persisted counter to resume from
	// NodeShare is the fraction of Cap one node may use per day (0:
	// DefaultNodeShare; 1 or more: no per-node limit).
	NodeShare float64
	// NodeRate is the egress rate one node may cause, in bytes per second
	// (0: DefaultNodeRate).
	NodeRate float64
	Config   state.Config // cached coordinator configuration
	// SaveUsage persists the counter (Flush calls it when it changed).
	SaveUsage func(state.Usage) error
	Now       func() time.Time
	Log       *slog.Logger
}

// Relay is one relay instance.
type Relay struct {
	cfgVersion uint64 // coordinator config version last applied (long-poll)
	opt        Options
	now        func() time.Time
	log        *slog.Logger
	cert       atomic.Pointer[tls.Certificate]
	conns      chan struct{}

	connMu   sync.Mutex
	pre      int                // connections before the handshake
	preBySrc map[netip.Addr]int // ... per source address
	preList  list.List          // ... oldest first (*preConn)
	byNode   map[string]int     // authenticated connections per node

	mu        sync.Mutex
	ticketKey ed25519.PublicKey
	keySince  time.Time
	denylist  map[[relayproto.KeyLen]byte]bool
	revoked   api.RevokedSet // revoked node certificate serials
	enabled   bool
	byKey     map[[relayproto.KeyLen]byte]*reg
	bySession map[[relayproto.SessionLen]byte]*reg
	meter     *meter
	nodeBytes map[string]uint64 // today's egress per source node
	nodeRate  *limiter[string]
	statusLim *limiter[string]
	sourceLim *limiter[netip.Addr]
	echoLim   *limiter[netip.Addr]

	udpMu sync.Mutex
	udp   *net.UDPConn
}

// reg is one node registration, bound to its TLS connection.
type reg struct {
	nodeID   string
	serial   string // client certificate serial (hex, as api.RevokedSet)
	key      [relayproto.KeyLen]byte
	dsts     map[[relayproto.KeyLen]byte]bool
	expires  time.Time
	session  [relayproto.SessionLen]byte
	mac      []byte
	rx       relayproto.Replay // counters of UDP frames from the node
	tx       uint64            // counter of the last UDP frame to the node
	bindCtr  uint64            // counter of the Bind/Keepalive that set udpAddr
	udpAddr  netip.AddrPort
	lastSeen time.Time
	stream   *stream
}

// New creates a relay.
func New(opt Options) *Relay {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	if opt.NodeShare <= 0 {
		opt.NodeShare = DefaultNodeShare
	}
	if opt.NodeRate <= 0 {
		opt.NodeRate = DefaultNodeRate
	}
	r := &Relay{opt: opt, now: opt.Now, log: opt.Log, conns: make(chan struct{}, maxConns),
		preBySrc: map[netip.Addr]int{}, byNode: map[string]int{},
		byKey: map[[relayproto.KeyLen]byte]*reg{}, bySession: map[[relayproto.SessionLen]byte]*reg{},
		nodeBytes: map[string]uint64{},
		nodeRate:  newLimiter[string](opt.NodeRate, max(nodeBurst, opt.NodeRate/4), maxLimited),
		statusLim: newLimiter[string](statusRate, statusBurst, maxLimited),
		sourceLim: newLimiter[netip.Addr](sourceRate, sourceBurst, maxLimited),
		echoLim:   newLimiter[netip.Addr](echoRate, echoBurst, maxLimited)}
	if opt.Cert != nil {
		r.cert.Store(opt.Cert)
	}
	r.meter = newMeter(opt.DayOffset, opt.Cap, opt.Usage)
	r.meter.onWarn = func(day string, b, c uint64) {
		r.log.Warn("egress at 80% of the daily cap", "day", day, "bytes", b, "cap", c)
	}
	r.meter.onReset = func(day string) {
		clear(r.nodeBytes)
		r.log.Info("new cap day", "day", day)
	}
	r.meter.roll(r.now())
	r.applyLocked(opt.Config.TicketKey, opt.Config.Denylist, opt.Config.RevokedSerials, opt.Config.Enabled)
	if !opt.Config.TicketKeySince.IsZero() {
		r.keySince = opt.Config.TicketKeySince
	}
	return r
}

// SetCertificate swaps the relay's TLS identity (after renewal).
func (r *Relay) SetCertificate(c *tls.Certificate) { r.cert.Store(c) }

// TLSConfig is the listener configuration: TLS 1.3, relay identity, node
// certificate required and verified against the pinned root for client
// auth.
func (r *Relay) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  r.opt.Roots,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := r.cert.Load(); c != nil {
				return c, nil
			}
			return nil, errors.New("relay: no certificate")
		},
	}
}

// ---- configuration from the coordinator ----

// Apply installs a configuration from the coordinator and returns it as
// it should be cached, and whether it changed anything. Registrations of
// newly denylisted keys are dropped at once.
func (r *Relay) Apply(c api.RelaySyncResponse) (state.Config, bool) {
	r.mu.Lock()
	before := r.configLocked()
	closed := r.applyLocked(c.TicketKey, c.Denylist, c.RevokedSerials, c.Enabled)
	r.cfgVersion = c.Version
	cfg := r.configLocked()
	r.mu.Unlock()
	for _, s := range closed {
		s.close()
	}
	b1, _ := json.Marshal(before)
	b2, _ := json.Marshal(cfg)
	return cfg, !bytes.Equal(b1, b2)
}

func (r *Relay) applyLocked(key []byte, deny [][]byte, revoked []string, enabled bool) []*stream {
	if len(key) == ed25519.PublicKeySize && !bytes.Equal(key, r.ticketKey) {
		if r.ticketKey != nil {
			r.log.Info("ticket key changed")
		}
		r.ticketKey = bytes.Clone(key)
		r.keySince = r.now()
	}
	if enabled != r.enabled {
		r.log.Info("relay enabled flag changed", "enabled", enabled)
	}
	r.enabled = enabled
	r.denylist = make(map[[relayproto.KeyLen]byte]bool, len(deny))
	for _, k := range deny {
		if len(k) == relayproto.KeyLen {
			r.denylist[[relayproto.KeyLen]byte(k)] = true
		}
	}
	r.revoked = api.NewRevokedSet(revoked)
	var closed []*stream
	for k, g := range r.byKey {
		switch {
		case r.denylist[k]:
			r.log.Info("dropping registration of denylisted key", "node", g.nodeID)
			closed = append(closed, r.dropLocked(g))
		case r.revoked[g.serial]:
			r.log.Info("dropping registration with a revoked certificate", "node", g.nodeID, "serial", g.serial)
			closed = append(closed, r.dropLocked(g))
		}
	}
	return closed
}

func (r *Relay) configLocked() state.Config {
	c := state.Config{TicketKey: bytes.Clone(r.ticketKey), TicketKeySince: r.keySince, Enabled: r.enabled}
	for k := range r.denylist {
		c.Denylist = append(c.Denylist, bytes.Clone(k[:]))
	}
	sort.Slice(c.Denylist, func(i, j int) bool { return bytes.Compare(c.Denylist[i], c.Denylist[j]) < 0 })
	for x := range r.revoked {
		c.RevokedSerials = append(c.RevokedSerials, x)
	}
	sort.Strings(c.RevokedSerials)
	return c
}

// SyncRequest is the usage report for the coordinator.
func (r *Relay) SyncRequest(version string) api.RelaySyncRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.meter.roll(r.now())
	return api.RelaySyncRequest{KnownVersion: r.cfgVersion, Day: r.meter.u.Day, EgressBytes: r.meter.u.Bytes, CapBytes: r.meter.cap,
		CapReached: r.meter.u.CapReachedTotal, Registrations: len(r.byKey), Version: version}
}

// Snapshot fills the relay's part of the status file.
func (r *Relay) Snapshot(s *state.Status) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.meter.roll(now)
	s.Day, s.EgressBytes, s.CapBytes, s.CapReachedTotal = r.meter.u.Day, r.meter.u.Bytes, r.meter.cap, r.meter.u.CapReachedTotal
	s.Enabled, s.TicketKeyKnown, s.TicketKeySince, s.Denylisted = r.enabled, r.ticketKey != nil, r.keySince, len(r.denylist)
	s.Registrations = s.Registrations[:0]
	for _, g := range r.byKey {
		e := state.Registration{NodeID: g.nodeID, Key: base64.StdEncoding.EncodeToString(g.key[:]), Expires: g.expires}
		if g.udpAddr.IsValid() {
			e.UDP, e.LastSeen = g.udpAddr.String(), g.lastSeen
		}
		s.Registrations = append(s.Registrations, e)
	}
	sort.Slice(s.Registrations, func(i, j int) bool { return s.Registrations[i].NodeID < s.Registrations[j].NodeID })
}

// Flush persists the egress counter if it changed.
func (r *Relay) Flush() error {
	r.mu.Lock()
	r.meter.roll(r.now())
	if !r.meter.dirty || r.opt.SaveUsage == nil {
		r.mu.Unlock()
		return nil
	}
	u := r.meter.u
	r.meter.dirty = false
	r.mu.Unlock()
	if err := r.opt.SaveUsage(u); err != nil {
		r.mu.Lock()
		r.meter.dirty = true
		r.mu.Unlock()
		return err
	}
	return nil
}

// Sweep drops registrations whose tickets have expired.
func (r *Relay) Sweep() {
	now := r.now()
	var closed []*stream
	r.mu.Lock()
	for _, g := range r.byKey {
		if !now.Before(g.expires) {
			r.log.Info("registration expired", "node", g.nodeID)
			closed = append(closed, r.dropLocked(g))
		}
	}
	r.nodeRate.prune(now)
	r.statusLim.prune(now)
	r.sourceLim.prune(now)
	r.echoLim.prune(now)
	r.mu.Unlock()
	for _, s := range closed {
		s.close()
	}
}

// Maintain flushes the counter every 5 s and sweeps expired registrations
// until ctx ends, then flushes once more.
func (r *Relay) Maintain(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			if err := r.Flush(); err != nil {
				r.log.Error("saving egress counter", "err", err)
			}
			return
		case <-t.C:
		}
		r.Sweep()
		if err := r.Flush(); err != nil {
			r.log.Error("saving egress counter", "err", err)
		}
	}
}

// dropLocked removes g; the caller closes the returned stream after
// unlocking.
func (r *Relay) dropLocked(g *reg) *stream {
	if r.byKey[g.key] == g {
		delete(r.byKey, g.key)
	}
	if r.bySession[g.session] == g {
		delete(r.bySession, g.session)
	}
	return g.stream
}

// ---- registration (TLS) ----

func (r *Relay) register(id api.NodeIdentity, leaf *x509.Certificate, req api.RelayRegister, st *stream) (*reg, api.RelayRegistered, error) {
	now := r.now()
	r.mu.Lock()
	key := r.ticketKey
	r.mu.Unlock()
	if key == nil {
		return nil, api.RelayRegistered{}, errors.New("relay has no ticket key yet")
	}
	t, err := req.Tickets.Verify(key)
	switch {
	case err != nil:
		return nil, api.RelayRegistered{}, errors.New("bad ticket signature")
	case t.SrcNode != id.NodeID:
		return nil, api.RelayRegistered{}, errors.New("tickets are for another node")
	case !now.Before(t.Expires):
		return nil, api.RelayRegistered{}, errors.New("tickets expired")
	case len(t.SrcKey) != relayproto.KeyLen:
		return nil, api.RelayRegistered{}, errors.New("malformed tickets")
	}
	g := &reg{nodeID: id.NodeID, serial: leaf.SerialNumber.Text(16), key: [relayproto.KeyLen]byte(t.SrcKey), expires: t.Expires, stream: st,
		dsts: make(map[[relayproto.KeyLen]byte]bool, len(t.Dsts)), mac: make([]byte, 32)}
	for _, d := range t.Dsts {
		if len(d) == relayproto.KeyLen {
			g.dsts[[relayproto.KeyLen]byte(d)] = true
		}
	}
	rand.Read(g.session[:])
	rand.Read(g.mac)

	r.mu.Lock()
	if r.denylist[g.key] {
		r.mu.Unlock()
		return nil, api.RelayRegistered{}, errors.New("denied")
	}
	if r.revoked.Has(leaf) {
		r.mu.Unlock()
		return nil, api.RelayRegistered{}, errors.New("certificate revoked")
	}
	var old *stream
	if prev := r.byKey[g.key]; prev != nil {
		old = r.dropLocked(prev) // the newest registration for a key wins
	}
	r.byKey[g.key] = g
	r.bySession[g.session] = g
	r.mu.Unlock()
	if old != nil && old != st {
		old.close()
	}
	return g, api.RelayRegistered{Session: bytes.Clone(g.session[:]), Key: bytes.Clone(g.mac), Expires: t.Expires}, nil
}

// ServeTLS accepts node connections on ln (a plain TCP listener; the TLS
// layer is added here) until it is closed. A connection first takes a slot
// of the small pre-handshake budget (refused when that, or its source
// address's part of it, is full) and has handshakeTimeout to complete the
// handshake with a valid node certificate; only then does it move to the
// main budget (findings #18).
func (r *Relay) ServeTLS(ln net.Listener) error {
	cfg := r.TLSConfig()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		src := netip.Addr{}
		if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
			src = sourceKey(ta.AddrPort().Addr())
		}
		pc := r.preAcquire(src, c)
		if pc == nil {
			c.Close()
			continue
		}
		go r.handleConn(tls.Server(c, cfg), pc)
	}
}

// preConn is a connection holding a pre-handshake slot.
type preConn struct {
	src  netip.Addr
	c    net.Conn
	elem *list.Element // nil once the slot is given back
}

// preAcquire takes a pre-handshake slot for a connection from src, or
// returns nil if src already holds its share. With the whole budget in
// use, the oldest connection still in its handshake is closed to make
// room: refusing instead would let anyone who can keep 256 idle connects
// open (a few dozen addresses) lock every node out of registering, while a
// real handshake, done in milliseconds, is never the oldest for long.
func (r *Relay) preAcquire(src netip.Addr, c net.Conn) *preConn {
	r.connMu.Lock()
	defer r.connMu.Unlock()
	if r.preBySrc[src] >= maxPerSource {
		return nil
	}
	if r.pre >= maxPreHandshake {
		old := r.preList.Front().Value.(*preConn)
		r.preDropLocked(old)
		if old.c != nil {
			old.c.Close() // its handshake fails; its handler finds the slot gone
		}
	}
	pc := &preConn{src: src, c: c}
	pc.elem = r.preList.PushBack(pc)
	r.pre++
	r.preBySrc[src]++
	return pc
}

func (r *Relay) preRelease(pc *preConn) {
	r.connMu.Lock()
	defer r.connMu.Unlock()
	r.preDropLocked(pc)
}

func (r *Relay) preDropLocked(pc *preConn) {
	if pc.elem == nil {
		return
	}
	r.preList.Remove(pc.elem)
	pc.elem = nil
	r.pre--
	if r.preBySrc[pc.src]--; r.preBySrc[pc.src] <= 0 {
		delete(r.preBySrc, pc.src)
	}
}

// mainAcquire takes a slot of the main budget for an authenticated node.
func (r *Relay) mainAcquire(node string) bool {
	r.connMu.Lock()
	defer r.connMu.Unlock()
	if r.byNode[node] >= maxConnsPerNode {
		return false
	}
	select {
	case r.conns <- struct{}{}:
	default:
		return false
	}
	r.byNode[node]++
	return true
}

func (r *Relay) mainRelease(node string) {
	r.connMu.Lock()
	defer r.connMu.Unlock()
	<-r.conns
	if r.byNode[node]--; r.byNode[node] <= 0 {
		delete(r.byNode, node)
	}
}

// handleConn runs one node connection: handshake (holding a pre-handshake
// slot), registration, then relayproto frames until it closes.
func (r *Relay) handleConn(c *tls.Conn, pc *preConn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	err := c.Handshake()
	r.preRelease(pc)
	if err != nil {
		r.log.Debug("tls handshake failed", "remote", c.RemoteAddr(), "err", err)
		return
	}
	cs := c.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return
	}
	id, err := api.ParseIdentity(cs.PeerCertificates[0])
	if err != nil {
		r.log.Info("rejected connection: no node identity", "remote", c.RemoteAddr())
		return
	}
	if !r.mainAcquire(id.NodeID) {
		r.log.Info("rejected connection: too many connections", "node", id.NodeID, "remote", c.RemoteAddr())
		return
	}
	defer r.mainRelease(id.NodeID)
	c.SetDeadline(time.Now().Add(registerTimeout))
	msg, err := readFrame(c, maxRegisterFrame)
	if err != nil {
		return
	}
	var req api.RelayRegister
	st := newStream(c)
	var g *reg
	var resp api.RelayRegistered
	if err = json.Unmarshal(msg, &req); err != nil {
		err = errors.New("malformed registration")
	} else {
		g, resp, err = r.register(id, cs.PeerCertificates[0], req, st)
	}
	if err != nil {
		r.log.Info("registration refused", "node", id.NodeID, "remote", c.RemoteAddr(), "err", err)
		b, _ := json.Marshal(api.RelayRegistered{Error: err.Error()})
		if b, err = relayproto.AppendStream(nil, b); err == nil {
			c.Write(b)
		}
		return
	}
	b, _ := json.Marshal(resp)
	if b, err = relayproto.AppendStream(nil, b); err == nil {
		_, err = c.Write(b)
	}
	if err != nil {
		r.unregister(g)
		return
	}
	c.SetDeadline(time.Time{})
	r.log.Info("registered", "node", id.NodeID, "remote", c.RemoteAddr(), "expires", resp.Expires)
	go st.run()
	defer r.unregister(g)
	for {
		f, err := readFrame(c, relayproto.MaxStreamFrame)
		if err != nil {
			return
		}
		if !relayproto.IsFrame(f) || relayproto.Type(f) != relayproto.TypeData {
			continue // nothing else is meaningful node → relay on the stream
		}
		d, err := relayproto.ParseData(f, false)
		if err != nil {
			continue
		}
		if code, resume := r.forward(g, d); code != 0 {
			st.send(relayproto.Status(nil, 0, code, d.Dst, resume))
		}
	}
}

func (r *Relay) unregister(g *reg) {
	r.mu.Lock()
	s := r.dropLocked(g)
	r.mu.Unlock()
	s.close()
}

func readFrame(rd io.Reader, max int) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(rd, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n == 0 || n > max {
		return nil, relayproto.ErrMalformed
	}
	b := make([]byte, n)
	_, err := io.ReadFull(rd, b)
	return b, err
}

// stream is the write side of a node's TLS connection: a bounded queue
// drained by one goroutine, so a slow node never blocks forwarding.
type stream struct {
	c    net.Conn
	q    chan []byte
	once sync.Once
	done chan struct{}
}

func newStream(c net.Conn) *stream {
	return &stream{c: c, q: make(chan []byte, streamQueue), done: make(chan struct{})}
}

// send queues a frame (stream framing added here); false if the queue is
// full or the stream closed.
func (s *stream) send(frame []byte) bool {
	if s == nil {
		return false
	}
	select {
	case <-s.done:
		return false
	default:
	}
	b, err := relayproto.AppendStream(nil, frame)
	if err != nil {
		return false
	}
	select {
	case s.q <- b:
		return true
	default:
		return false
	}
}

func (s *stream) run() {
	for {
		select {
		case <-s.done:
			return
		case b := <-s.q:
			s.c.SetWriteDeadline(time.Now().Add(writeTimeout))
			if _, err := s.c.Write(b); err != nil {
				s.close()
				return
			}
		}
	}
}

func (s *stream) close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		close(s.done)
		s.c.Close()
	})
}

// ---- UDP ----

// ServeUDP handles datagrams on conn until it is closed.
func (r *Relay) ServeUDP(conn *net.UDPConn) error {
	r.udpMu.Lock()
	r.udp = conn
	r.udpMu.Unlock()
	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		r.handleUDP(buf[:n], netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
	}
}

func (r *Relay) writeUDP(b []byte, to netip.AddrPort) {
	r.udpMu.Lock()
	c := r.udp
	r.udpMu.Unlock()
	if c != nil {
		c.WriteToUDPAddrPort(b, to)
	}
}

// handleUDP handles one datagram. Frames that fail authentication (unknown
// session, bad MAC, replayed or stale counter) are dropped without an
// answer, so spoofed sources draw nothing; the only frame answered without
// authentication is Echo, whose request is padded to the reply's size.
func (r *Relay) handleUDP(b []byte, from netip.AddrPort) {
	if !relayproto.IsFrame(b) {
		return
	}
	now := r.now()
	src := sourceKey(from.Addr())
	r.mu.Lock()
	ok := r.sourceLim.allow(src, now, 1)
	r.mu.Unlock()
	if !ok {
		return
	}
	switch relayproto.Type(b) {
	case relayproto.TypeEcho:
		txid, err := relayproto.ParseEcho(b)
		if err != nil {
			return
		}
		r.mu.Lock()
		ok := r.echoLim.allow(src, now, 1)
		r.mu.Unlock()
		if ok {
			r.writeUDP(relayproto.EchoReply(txid, from), from)
		}
	case relayproto.TypeBind, relayproto.TypeKeepalive:
		g, ctr := r.authUDP(b, relayproto.SessionLen+relayproto.CounterLen+relayproto.MACLen)
		if g == nil {
			return
		}
		r.mu.Lock()
		// Only the newest Bind/Keepalive moves the binding: a delayed one
		// from an old address doesn't take it back.
		if ctr > g.bindCtr {
			g.udpAddr, g.lastSeen, g.bindCtr = from, now, ctr
		}
		r.mu.Unlock()
	case relayproto.TypeData:
		g, _ := r.authUDP(b, -1)
		if g == nil {
			return
		}
		d, err := relayproto.ParseData(b, true)
		if err != nil {
			return
		}
		if code, resume := r.forward(g, d); code != 0 {
			r.mu.Lock()
			var st []byte
			if r.statusLim.allow(g.nodeID, now, 1) {
				g.tx++
				st = relayproto.Status(g.mac, g.tx, code, d.Dst, resume)
			}
			r.mu.Unlock()
			if st != nil {
				r.writeUDP(st, from)
			}
		}
	}
}

// authUDP finds the session of a UDP frame, checks its MAC and counter,
// and returns the registration and counter (nil if any check fails);
// size, if >= 0, is the exact body length required.
func (r *Relay) authUDP(b []byte, size int) (*reg, uint64) {
	if size >= 0 && len(b) != 4+size {
		return nil, 0
	}
	s, ctr, ok := relayproto.SessionOf(b)
	if !ok {
		return nil, 0
	}
	r.mu.Lock()
	g := r.bySession[s]
	r.mu.Unlock()
	if g == nil || !r.now().Before(g.expires) || !relayproto.CheckMAC(g.mac, b) {
		return nil, 0
	}
	r.mu.Lock()
	ok = g.rx.Accept(ctr)
	r.mu.Unlock()
	if !ok {
		return nil, 0
	}
	return g, ctr
}

// ---- forwarding ----

// forward delivers d from src, or returns the status code to answer with.
func (r *Relay) forward(src *reg, d relayproto.DataFrame) (byte, time.Time) {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.byKey[src.key] != src || !now.Before(src.expires):
		return relayproto.StatusBadSession, time.Time{} // superseded or expired: re-register
	case !r.enabled, r.denylist[src.key], r.denylist[d.Dst], !src.dsts[d.Dst]:
		return relayproto.StatusDenied, time.Time{}
	}
	dst := r.byKey[d.Dst]
	if dst == nil || !now.Before(dst.expires) {
		return relayproto.StatusNotRegistered, time.Time{}
	}
	if dst.udpAddr.IsValid() && now.Sub(dst.lastSeen) < BindFresh {
		// Over UDP, authenticated for dst with its session key.
		frame := relayproto.Deliver(dst.mac, dst.tx+1, src.key, d.Channel, d.Payload)
		if code, resume, ok := r.takeLocked(now, src, len(frame)); !ok {
			return code, resume
		}
		dst.tx++
		to := dst.udpAddr
		r.mu.Unlock()
		r.writeUDP(frame, to)
		r.mu.Lock()
		return 0, time.Time{}
	}
	frame := relayproto.Deliver(nil, 0, src.key, d.Channel, d.Payload)
	size := 2 + len(frame)
	if code, resume, ok := r.takeLocked(now, src, size); !ok {
		return code, resume
	}
	if !dst.stream.send(frame) {
		r.refundLocked(src, size) // backlog full: dropped, not sent
	}
	return 0, time.Time{}
}

// takeLocked reserves n bytes of egress for a frame from src: within its
// rate (else the frame is dropped silently, like congestion would), its
// share of the daily cap and the cap itself (else LimitReached).
func (r *Relay) takeLocked(now time.Time, src *reg, n int) (byte, time.Time, bool) {
	if !r.nodeRate.allow(src.nodeID, now, float64(n)) {
		return 0, time.Time{}, false
	}
	r.meter.roll(now)
	if r.opt.NodeShare < 1 {
		share := uint64(float64(r.meter.cap) * r.opt.NodeShare)
		if r.nodeBytes[src.nodeID]+uint64(n) > share {
			r.meter.u.CapReachedTotal++
			r.meter.dirty = true
			return relayproto.StatusLimitReached, r.meter.nextDay(now), false
		}
	}
	if !r.meter.take(now, n) {
		return relayproto.StatusLimitReached, r.meter.nextDay(now), false
	}
	r.nodeBytes[src.nodeID] += uint64(n)
	return 0, time.Time{}, true
}

func (r *Relay) refundLocked(src *reg, n int) {
	r.meter.refund(n)
	if b := r.nodeBytes[src.nodeID]; uint64(n) <= b {
		r.nodeBytes[src.nodeID] = b - uint64(n)
	}
}
