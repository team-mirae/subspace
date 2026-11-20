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
	// handshakeTimeout bounds the TLS handshake plus registration.
	handshakeTimeout = 10 * time.Second
	// maxRegisterFrame bounds the registration message. It is larger than
	// relayproto.MaxStreamFrame because the ticket bundle grows with the
	// node's peer set (about 64 bytes per peer); the 2-byte length prefix
	// allows up to 65535.
	maxRegisterFrame = 0xffff
	// streamQueue is the per-stream delivery backlog; deliveries beyond
	// it are dropped like a full UDP socket would.
	streamQueue  = 512
	writeTimeout = 10 * time.Second
	// maxConns bounds concurrent TLS connections.
	maxConns = 4096
)

// Options configures a Relay.
type Options struct {
	Cert      *tls.Certificate // relay identity (leaf + intermediate); SetCertificate swaps it
	Roots     *x509.CertPool   // pinned mesh root: node certificates must chain to it
	Cap       uint64           // daily egress cap in bytes; 0 refuses all relaying
	DayOffset time.Duration    // the cap day's fixed UTC offset
	Usage     state.Usage      // persisted counter to resume from
	Config    state.Config     // cached coordinator configuration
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

	mu        sync.Mutex
	ticketKey ed25519.PublicKey
	keySince  time.Time
	denylist  map[[relayproto.KeyLen]byte]bool
	enabled   bool
	byKey     map[[relayproto.KeyLen]byte]*reg
	bySession map[[relayproto.SessionLen]byte]*reg
	meter     *meter

	udpMu sync.Mutex
	udp   *net.UDPConn
}

// reg is one node registration, bound to its TLS connection.
type reg struct {
	nodeID   string
	key      [relayproto.KeyLen]byte
	dsts     map[[relayproto.KeyLen]byte]bool
	expires  time.Time
	session  [relayproto.SessionLen]byte
	mac      []byte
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
	r := &Relay{opt: opt, now: opt.Now, log: opt.Log, conns: make(chan struct{}, maxConns),
		byKey: map[[relayproto.KeyLen]byte]*reg{}, bySession: map[[relayproto.SessionLen]byte]*reg{}}
	if opt.Cert != nil {
		r.cert.Store(opt.Cert)
	}
	r.meter = newMeter(opt.DayOffset, opt.Cap, opt.Usage)
	r.meter.onWarn = func(day string, b, c uint64) {
		r.log.Warn("egress at 80% of the daily cap", "day", day, "bytes", b, "cap", c)
	}
	r.meter.onReset = func(day string) { r.log.Info("new cap day", "day", day) }
	r.meter.roll(r.now())
	r.applyLocked(opt.Config.TicketKey, opt.Config.Denylist, opt.Config.Enabled)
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
	closed := r.applyLocked(c.TicketKey, c.Denylist, c.Enabled)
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

func (r *Relay) applyLocked(key []byte, deny [][]byte, enabled bool) []*stream {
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
	var closed []*stream
	for k, g := range r.byKey {
		if r.denylist[k] {
			r.log.Info("dropping registration of denylisted key", "node", g.nodeID)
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

func (r *Relay) register(id api.NodeIdentity, req api.RelayRegister, st *stream) (*reg, api.RelayRegistered, error) {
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
	g := &reg{nodeID: id.NodeID, key: [relayproto.KeyLen]byte(t.SrcKey), expires: t.Expires, stream: st,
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
// layer is added here) until it is closed.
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
		select {
		case r.conns <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-r.conns }()
			r.HandleConn(tls.Server(c, cfg))
		}()
	}
}

// HandleConn runs one node connection: handshake, registration, then
// relayproto frames until it closes.
func (r *Relay) HandleConn(c *tls.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := c.Handshake(); err != nil {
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
		g, resp, err = r.register(id, req, st)
	}
	if err != nil {
		r.log.Info("registration refused", "node", id.NodeID, "remote", c.RemoteAddr(), "err", err)
		b, _ := json.Marshal(api.RelayRegistered{Error: err.Error()})
		c.Write(relayproto.AppendStream(nil, b))
		return
	}
	b, _ := json.Marshal(resp)
	if _, err := c.Write(relayproto.AppendStream(nil, b)); err != nil {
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
			st.send(relayproto.Status(code, d.Dst, resume))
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
	select {
	case s.q <- relayproto.AppendStream(nil, frame):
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

var zeroKey [relayproto.KeyLen]byte

func (r *Relay) handleUDP(b []byte, from netip.AddrPort) {
	if !relayproto.IsFrame(b) {
		return
	}
	switch relayproto.Type(b) {
	case relayproto.TypeEcho:
		txid, err := relayproto.ParseEcho(b)
		if err == nil {
			r.writeUDP(relayproto.EchoReply(txid, from), from)
		}
	case relayproto.TypeBind, relayproto.TypeKeepalive:
		g := r.authUDP(b, relayproto.SessionLen+relayproto.MACLen)
		if g == nil {
			r.writeUDP(relayproto.Status(relayproto.StatusBadSession, zeroKey, time.Time{}), from)
			return
		}
		r.mu.Lock()
		g.udpAddr, g.lastSeen = from, r.now()
		r.mu.Unlock()
	case relayproto.TypeData:
		g := r.authUDP(b, -1)
		if g == nil {
			dst := zeroKey
			if d, err := relayproto.ParseData(b, true); err == nil {
				dst = d.Dst
			}
			r.writeUDP(relayproto.Status(relayproto.StatusBadSession, dst, time.Time{}), from)
			return
		}
		d, err := relayproto.ParseData(b, true)
		if err != nil {
			return
		}
		if code, resume := r.forward(g, d); code != 0 {
			r.writeUDP(relayproto.Status(code, d.Dst, resume), from)
		}
	}
}

// authUDP finds the session of a UDP frame and checks its MAC; bodyLen,
// if >= 0, is the exact body length required.
func (r *Relay) authUDP(b []byte, bodyLen int) *reg {
	if bodyLen >= 0 && len(b) != 4+bodyLen {
		return nil
	}
	s, ok := relayproto.SessionOf(b)
	if !ok {
		return nil
	}
	r.mu.Lock()
	g := r.bySession[s]
	r.mu.Unlock()
	if g == nil || !relayproto.CheckMAC(g.mac, b) || !r.now().Before(g.expires) {
		return nil
	}
	return g
}

// ---- forwarding ----

// forward delivers d from src, or returns the status code to answer with.
func (r *Relay) forward(src *reg, d relayproto.DataFrame) (byte, time.Time) {
	now := r.now()
	frame := relayproto.Deliver(src.key, d.Channel, d.Payload)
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
		if !r.meter.take(now, len(frame)) {
			return relayproto.StatusLimitReached, r.meter.nextDay(now)
		}
		to := dst.udpAddr
		r.mu.Unlock()
		r.writeUDP(frame, to)
		r.mu.Lock()
		return 0, time.Time{}
	}
	size := 2 + len(frame)
	if !r.meter.take(now, size) {
		return relayproto.StatusLimitReached, r.meter.nextDay(now)
	}
	if !dst.stream.send(frame) {
		r.meter.refund(size) // backlog full: dropped, not sent
	}
	return 0, time.Time{}
}
