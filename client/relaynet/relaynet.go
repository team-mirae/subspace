// SPDX-License-Identifier: BSD-2-Clause

// Package relaynet keeps a node registered with every relay in its map and
// moves WireGuard and PQ datagrams through them (docs/relay.md).
//
// Each relay gets a mutually authenticated TLS connection (node cert ↔
// relay cert, both from the mesh CA) carrying the registration and, when UDP
// doesn't work, the frames themselves. Over UDP the node binds its source
// address to the session, keeps the NAT mapping alive and echoes to learn
// its public mapping; frames then go over UDP with a per-session MAC.
package relaynet

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
)

// Timing.
const (
	keepaliveEvery = 20 * time.Second
	udpFresh       = 60 * time.Second // UDP path counts as working this long after an echo reply
	dialTimeout    = 10 * time.Second
	maxBackoff     = 60 * time.Second
	unreachableFor = 5 * time.Second // after NotRegistered/Denied for a destination
	// A NotRegistered/Denied is believed only for a destination a frame went
	// to through that relay within statusWindow, and a relay never has more
	// than maxTracked destinations marked or remembered at once.
	statusWindow = 10 * time.Second
	maxTracked   = 4096
	// maxExhausted bounds how long a LimitReached keeps a relay unused,
	// whatever resume time it names (cap days are 24 h, plus slack).
	maxExhausted = 25 * time.Hour
	// sendQueue is how many frames wait for a relay's TLS writer; more are
	// dropped, as a full socket buffer would.
	sendQueue = 256
	// A relay whose TLS stream timed out a write is tried after the others
	// for stallHold, doubling with each time up to maxStallHold; stallForget
	// without one starts over.
	stallHold    = time.Minute
	maxStallHold = 15 * time.Minute
	stallForget  = time.Hour
)

// writeTimeout bounds one frame's write to a relay's TLS stream (a
// variable for tests).
var writeTimeout = 5 * time.Second

// Config wires a Manager into the daemon.
type Config struct {
	Log  *slog.Logger
	Self [relayproto.KeyLen]byte // this node's WireGuard public key
	// Cert is the node identity (client cert for relays); Roots pins the
	// mesh root relays' certs must chain to.
	Cert  func() (*tls.Certificate, error)
	Roots *x509.CertPool
	// SendUDP sends a datagram to a relay from the socket whose NAT mapping
	// matters (the userspace WireGuard socket). Nil: the Manager uses its own.
	SendUDP func(b []byte, to netip.AddrPort) error
	// Deliver receives a payload a relay forwarded from src.
	Deliver func(src [relayproto.KeyLen]byte, channel byte, payload []byte)
	// Revoked returns the certificates to refuse (from the current map).
	Revoked func() api.RevokedSet
	// IsPeer reports whether src is a current WireGuard peer; deliveries
	// from any other key are dropped before Deliver (nil: all dropped).
	IsPeer func(src [relayproto.KeyLen]byte) bool
	// Resolve looks up a relay host (tests override it).
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Manager runs all relay connections.
type Manager struct {
	cfg Config
	own *net.UDPConn // when cfg.SendUDP is nil

	mu      sync.Mutex
	relays  map[string]*relay
	tickets *api.SignedTickets
	closed  bool
	echoes  map[[relayproto.TxIDLen]byte]echoWait
}

type echoWait struct {
	r    *relay
	sent time.Time
}

type relay struct {
	m    *Manager
	info api.Relay

	cancel context.CancelFunc
	rereg  chan struct{} // new tickets to register (cap 1)

	mu             sync.Mutex
	tickets        *api.SignedTickets
	conn           *tls.Conn
	sendq          chan []byte // frames for conn's writer (see serve)
	session        [relayproto.SessionLen]byte
	key            []byte
	tx             uint64            // counter of the last UDP frame sent on this session
	rx             relayproto.Replay // counters of UDP frames from the relay
	registered     time.Time
	udpAddr        netip.AddrPort
	udpOK          time.Time
	rtt            time.Duration
	mapped         netip.AddrPort
	exhaustedUntil time.Time
	unreachable    map[[relayproto.KeyLen]byte]time.Time
	sentTo         map[[relayproto.KeyLen]byte]time.Time // destinations of recent frames
	stalledUntil   time.Time                             // tried after the other relays until then
	stalledFor     time.Duration                         // the current hold (see stallHold)
	lastErr        string
}

// New returns a Manager; call Update with the relays from each map.
func New(cfg Config) (*Manager, error) {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Resolve == nil {
		cfg.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			if a, err := netip.ParseAddr(host); err == nil {
				return []netip.Addr{a}, nil
			}
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	m := &Manager{cfg: cfg, relays: map[string]*relay{}, echoes: map[[relayproto.TxIDLen]byte]echoWait{}}
	if cfg.SendUDP == nil {
		c, err := net.ListenUDP("udp", nil)
		if err != nil {
			return nil, err
		}
		m.own = c
		m.cfg.SendUDP = func(b []byte, to netip.AddrPort) error {
			_, err := c.WriteToUDPAddrPort(b, to)
			return err
		}
		go m.readOwn()
	}
	go m.ticker()
	return m, nil
}

func (m *Manager) readOwn() {
	buf := make([]byte, 2048)
	for {
		n, from, err := m.own.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		m.HandleUDP(buf[:n], from)
	}
}

// Close stops every relay connection.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	rs := m.relays
	m.relays = map[string]*relay{}
	m.mu.Unlock()
	for _, r := range rs {
		r.stop()
	}
	if m.own != nil {
		m.own.Close()
	}
}

// Update applies the relays and tickets of a new map. Relays whose
// configuration changed reconnect. New tickets (every map carries freshly
// signed ones) are registered over a second connection before the first
// is closed, so relayed traffic keeps flowing across map updates.
func (m *Manager) Update(relays []api.Relay, tickets *api.SignedTickets) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	ticketsChanged := !sameTickets(m.tickets, tickets)
	m.tickets = tickets
	want := map[string]api.Relay{}
	for _, r := range relays {
		want[r.Name] = r
	}
	for name, r := range m.relays {
		w, ok := want[name]
		if !ok || !sameRelay(r.info, w) || tickets == nil {
			r.stop()
			delete(m.relays, name)
		} else if ticketsChanged {
			r.setTickets(tickets)
		}
	}
	if tickets == nil {
		return
	}
	for name, info := range want {
		if _, ok := m.relays[name]; ok {
			continue
		}
		r := &relay{m: m, info: info, tickets: tickets, rereg: make(chan struct{}, 1),
			unreachable: map[[relayproto.KeyLen]byte]time.Time{}, sentTo: map[[relayproto.KeyLen]byte]time.Time{}}
		ctx, cancel := context.WithCancel(context.Background())
		r.cancel = cancel
		m.relays[name] = r
		go r.run(ctx)
	}
}

func sameTickets(a, b *api.SignedTickets) bool {
	if a == nil || b == nil {
		return a == b
	}
	return string(a.Payload) == string(b.Payload)
}

func sameRelay(a, b api.Relay) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// ---- per relay ----

func (r *relay) stop() {
	r.cancel()
	r.mu.Lock()
	if r.conn != nil {
		hangUp(r.conn)
	}
	r.mu.Unlock()
}

// hangUp closes conn's socket without TLS's close_notify: that is a write,
// which can block for seconds on a relay that stopped reading.
func hangUp(conn *tls.Conn) { conn.NetConn().Close() }

func (r *relay) endpoint(transport string) (api.RelayEndpoint, bool) {
	for _, e := range r.info.Endpoints {
		if e.Transport == transport {
			return e, true
		}
	}
	return api.RelayEndpoint{}, false
}

func (r *relay) setErr(err error) {
	r.mu.Lock()
	r.lastErr = err.Error()
	r.mu.Unlock()
	r.m.cfg.Log.Debug("relay", "relay", r.info.Name, "err", err)
}

// Reregister makes every relay register again over a new connection
// (before the current one closes), e.g. so a renewed node certificate is
// in use before relays drop registrations made with the old one.
func (m *Manager) Reregister() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.relays {
		select {
		case r.rereg <- struct{}{}:
		default:
		}
	}
}

// setTickets hands a running relay new tickets to register.
func (r *relay) setTickets(t *api.SignedTickets) {
	r.mu.Lock()
	r.tickets = t
	r.mu.Unlock()
	select {
	case r.rereg <- struct{}{}:
	default:
	}
}

// run keeps the TLS registration up until ctx ends.
func (r *relay) run(ctx context.Context) {
	backoff := 2 * time.Second
	for ctx.Err() == nil {
		registered, err := r.session1(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			r.setErr(err)
		}
		if registered {
			backoff = 2 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// register dials the relay and registers the current tickets.
func (r *relay) register(ctx context.Context) (*tls.Conn, *bufio.Reader, api.RelayRegistered, error) {
	var rr api.RelayRegistered
	r.mu.Lock()
	tickets := r.tickets
	r.mu.Unlock()
	ep, ok := r.endpoint("tls")
	if !ok {
		return nil, nil, rr, errors.New("relay has no TLS endpoint")
	}
	cert, err := r.m.cfg.Cert()
	if err != nil {
		return nil, nil, rr, err
	}
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	addrs, err := r.m.cfg.Resolve(dctx, ep.Host)
	if err != nil || len(addrs) == 0 {
		return nil, nil, rr, fmt.Errorf("resolve %s: %v", ep.Host, err)
	}
	if u, ok := r.endpoint("udp"); ok {
		if ua, err := r.m.cfg.Resolve(dctx, u.Host); err == nil && len(ua) > 0 {
			r.mu.Lock()
			r.udpAddr = netip.AddrPortFrom(ua[0].Unmap(), u.Port)
			r.mu.Unlock()
		}
	}
	d := tls.Dialer{Config: &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*cert}, RootCAs: r.m.cfg.Roots,
		// After the normal chain and name checks: refuse a revoked relay
		// certificate (the map's RevokedSerials).
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 && r.m.cfg.Revoked != nil && r.m.cfg.Revoked().Has(cs.PeerCertificates[0]) {
				return errors.New("relay certificate is revoked")
			}
			return nil
		},
		ServerName: r.info.Identity,
	}}
	c, err := d.DialContext(dctx, "tcp", net.JoinHostPort(addrs[0].String(), strconv.Itoa(int(ep.Port))))
	if err != nil {
		return nil, nil, rr, fmt.Errorf("dial %s: %w", r.info.Name, err)
	}
	conn := c.(*tls.Conn)
	fail := func(err error) (*tls.Conn, *bufio.Reader, api.RelayRegistered, error) {
		conn.Close()
		return nil, nil, rr, err
	}
	reg, _ := json.Marshal(api.RelayRegister{Tickets: *tickets})
	// A bundle too large for one frame (well over a thousand peers) is an
	// error here, not a frame cut short that the relay can't read.
	msg, err := relayproto.AppendStream(nil, reg)
	if err != nil {
		return fail(fmt.Errorf("register: %d-byte registration: %w", len(reg), err))
	}
	conn.SetDeadline(time.Now().Add(dialTimeout))
	if _, err := conn.Write(msg); err != nil {
		return fail(err)
	}
	br := bufio.NewReader(conn)
	resp, err := readStream(br)
	if err != nil {
		return fail(fmt.Errorf("register: %w", err))
	}
	if err := json.Unmarshal(resp, &rr); err != nil {
		return fail(fmt.Errorf("register: %w", err))
	}
	if rr.Error != "" {
		return fail(fmt.Errorf("register refused: %s", rr.Error))
	}
	if len(rr.Session) != relayproto.SessionLen || len(rr.Key) != 32 {
		return fail(errors.New("register: malformed answer"))
	}
	conn.SetDeadline(time.Time{})
	return conn, br, rr, nil
}

// install makes conn the relay's registration and returns its send queue.
func (r *relay) install(conn *tls.Conn, rr api.RelayRegistered) chan []byte {
	q := make(chan []byte, sendQueue)
	r.mu.Lock()
	r.conn, r.sendq = conn, q
	copy(r.session[:], rr.Session)
	r.key = rr.Key
	r.tx, r.rx = 0, relayproto.Replay{}
	r.registered = time.Now()
	r.lastErr = ""
	r.mu.Unlock()
	r.m.cfg.Log.Debug("relay registered", "relay", r.info.Name, "until", rr.Expires)
	return q
}

// serve starts conn's reader and writer. The reader handles frames until
// conn fails; the error arrives on the returned channel. The writer sends
// what Send queued on q, so a relay that stops reading its stream never
// blocks the datapath, and stops with the reader.
func (r *relay) serve(conn *tls.Conn, br *bufio.Reader, q <-chan []byte) <-chan error {
	done := make(chan error, 1)
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		for {
			f, err := readStream(br)
			if err != nil {
				done <- err
				return
			}
			r.m.handleFrame(r, f, false)
		}
	}()
	go func() {
		for {
			select {
			case <-gone:
				return
			case f := <-q:
				conn.SetWriteDeadline(time.Now().Add(writeTimeout))
				if _, err := conn.Write(f); err != nil {
					r.writeFailed(conn, err)
					return
				}
			}
		}
	}()
	return done
}

// writeFailed handles a failed or timed-out write on conn, after which its
// TLS stream is unusable. If conn is still the registration, that is
// dropped at once, so Usable skips the relay until it has registered
// again. After a timeout (the relay stopped reading) the relay also goes
// after the others for a while: it would otherwise swallow traffic again
// as soon as it is back. Other errors are a connection that went away, as
// the old one does when new tickets are registered. Closing conn ends
// session1.
func (r *relay) writeFailed(conn *tls.Conn, err error) {
	now := time.Now()
	var ne net.Error
	stalled := errors.As(err, &ne) && ne.Timeout()
	r.mu.Lock()
	if r.conn == conn {
		r.conn, r.sendq, r.registered = nil, nil, time.Time{}
		r.lastErr = "write: " + err.Error()
		if stalled {
			if now.Sub(r.stalledUntil) > stallForget {
				r.stalledFor = 0
			}
			r.stalledFor = min(max(2*r.stalledFor, stallHold), maxStallHold)
			r.stalledUntil = now.Add(r.stalledFor)
		}
	} else {
		stalled = false
	}
	r.mu.Unlock()
	hangUp(conn)
	if stalled {
		r.m.cfg.Log.Warn("relay stopped reading its stream", "relay", r.info.Name)
	}
}

// session1 registers and serves one registration until its connection
// fails or ctx ends. New tickets, and the registration nearing its expiry,
// are registered over a fresh connection first; the relay then drops the
// old one (the newest registration for a key wins), so nothing is lost
// in between. registered reports whether the relay accepted us at all.
func (r *relay) session1(ctx context.Context) (registered bool, err error) {
	conn, br, rr, err := r.register(ctx)
	if err != nil {
		return false, err
	}
	q := r.install(conn, rr)
	r.m.cfg.Log.Info("relay registered", "relay", r.info.Name, "until", rr.Expires)
	r.udpTick() // bind + echo right away
	readErr := r.serve(conn, br, q)
	retry := time.Duration(0) // after a failed re-registration
	for {
		wait := time.Until(rr.Expires) - 30*time.Second
		if retry > 0 {
			wait = min(wait, retry)
		}
		t := time.NewTimer(max(wait, time.Second))
		select {
		case <-ctx.Done():
			t.Stop()
			r.uninstall(conn)
			conn.Close()
			return true, nil
		case err := <-readErr:
			t.Stop()
			r.uninstall(conn)
			conn.Close()
			return true, fmt.Errorf("relay %s connection: %w", r.info.Name, err)
		case <-r.rereg:
			t.Stop()
		case <-t.C:
		}
		nconn, nbr, nrr, err := r.register(ctx)
		if err != nil {
			// Keep serving on the current registration; try again soon.
			r.setErr(err)
			retry = 5 * time.Second
			continue
		}
		retry = 0
		nq := r.install(nconn, nrr)
		nreadErr := r.serve(nconn, nbr, nq)
		conn.Close()
		<-readErr
		conn, rr, readErr = nconn, nrr, nreadErr
		r.udpTick() // bind the new session
	}
}

// uninstall clears the registration if conn is still the current one.
func (r *relay) uninstall(conn *tls.Conn) {
	r.mu.Lock()
	if r.conn == conn {
		r.conn, r.sendq, r.registered = nil, nil, time.Time{}
	}
	r.mu.Unlock()
}

func readStream(br *bufio.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(br, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n == 0 || n > relayproto.MaxStreamFrame {
		return nil, errors.New("bad frame length")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(br, b)
	return b, err
}

// udpTick binds/keeps alive the UDP path and echoes for the mapping.
func (r *relay) udpTick() {
	r.mu.Lock()
	addr, key, s, ok := r.udpAddr, r.key, r.session, !r.registered.IsZero()
	var ctr uint64
	if ok {
		r.tx++
		ctr = r.tx
	}
	r.mu.Unlock()
	if !addr.IsValid() {
		return
	}
	if ok {
		r.m.cfg.SendUDP(relayproto.Bind(s, key, ctr), addr)
	}
	var tx [relayproto.TxIDLen]byte
	rand.Read(tx[:])
	r.m.mu.Lock()
	r.m.echoes[tx] = echoWait{r: r, sent: time.Now()}
	r.m.mu.Unlock()
	r.m.cfg.SendUDP(relayproto.Echo(tx), addr)
}

func (m *Manager) ticker() {
	t := time.NewTicker(keepaliveEvery)
	defer t.Stop()
	for range t.C {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return
		}
		rs := make([]*relay, 0, len(m.relays))
		for _, r := range m.relays {
			rs = append(rs, r)
		}
		for tx, w := range m.echoes {
			if time.Since(w.sent) > keepaliveEvery {
				delete(m.echoes, tx)
			}
		}
		m.mu.Unlock()
		now := time.Now()
		for _, r := range rs {
			r.mu.Lock()
			r.prune(now)
			r.mu.Unlock()
			r.udpTick()
		}
	}
}

// HandleUDP processes a relay datagram that arrived on the shared socket.
// It returns false if b isn't a relay frame (the caller handles it).
func (m *Manager) HandleUDP(b []byte, from netip.AddrPort) bool {
	if !relayproto.IsFrame(b) {
		return false
	}
	switch relayproto.Type(b) {
	case relayproto.TypeEchoReply:
		tx, obs, err := relayproto.ParseEchoReply(b)
		if err != nil {
			return true
		}
		m.mu.Lock()
		w, ok := m.echoes[tx]
		delete(m.echoes, tx)
		m.mu.Unlock()
		if ok {
			w.r.mu.Lock()
			w.r.udpOK, w.r.rtt, w.r.mapped = time.Now(), time.Since(w.sent), obs
			w.r.mu.Unlock()
		}
		return true
	case relayproto.TypeDeliver, relayproto.TypeStatus:
		if r := m.relayAt(from); r != nil {
			m.handleFrame(r, b, true)
		}
		return true
	}
	return relayproto.Type(b) != relayproto.TypePunch && relayproto.Type(b) != relayproto.TypePunchAck
}

func (m *Manager) relayAt(from netip.AddrPort) *relay {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.relays {
		r.mu.Lock()
		a := r.udpAddr
		r.mu.Unlock()
		if a == from || (a.Addr().Unmap() == from.Addr().Unmap() && a.Port() == from.Port()) {
			return r
		}
	}
	return nil
}

// handleFrame handles a Deliver or Status from r. Over UDP (udp) the frame
// must carry a valid MAC with r's current session key and a fresh counter,
// else it is dropped: anyone can send us datagrams from the relay's
// address. On the TLS stream the connection authenticates it.
func (m *Manager) handleFrame(r *relay, f []byte, udp bool) {
	if !relayproto.IsFrame(f) {
		return
	}
	var key []byte
	if udp {
		r.mu.Lock()
		key = r.key
		r.mu.Unlock()
		if key == nil {
			return
		}
	}
	switch relayproto.Type(f) {
	case relayproto.TypeDeliver:
		ctr, src, ch, payload, err := relayproto.ParseDeliver(f, key)
		if err != nil || (udp && !r.accept(key, ctr)) {
			return
		}
		if m.cfg.Deliver != nil && m.cfg.IsPeer != nil && m.cfg.IsPeer(src) {
			m.cfg.Deliver(src, ch, payload)
		}
	case relayproto.TypeStatus:
		ctr, code, dst, resume, err := relayproto.ParseStatus(f, key)
		if err != nil || (udp && !r.accept(key, ctr)) {
			return
		}
		// A relay may only report current peers unreachable (asked before
		// r's lock is taken: IsPeer takes the path selector's).
		if (code == relayproto.StatusNotRegistered || code == relayproto.StatusDenied) && (m.cfg.IsPeer == nil || !m.cfg.IsPeer(dst)) {
			return
		}
		r.status(code, dst, resume, time.Now())
	}
}

// accept checks a UDP frame's counter against r's replay window; key is
// the session key it was authenticated with (a re-registration in between
// means a new window).
func (r *relay) accept(key []byte, ctr uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if string(r.key) != string(key) {
		return false
	}
	return r.rx.Accept(ctr)
}

// status applies a Status from the relay.
func (r *relay) status(code byte, dst [relayproto.KeyLen]byte, resume, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch code {
	case relayproto.StatusLimitReached:
		if limit := now.Add(maxExhausted); resume.After(limit) {
			resume = limit
		}
		r.exhaustedUntil = resume
		r.lastErr = "daily cap reached, resumes " + resume.Local().Format(time.DateTime)
	case relayproto.StatusNotRegistered, relayproto.StatusDenied:
		// The relay answers a frame of ours: without one for dst just now,
		// or with the table full of live entries, this isn't that.
		if t, ok := r.sentTo[dst]; !ok || now.Sub(t) > statusWindow {
			return
		}
		if _, ok := r.unreachable[dst]; !ok && len(r.unreachable) >= maxTracked {
			if r.prune(now); len(r.unreachable) >= maxTracked {
				return
			}
		}
		r.unreachable[dst] = now.Add(unreachableFor)
	case relayproto.StatusBadSession:
		r.udpOK = time.Time{} // fall back to TLS until re-bound
		if conn := r.conn; conn != nil {
			// Reconnect and re-register; unusable until then.
			r.conn, r.sendq, r.registered = nil, nil, time.Time{}
			hangUp(conn)
		}
	}
}

// prune drops expired per-destination state. r.mu must be held.
func (r *relay) prune(now time.Time) {
	for k, t := range r.unreachable {
		if !now.Before(t) {
			delete(r.unreachable, k)
		}
	}
	for k, t := range r.sentTo {
		if now.Sub(t) > statusWindow {
			delete(r.sentTo, k)
		}
	}
}

// sent notes that a frame for dst goes to the relay now. r.mu must be held.
func (r *relay) sent(dst [relayproto.KeyLen]byte, now time.Time) {
	t, ok := r.sentTo[dst]
	if ok && now.Sub(t) < time.Second {
		return // fresh enough: this runs per packet
	}
	if !ok && len(r.sentTo) >= maxTracked {
		if r.prune(now); len(r.sentTo) >= maxTracked {
			return
		}
	}
	r.sentTo[dst] = now
}

// ErrNoRelay means the relay isn't connected or can't reach dst now.
var ErrNoRelay = errors.New("relay unavailable")

var errQueueFull = errors.New("relay send queue full")

// Send forwards payload to dst through the named relay: over UDP when that
// path works, else over the TLS connection. It never blocks (callers are
// the datapath's goroutines): frames for the TLS stream are queued for the
// connection's writer and dropped when the queue is full.
func (m *Manager) Send(name string, dst [relayproto.KeyLen]byte, channel byte, payload []byte) error {
	m.mu.Lock()
	r := m.relays[name]
	m.mu.Unlock()
	if r == nil {
		return ErrNoRelay
	}
	now := time.Now()
	r.mu.Lock()
	q, s, key, addr := r.sendq, r.session, r.key, r.udpAddr
	udp := now.Sub(r.udpOK) < udpFresh && addr.IsValid() && !r.registered.IsZero()
	var ctr uint64
	if udp {
		r.tx++
		ctr = r.tx
	}
	if udp || q != nil {
		r.sent(dst, now)
	}
	r.mu.Unlock()
	if udp {
		return m.cfg.SendUDP(relayproto.Data(s, key, ctr, dst, channel, payload), addr)
	}
	if q == nil {
		return ErrNoRelay
	}
	f, err := relayproto.AppendStream(nil, relayproto.Data(s, nil, 0, dst, channel, payload))
	if err != nil {
		return err
	}
	select {
	case q <- f:
		return nil
	default:
		return errQueueFull
	}
}

// ---- choice and state ----

// Usable lists relays that can carry traffic to dst now, best first:
// priority ascending, then measured RTT, then name. Exhausted relays (cap
// reached) and those that reported dst unreachable are left out until their
// time is up; a relay that just stopped reading its stream (see
// writeFailed) comes after all others until its hold is over.
func (m *Manager) Usable(dst [relayproto.KeyLen]byte) []string {
	type cand struct {
		name    string
		prio    uint32
		rtt     time.Duration
		stalled bool
	}
	var cs []cand
	now := time.Now()
	m.mu.Lock()
	for _, r := range m.relays {
		r.mu.Lock()
		ok := !r.registered.IsZero() && now.After(r.exhaustedUntil) && now.After(r.unreachable[dst])
		stalled := now.Before(r.stalledUntil)
		rtt := r.rtt
		if rtt == 0 {
			rtt = time.Hour
		}
		r.mu.Unlock()
		if ok {
			cs = append(cs, cand{r.info.Name, r.info.Priority, rtt, stalled})
		}
	}
	m.mu.Unlock()
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].stalled != cs[j].stalled {
			return !cs[i].stalled
		}
		if cs[i].prio != cs[j].prio {
			return cs[i].prio < cs[j].prio
		}
		if cs[i].rtt != cs[j].rtt {
			return cs[i].rtt < cs[j].rtt
		}
		return cs[i].name < cs[j].name
	})
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.name
	}
	return out
}

// RelayState is one relay's state for status and doctor.
type RelayState struct {
	Name           string        `json:"name"`
	Priority       uint32        `json:"priority"`
	Registered     bool          `json:"registered"`
	UDP            bool          `json:"udp"` // UDP path confirmed (else frames go over TLS)
	RTT            time.Duration `json:"rtt,omitempty"`
	Mapped         string        `json:"mapped,omitempty"` // our public mapping as this relay sees it
	ExhaustedUntil time.Time     `json:"exhausted_until,omitzero"`
	Error          string        `json:"error,omitempty"`
}

// States reports every relay, sorted by priority then name.
func (m *Manager) States() []RelayState {
	m.mu.Lock()
	var out []RelayState
	for _, r := range m.relays {
		r.mu.Lock()
		s := RelayState{Name: r.info.Name, Priority: r.info.Priority, Registered: !r.registered.IsZero(),
			UDP: time.Since(r.udpOK) < udpFresh, RTT: r.rtt, Error: r.lastErr}
		if r.mapped.IsValid() {
			s.Mapped = r.mapped.String()
		}
		if time.Now().Before(r.exhaustedUntil) {
			s.ExhaustedUntil = r.exhaustedUntil
		}
		r.mu.Unlock()
		out = append(out, s)
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Mapped returns the distinct public mappings relays observed, and the NAT
// classification: "endpoint-independent" when two relays saw the same
// mapping, "symmetric" when they saw different ports, "unknown" otherwise.
// Only meaningful when echoes go out from the WireGuard socket.
func (m *Manager) Mapped() ([]netip.AddrPort, string) {
	seen := map[netip.AddrPort]bool{}
	var out []netip.AddrPort
	var hosts []netip.Addr
	for _, s := range m.States() {
		if s.Mapped == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(s.Mapped)
		if err != nil {
			continue
		}
		m.mu.Lock()
		r := m.relays[s.Name]
		m.mu.Unlock()
		if r != nil {
			r.mu.Lock()
			hosts = append(hosts, r.udpAddr.Addr())
			r.mu.Unlock()
		}
		if !seen[ap] {
			seen[ap] = true
			out = append(out, ap)
		}
	}
	distinctHosts := map[netip.Addr]bool{}
	for _, h := range hosts {
		distinctHosts[h] = true
	}
	switch {
	case len(distinctHosts) < 2 || len(hosts) < 2:
		return out, "unknown"
	case len(out) == 1:
		return out, "endpoint-independent"
	default:
		return out, "symmetric"
	}
}
