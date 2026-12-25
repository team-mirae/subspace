// SPDX-License-Identifier: BSD-2-Clause

// Package relaynet keeps a node registered with every relay in its map and
// moves WireGuard and PQ datagrams through them (docs/relay.md).
//
// Each relay gets a mutually authenticated TLS connection (node cert ↔
// relay cert, both from the mesh CA) carrying the registration and, when UDP
// doesn't work, the frames themselves. Over UDP the node binds its source
// address to the session, keeps the NAT mapping alive and learns its public
// mapping; frames then go over UDP with a per-session MAC.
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
	"github.com/team-mirae/subspace/client/bypass"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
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
	udpFresh       = 60 * time.Second // UDP path counts as working this long after an echo reply or BindAck
	dialTimeout    = 10 * time.Second
	maxDialAddrs   = 4 // addresses of a relay tried per attempt
	maxBackoff     = 60 * time.Second
	unreachableFor = 5 * time.Second // after NotRegistered/Denied for a destination
	// Nodes that a relay's restart cut off register again one after the other
	// (spread). For half of maxBackoff after this node has, NotRegistered may
	// mean "not yet", and the relay, which may be the only one, is out of use
	// for that destination for absentFor only.
	absentFor = time.Second
	// A relay that had no registration of a peer comes after the others for
	// awayFor: each try loses what is sent until its answer is here. When it
	// delivers something from the peer it has its place back, but only once in
	// backEvery, and not if the peer was heard by another way within awayFor
	// (absence).
	awayFor   = time.Minute
	backEvery = 5 * time.Minute
	// What the datapath heard from a peer came by another way than a relay
	// that had delivered nothing from it for otherAfter (either time may be a
	// second late).
	otherAfter = 3 * time.Second
	// A NotRegistered/Denied is believed only for a destination a frame went
	// to through that relay within statusWindow, and a relay never has more
	// than maxTracked destinations marked or remembered at once.
	statusWindow = 10 * time.Second
	maxTracked   = 4096
	// heardFor is how long it is remembered that a relay delivered a frame
	// from a peer or answered for it (the path selector asks, see via).
	heardFor = 2 * time.Minute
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
	// maxRebinds is how many more BindChecks a beat sends at once when the
	// relay says the last one confirmed nothing (the first of a session,
	// a new address, a lost BindAck).
	maxRebinds = 3
	// While frames go to a relay over UDP and nothing has come from it for
	// askAfter, it is asked whether it is there, once every askEvery: with a
	// BindCheck, which costs a datagram each way. One that left maxAsks in a
	// row unanswered is silent (see silent).
	askAfter = 3 * time.Second
	askEvery = time.Second
	maxAsks  = 3
)

// writeTimeout bounds one frame's write to a relay's TLS stream (a
// variable for tests).
var writeTimeout = 5 * time.Second

// A relay decides when a registration ends (RelayRegistered.Expires) and
// can end a connection at any time. Neither makes the node come back faster
// than this: a registration is renewed for its expiry at most once per
// minReregister, and a connection that didn't last minSession counts as a
// failed attempt, so the retries after it back off (finding #84).
const (
	minReregister = time.Minute
	minSession    = time.Minute
	firstBackoff  = 2 * time.Second // the first wait after a registration ended or failed
)

// pace is those three for one Manager, and how soon a relay is found silent
// (tests shorten them).
type pace struct {
	minReregister, minSession, firstBackoff time.Duration
	askAfter, askEvery                      time.Duration
}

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
	// b is only good during the call: copy what is kept.
	SendUDP func(b []byte, to netip.AddrPort) error
	// Deliver receives a payload a relay forwarded from src. payload is
	// only good during the call: copy what is kept.
	Deliver func(src [relayproto.KeyLen]byte, channel byte, payload []byte)
	// Revoked returns the certificates to refuse (from the current map).
	Revoked func() api.RevokedSet
	// IsPeer reports whether src is a current WireGuard peer; deliveries
	// from any other key are dropped before Deliver (nil: all dropped).
	IsPeer func(src [relayproto.KeyLen]byte) bool
	// Resolve looks up a relay host (tests override it).
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Up is told that a relay took this node's registration while it had
	// none there: what was sent through that relay before went nowhere (nil:
	// nobody is told). It must not block.
	Up func()
}

// Manager runs all relay connections.
type Manager struct {
	cfg  Config
	own  *net.UDPConn // when cfg.SendUDP is nil
	pace pace

	mu       sync.Mutex
	relays   map[string]*relay
	tranches map[Key]string // peers' tranche names (SetPeerTranches)
	closed   bool
	echoes   map[[relayproto.TxIDLen]byte]echoWait
}

type echoWait struct {
	r    *relay
	sent time.Time
}

type relay struct {
	m      *Manager
	name   string
	ident  string              // the name its certificate must carry
	eps    []api.RelayEndpoint // where it listens
	cancel context.CancelFunc
	rereg  chan struct{} // register again now (cap 1)

	mu         sync.Mutex
	force      bool // Reregister asked: register again whatever the tickets
	prio       uint32
	serves     []string // tranche names it carries (empty: all)
	want       bundle   // the newest ticket bundle for this relay
	reg        bundle   // the one the current registration was made with
	conn       *tls.Conn
	sendq      chan []byte // frames for conn's writer (see serve)
	session    [relayproto.SessionLen]byte
	key        []byte
	macs       *macers           // for key (nil if it is empty)
	tx         uint64            // counter of the last UDP frame sent on this session
	rx         relayproto.Replay // counters of UDP frames from the relay
	registered time.Time
	// With a session that confirms bindings (api.RelayCapBindCheck): the
	// nonce of the relay's last BindAck, when the last BindCheck went out,
	// and how many this beat sent beyond its first.
	bindCheck bool
	nonce     [relayproto.NonceLen]byte
	bindSent  time.Time
	rebinds   int
	// asked is how many BindChecks went out since a frame last came from the
	// relay over UDP, askedAt when the last one did, and waiting when the
	// first other frame did (zero: none). See silent.
	asked          int
	askedAt        time.Time
	waiting        time.Time
	watched        bool  // while frames wait, a timer asks (watch)
	senders        []Key // whom compact Delivers name (nil: the session has none)
	udpAddr        netip.AddrPort
	udpOK          time.Time
	rtt            time.Duration
	mapped         netip.AddrPort
	exhaustedUntil time.Time
	unreachable    map[[relayproto.KeyLen]byte]time.Time
	away           map[Key]absence                       // peers it had no registration of
	sentTo         map[[relayproto.KeyLen]byte]time.Time // destinations of recent frames
	heard          map[[relayproto.KeyLen]byte]time.Time // peers it delivered from or answered for
	stalledUntil   time.Time                             // tried after the other relays until then
	stalledFor     time.Duration                         // the current hold (see stallHold)
	lastErr        string
}

// absence is what is known of a peer that a relay had no registration of. That
// the peer is back is the relay's word alone, like all that it delivers; that
// the peer was heard is the datapath's.
type absence struct {
	said  time.Time // when the relay last said that it has none (zero: that is over)
	back  time.Time // when a delivery from the peer last ended that
	other time.Time // when the peer was last heard by another way while frames went to the relay
}

// lasts reports whether the relay comes after the others for the peer. (Every
// frame through a relay asks; for nearly every peer said is zero, and Sub
// takes its long way then.)
func (a absence) lasts(now time.Time) bool { return !a.said.IsZero() && now.Sub(a.said) < awayFor }

// over reports whether nothing of it matters any more.
func (a absence) over(now time.Time) bool {
	return !a.lasts(now) && now.Sub(a.back) > backEvery && now.Sub(a.other) > awayFor
}

// listenOwn opens a Manager's own socket (a variable for the tests).
var listenOwn = func() (*net.UDPConn, error) { return net.ListenUDP("udp", nil) }

// New returns a Manager; call Update with the relays from each map.
func New(cfg Config) (*Manager, error) {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Resolve == nil {
		cfg.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			// Off the tunnel like the connections it is for.
			return bypass.Lookup(ctx, host)
		}
	}
	m := &Manager{cfg: cfg, relays: map[string]*relay{}, echoes: map[[relayproto.TxIDLen]byte]echoWait{},
		pace: pace{minReregister, minSession, firstBackoff, askAfter, askEvery}}
	if cfg.SendUDP == nil {
		c, err := listenOwn()
		if err != nil {
			return nil, err
		}
		bypass.Track(c)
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
		bypass.Untrack(m.own)
		m.own.Close()
	}
}

// Update applies the relays and tickets of a new map. Relays whose
// address or identity changed reconnect. New tickets are registered over a
// second connection before the first is closed, so relayed traffic keeps
// flowing across map updates; tickets that say what the registered ones say
// are only kept for later (see setTickets).
func (m *Manager) Update(relays []api.Relay, tickets *api.SignedTickets) {
	m.UpdateTickets(relays, tickets, nil)
}

// UpdateTickets is Update for a map that also carries a ticket bundle per
// relay (api.NetMap.RelayTickets, by relay name). A relay registers with
// its own bundle when there is one, else with tickets: a relay's own bundle
// names only the peers it serves, so it learns no more of this node's
// peers than it may carry (finding #38). A relay with neither is dropped.
func (m *Manager) UpdateTickets(relays []api.Relay, tickets *api.SignedTickets, perRelay map[string]*api.SignedTickets) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	bundleFor := func(name string) *api.SignedTickets {
		if t := perRelay[name]; t != nil {
			return t
		}
		return tickets
	}
	want := map[string]api.Relay{}
	for _, r := range relays {
		want[r.Name] = r
	}
	for name, r := range m.relays {
		w, ok := want[name]
		t := bundleFor(name)
		if !ok || !r.sameConn(w) || t == nil {
			r.stop()
			delete(m.relays, name)
			continue
		}
		// Priority and served tranches only steer the choice of relay.
		r.mu.Lock()
		r.prio, r.serves = w.Priority, slices.Clone(w.Serves)
		r.mu.Unlock()
		r.setTickets(t)
	}
	for name, info := range want {
		t := bundleFor(name)
		if _, ok := m.relays[name]; ok || t == nil {
			continue
		}
		r := &relay{m: m, name: name, ident: info.Identity, eps: slices.Clone(info.Endpoints), prio: info.Priority,
			serves: slices.Clone(info.Serves), want: readBundle(t), rereg: make(chan struct{}, 1),
			unreachable: map[[relayproto.KeyLen]byte]time.Time{}, sentTo: map[[relayproto.KeyLen]byte]time.Time{},
			heard: map[[relayproto.KeyLen]byte]time.Time{}}
		ctx, cancel := context.WithCancel(context.Background())
		r.cancel = cancel
		m.relays[name] = r
		go r.run(ctx)
	}
}

// SetPeerTranches tells the Manager each peer's tranche (api.Peer.Tranche,
// a name). A relay that lists the tranches it serves (api.Relay.Serves) is
// then used only for peers in one of them; a peer whose tranche isn't known
// is sent through any relay, as before the list existed.
func (m *Manager) SetPeerTranches(t map[Key]string) {
	c := make(map[Key]string, len(t))
	for k, v := range t {
		c[k] = v
	}
	m.mu.Lock()
	m.tranches = c
	m.mu.Unlock()
}

// sameConn reports whether info describes the relay r is connected to: a
// change of name, identity or address needs a new connection.
func (r *relay) sameConn(info api.Relay) bool {
	return r.name == info.Name && r.ident == info.Identity && slices.Equal(r.eps, info.Endpoints)
}

// ---- ticket bundles ----

// bundle is a ticket bundle and what it says. The signature isn't checked:
// the bundle came in a map this node verified, and the node only compares
// bundles with each other (the relay checks them).
type bundle struct {
	raw     *api.SignedTickets
	ok      bool // the payload was read
	src     string
	srcKey  string
	relay   string
	dsts    map[Key]struct{}
	places  []Key // the destinations by their places (relayproto.SenderKeys)
	issued  time.Time
	expires time.Time
}

func readBundle(t *api.SignedTickets) bundle {
	b := bundle{raw: t}
	var tk api.Tickets
	if t == nil || json.Unmarshal(t.Payload, &tk) != nil || tk.Expires.IsZero() {
		return b
	}
	b.ok, b.src, b.srcKey, b.relay, b.issued, b.expires = true, tk.SrcNode, string(tk.SrcKey), tk.Relay, tk.Issued, tk.Expires
	b.dsts = make(map[Key]struct{}, len(tk.Dsts))
	for _, d := range tk.Dsts {
		if len(d) == relayproto.KeyLen {
			b.dsts[Key(d)] = struct{}{}
		}
	}
	b.places = relayproto.SenderKeys(tk.Dsts)
	return b
}

// says reports whether o allows what b allows: the same holder, the same
// relay and the same destinations. Only the times differ then.
func (b bundle) says(o bundle) bool {
	if !b.ok || !o.ok || b.src != o.src || b.srcKey != o.srcKey || b.relay != o.relay || len(b.dsts) != len(o.dsts) {
		return false
	}
	for k := range b.dsts {
		if _, ok := o.dsts[k]; !ok {
			return false
		}
	}
	return true
}

// half is when half of the bundle's life is over (zero if not known).
func (b bundle) half() time.Time {
	if !b.ok || b.issued.IsZero() || !b.expires.After(b.issued) {
		return time.Time{}
	}
	return b.issued.Add(b.expires.Sub(b.issued) / 2)
}

func sameTickets(a, b *api.SignedTickets) bool {
	if a == nil || b == nil {
		return a == b
	}
	return string(a.Payload) == string(b.Payload)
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
	for _, e := range r.eps {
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
	r.m.cfg.Log.Debug("relay", "relay", r.name, "err", err)
}

// Reregister makes every relay register again over a new connection
// (before the current one closes), e.g. so a renewed node certificate is
// in use before relays drop registrations made with the old one.
func (m *Manager) Reregister() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.relays {
		r.mu.Lock()
		r.force = true // even with the tickets it is registered with
		r.mu.Unlock()
		r.again()
	}
}

func (r *relay) again() {
	select {
	case r.rereg <- struct{}{}:
	default:
	}
}

// setTickets hands a running relay the bundle of a new map. Every map
// carries freshly signed tickets, and registering each cost a TLS
// connection and a mutual handshake with every relay, per map. A
// registration made with a bundle that allows the same (holder, relay and
// destinations) and has more than half its life left is kept instead; the
// newer bundle is registered when that half is over, or the registration
// ends (W7).
func (r *relay) setTickets(t *api.SignedTickets) {
	nb := readBundle(t)
	now := time.Now()
	r.mu.Lock()
	changed := !sameTickets(r.want.raw, t)
	r.want = nb
	keep := !r.registered.IsZero() && r.reg.says(nb) && now.Before(r.reg.half())
	r.mu.Unlock()
	if changed && !keep {
		r.again()
	}
}

// run keeps the TLS registration up until ctx ends.
func (r *relay) run(ctx context.Context) {
	pace := r.m.pace
	backoff := pace.firstBackoff
	for ctx.Err() == nil {
		start := time.Now()
		registered, err := r.session1(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			r.setErr(err)
		}
		// Only a registration that held starts the retries over: a relay
		// that takes registrations and hangs up would otherwise have the
		// node back every two seconds, a handshake each time.
		if registered && time.Since(start) >= pace.minSession {
			backoff = pace.firstBackoff
		}
		select {
		case <-ctx.Done():
			return
		case <-r.rereg: // new tickets, a new certificate: worth a try now
		case <-time.After(spread(backoff)):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// spread is a random wait from half of d to d. Nodes that lose a relay
// together (it restarts) and wait equally long come back together each time,
// and those behind one address share how many the relay lets in from there at
// once: the others would fail and wait twice as long, together again.
func spread(d time.Duration) time.Duration { return d - mrand.N(d/2+1) }

// register dials the relay and registers the newest tickets; it returns
// the bundle it used.
func (r *relay) register(ctx context.Context) (*tls.Conn, *bufio.Reader, api.RelayRegistered, bundle, error) {
	var rr api.RelayRegistered
	r.mu.Lock()
	used := r.want
	r.force = false // this registration takes the certificate as it is now
	r.mu.Unlock()
	fail := func(err error) (*tls.Conn, *bufio.Reader, api.RelayRegistered, bundle, error) {
		return nil, nil, rr, bundle{}, err
	}
	ep, ok := r.endpoint("tls")
	if !ok {
		return fail(errors.New("relay has no TLS endpoint"))
	}
	cert, err := r.m.cfg.Cert()
	if err != nil {
		return fail(err)
	}
	deadline := time.Now().Add(dialTimeout)
	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	addrs, err := r.m.cfg.Resolve(dctx, ep.Host)
	if err != nil || len(addrs) == 0 {
		return fail(fmt.Errorf("resolve %s: %v", ep.Host, err))
	}
	var udpAddrs []netip.Addr
	u, hasUDP := r.endpoint("udp")
	if hasUDP {
		udpAddrs, _ = r.m.cfg.Resolve(dctx, u.Host)
	}
	if len(udpAddrs) > 0 {
		// Until a connection shows which of the relay's addresses this
		// node reaches, the first one (echoes go out even unregistered).
		r.mu.Lock()
		if !r.udpAddr.IsValid() {
			r.udpAddr = netip.AddrPortFrom(udpAddrs[0].Unmap(), u.Port)
		}
		r.mu.Unlock()
	}
	d := tls.Dialer{
		// One probe after 45 s of silence instead of Go's every 15 s (W4).
		NetDialer: &net.Dialer{KeepAliveConfig: relayproto.TCPKeepAlive, Control: bypass.Control},
		Config: &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*cert}, RootCAs: r.m.cfg.Roots,
			// After the normal chain and name checks: refuse a revoked relay
			// certificate (the map's RevokedSerials).
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) > 0 && r.m.cfg.Revoked != nil && r.m.cfg.Revoked().Has(cs.PeerCertificates[0]) {
					return errors.New("relay certificate is revoked")
				}
				return nil
			},
			ServerName: r.ident,
		}}
	// Every address the name resolves to gets its turn, sharing what is
	// left of the timeout: only the first used to be dialled, so a relay
	// with an IPv6 address was out of reach from a network without IPv6
	// (finding #126).
	if len(addrs) > maxDialAddrs {
		addrs = addrs[:maxDialAddrs]
	}
	var conn *tls.Conn
	for i, a := range addrs {
		actx, acancel := context.WithTimeout(dctx, time.Until(deadline)/time.Duration(len(addrs)-i))
		c, derr := d.DialContext(actx, "tcp", net.JoinHostPort(a.Unmap().String(), strconv.Itoa(int(ep.Port))))
		acancel()
		if derr == nil {
			conn = c.(*tls.Conn)
			break
		}
		err = derr
		if dctx.Err() != nil {
			break
		}
	}
	if conn == nil {
		return fail(fmt.Errorf("dial %s: %w", r.name, err))
	}
	if ta, ok := conn.NetConn().RemoteAddr().(*net.TCPAddr); ok && len(udpAddrs) > 0 {
		r.setUDPAddr(netip.AddrPortFrom(pickUDP(udpAddrs, ta.AddrPort().Addr().Unmap()), u.Port))
	}
	closing := func(err error) (*tls.Conn, *bufio.Reader, api.RelayRegistered, bundle, error) {
		conn.Close()
		return fail(err)
	}
	if used.raw == nil {
		return closing(errors.New("no tickets"))
	}
	caps := []string{api.RelayCapBindCheck}
	if used.ok { // its destinations are what a compact Deliver refers to
		caps = append(caps, api.RelayCapCompactDeliver)
	}
	reg, _ := json.Marshal(api.RelayRegister{Tickets: *used.raw, Caps: caps})
	// A bundle too large for one frame (well over a thousand peers) is an
	// error here, not a frame cut short that the relay can't read.
	msg, err := relayproto.AppendStream(nil, reg)
	if err != nil {
		return closing(fmt.Errorf("register: %d-byte registration: %w", len(reg), err))
	}
	conn.SetDeadline(time.Now().Add(dialTimeout))
	if _, err := conn.Write(msg); err != nil {
		return closing(err)
	}
	br := bufio.NewReader(conn)
	resp, err := readStream(br)
	if err != nil {
		return closing(fmt.Errorf("register: %w", err))
	}
	if err := json.Unmarshal(resp, &rr); err != nil {
		return closing(fmt.Errorf("register: %w", err))
	}
	if rr.Error != "" {
		return closing(fmt.Errorf("register refused: %s", rr.Error))
	}
	if len(rr.Session) != relayproto.SessionLen || len(rr.Key) != 32 {
		return closing(errors.New("register: malformed answer"))
	}
	conn.SetDeadline(time.Time{})
	return conn, br, rr, used, nil
}

// pickUDP chooses the relay's UDP address to go with a TLS connection to
// tcp: the same address if the UDP name has it, else one of the same
// family (the one this node just proved it can reach), else the first.
func pickUDP(cands []netip.Addr, tcp netip.Addr) netip.Addr {
	for _, a := range cands {
		if a.Unmap() == tcp {
			return tcp
		}
	}
	for _, a := range cands {
		if a.Unmap().Is4() == tcp.Is4() {
			return a.Unmap()
		}
	}
	return cands[0].Unmap()
}

// setUDPAddr makes addr the relay's UDP address; what was learned about
// another one (that it answers, the mapping it saw) doesn't carry over.
func (r *relay) setUDPAddr(addr netip.AddrPort) {
	r.mu.Lock()
	if r.udpAddr != addr {
		r.udpAddr, r.udpOK, r.mapped, r.rtt = addr, time.Time{}, netip.AddrPort{}, 0
		r.asked, r.waiting = 0, time.Time{}
	}
	r.mu.Unlock()
}

// compactSenders is whom compact Delivers name in a session registered with
// b, or nil if the relay didn't take the capability.
func (b bundle) compactSenders(rr api.RelayRegistered) []Key {
	if !b.ok || !slices.Contains(rr.Caps, api.RelayCapCompactDeliver) {
		return nil
	}
	return b.places
}

// install makes conn the relay's registration and returns its send queue.
func (r *relay) install(conn *tls.Conn, rr api.RelayRegistered, used bundle) chan []byte {
	q := make(chan []byte, sendQueue)
	r.mu.Lock()
	r.conn, r.sendq = conn, q
	copy(r.session[:], rr.Session)
	r.key, r.macs = rr.Key, newMACers(rr.Key)
	r.tx, r.rx = 0, relayproto.Replay{}
	r.registered = time.Now()
	r.reg = used
	// The relay names the capabilities it uses with this session; one
	// from before v0.5.8 names none, and gets Bind and Echo as before.
	r.bindCheck = slices.Contains(rr.Caps, api.RelayCapBindCheck)
	r.senders = used.compactSenders(rr)
	r.nonce, r.bindSent, r.rebinds = [relayproto.NonceLen]byte{}, time.Time{}, 0
	r.lastErr = ""
	r.mu.Unlock()
	r.m.cfg.Log.Debug("relay registered", "relay", r.name, "until", rr.Expires, "caps", rr.Caps)
	return q
}

// serve starts conn's reader and writer. The reader handles frames until
// conn fails; the error arrives on the returned channel. The writer sends
// what Send queued on q, so a relay that stops reading its stream never
// blocks the datapath, and stops with the reader. senders is whom compact
// Delivers name in this registration.
func (r *relay) serve(conn *tls.Conn, br *bufio.Reader, q <-chan []byte, senders []Key) <-chan error {
	done := make(chan error, 1)
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		// One buffer for every frame: what handleFrame passes on is
		// copied by whatever keeps it.
		buf := make([]byte, relayproto.MaxStreamFrame)
		for {
			f, err := readStreamInto(br, buf)
			if err != nil {
				done <- err
				return
			}
			if relayproto.IsCompact(f) {
				r.m.handleStreamCompact(r, f, senders)
			} else {
				r.m.handleFrame(r, f, false)
			}
		}
	}()
	go func() {
		for {
			select {
			case <-gone:
				return
			case f := <-q:
				// With what else is already queued, in as few writes as fit.
				if err := relayproto.WriteQueued(conn, writeTimeout, f, q); err != nil {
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
		r.m.cfg.Log.Warn("relay stopped reading its stream", "relay", r.name)
	}
}

// renewIn is how long the registration made at since, good until expires,
// is left alone: until 30 s before it ends, or until half the life of its
// tickets is over, when a newer bundle may be waiting (see setTickets). A
// relay that names an early end doesn't get the node back sooner than
// minReregister after it registered.
func (r *relay) renewIn(expires, since time.Time) time.Duration {
	now := time.Now()
	at := expires.Add(-30 * time.Second)
	r.mu.Lock()
	if h := r.reg.half(); now.Before(h) && h.Before(at) {
		at = h
	}
	r.mu.Unlock()
	if floor := since.Add(r.m.pace.minReregister); at.Before(floor) {
		at = floor
	}
	return max(at.Sub(now), time.Second)
}

// renewDue reports whether there is a reason to register again now: the
// registration is about to end, or a newer bundle is waiting and the
// registered one is past half its life.
func (r *relay) renewDue(expires time.Time) bool {
	now := time.Now()
	if !now.Before(expires.Add(-30 * time.Second)) {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return !sameTickets(r.want.raw, r.reg.raw) && !now.Before(r.reg.half())
}

// session1 registers and serves one registration until its connection
// fails or ctx ends. New tickets, and the registration nearing its expiry,
// are registered over a fresh connection first; the relay then drops the
// old one (the newest registration for a key wins), so nothing is lost
// in between. registered reports whether the relay accepted us at all.
func (r *relay) session1(ctx context.Context) (registered bool, err error) {
	conn, br, rr, used, err := r.register(ctx)
	if err != nil {
		return false, err
	}
	q := r.install(conn, rr, used)
	since := time.Now()
	r.m.cfg.Log.Info("relay registered", "relay", r.name, "until", rr.Expires)
	r.udpTick() // bind + echo right away
	readErr := r.serve(conn, br, q, used.compactSenders(rr))
	if r.m.cfg.Up != nil {
		r.m.cfg.Up()
	}
	retry := time.Duration(0) // after a failed re-registration
	for {
		wait := r.renewIn(rr.Expires, since)
		if retry > 0 {
			wait = retry
		}
		t := time.NewTimer(wait)
		asked := false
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
			return true, fmt.Errorf("relay %s connection: %w", r.name, err)
		case <-r.rereg:
			t.Stop()
			asked = true
		case <-t.C:
		}
		if asked {
			// Asked for tickets that a registration made meanwhile already
			// used: nothing to do, unless it is the certificate that is new.
			r.mu.Lock()
			asked = r.force || !sameTickets(r.want.raw, r.reg.raw)
			r.mu.Unlock()
		}
		if !asked && retry == 0 && !r.renewDue(rr.Expires) {
			continue // half-time, and nothing newer to register
		}
		nconn, nbr, nrr, nused, err := r.register(ctx)
		if err != nil {
			// Keep serving on the current registration; try again, a
			// little later each time.
			r.setErr(err)
			retry = min(max(2*retry, 5*time.Second), maxBackoff)
			continue
		}
		retry = 0
		nq := r.install(nconn, nrr, nused)
		nreadErr := r.serve(nconn, nbr, nq, nused.compactSenders(nrr))
		conn.Close()
		<-readErr
		conn, rr, readErr, since = nconn, nrr, nreadErr, time.Now()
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

func readStream(br *bufio.Reader) ([]byte, error) { return readStreamInto(br, nil) }

// readStreamInto reads one stream frame into buf if it is large enough;
// the frame is then only good until the next read.
func readStreamInto(br *bufio.Reader, buf []byte) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(br, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n == 0 || n > relayproto.MaxStreamFrame {
		return nil, errors.New("bad frame length")
	}
	if n > len(buf) {
		buf = make([]byte, n)
	}
	_, err := io.ReadFull(br, buf[:n])
	return buf[:n], err
}

// udpTick is one beat towards the relay's UDP address: it keeps the NAT
// mapping and the binding alive and learns the mapping. With a session
// that confirms bindings that is one BindCheck, whose BindAck is the
// mapping check too (two datagrams). Otherwise a Bind and an Echo with its
// reply (three), as before v0.5.8.
func (r *relay) udpTick() {
	now := time.Now()
	r.mu.Lock()
	addr, key, s, ok := r.udpAddr, r.key, r.session, !r.registered.IsZero()
	var ctr uint64
	var check []byte
	switch {
	case !ok || !addr.IsValid():
	case r.bindCheck:
		check = r.askLocked(now)
	default:
		r.tx++
		ctr = r.tx
	}
	r.mu.Unlock()
	if !addr.IsValid() {
		return
	}
	if check != nil {
		r.m.cfg.SendUDP(check, addr)
		return
	}
	if ok {
		r.m.cfg.SendUDP(relayproto.Bind(s, key, ctr), addr)
	}
	var tx [relayproto.TxIDLen]byte
	rand.Read(tx[:])
	r.m.mu.Lock()
	r.m.echoes[tx] = echoWait{r: r, sent: now}
	r.m.mu.Unlock()
	r.m.cfg.SendUDP(relayproto.Echo(tx), addr)
}

// askLocked is the next BindCheck for the relay. r.mu must be held.
func (r *relay) askLocked(now time.Time) []byte {
	r.tx++
	r.bindSent, r.rebinds = now, 0
	r.askedAt = now
	if !r.udpOK.IsZero() { // else it never answered on this path
		r.asked++
	}
	return relayproto.BindCheck(r.session, r.key, r.tx, r.nonce)
}

// watch asks the relay as send does, but where no more frames go out too: a TCP
// connection that waits for an answer sends again after 0.2 s, then 0.4, 0.8 and
// so on. One timer runs for a relay. It begins with a frame, and ends when
// something came from the relay and nothing went there since, when the relay is
// silent, and with the registration.
func (r *relay) watch() {
	now := time.Now()
	r.mu.Lock()
	if r.waiting.IsZero() || r.registered.IsZero() || !r.bindCheck || !r.udpAddr.IsValid() || r.silent(now) {
		r.watched = false
		r.mu.Unlock()
		return
	}
	var ask []byte
	wait := max(r.m.pace.askAfter-now.Sub(r.waiting), r.m.pace.askEvery-now.Sub(r.askedAt))
	if wait <= 0 {
		ask, wait = r.askLocked(now), r.m.pace.askEvery
	}
	addr := r.udpAddr
	r.mu.Unlock()
	if ask != nil {
		r.m.cfg.SendUDP(ask, addr)
	}
	time.AfterFunc(wait, r.watch)
}

// silent reports whether the relay stopped answering over UDP: maxAsks
// BindChecks went out, the last of them askEvery ago, and nothing came from it
// since the first. Its host is gone, or the way there. It is then the last
// choice, and what goes to it takes its stream, until it is heard again. (The
// stream says so too, but late: when a buffer has filled that nobody empties,
// or when the keep-alive gives up after minutes. Until then the relay used to
// stay the first choice.) A relay that never answered over UDP is not silent:
// this network lets no UDP out, and the stream is all there is. r.mu must be
// held.
func (r *relay) silent(now time.Time) bool {
	return r.asked > maxAsks || r.asked == maxAsks && now.Sub(r.askedAt) >= r.m.pace.askEvery
}

// overUDP reports whether frames for the relay go there over UDP and not on
// its stream. r.mu must be held.
func (r *relay) overUDP(now time.Time) bool { return now.Sub(r.udpOK) < udpFresh && !r.silent(now) }

// bindAck takes the relay's answer to a BindCheck, authenticated with key:
// the next nonce, proof that UDP works both ways, and this node's mapping
// as the relay saw it. If the BindCheck confirmed nothing (the first of a
// session, a new address, an answer that got lost), the next one follows
// at once, a few times at most per beat.
func (r *relay) bindAck(key []byte, flags byte, nonce [relayproto.NonceLen]byte, observed netip.AddrPort) {
	now := time.Now()
	var again []byte
	r.mu.Lock()
	if string(r.key) != string(key) || !r.bindCheck || r.registered.IsZero() {
		r.mu.Unlock()
		return
	}
	r.nonce, r.udpOK, r.mapped = nonce, now, observed
	if !r.bindSent.IsZero() {
		r.rtt = max(now.Sub(r.bindSent), time.Microsecond)
	}
	addr := r.udpAddr
	if flags&relayproto.BindConfirmed == 0 && r.rebinds < maxRebinds {
		r.rebinds++
		r.tx++
		r.bindSent = now
		again = relayproto.BindCheck(r.session, r.key, r.tx, nonce)
	}
	r.mu.Unlock()
	if again != nil {
		r.m.cfg.SendUDP(again, addr)
	}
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

// sameAddr compares two addresses of a dual-stack socket, where an IPv4
// sender can show up as ::ffff:a.b.c.d.
func sameAddr(a, b netip.AddrPort) bool {
	return a.Port() == b.Port() && a.Addr().Unmap() == b.Addr().Unmap()
}

// HandleUDP processes a relay datagram that arrived on the shared socket.
// It returns false if b isn't a relay frame (the caller handles it).
func (m *Manager) HandleUDP(b []byte, from netip.AddrPort) bool {
	if relayproto.IsCompact(b) {
		if r := m.relayAt(from); r != nil {
			m.handleCompact(r, b)
		}
		return true
	}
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
		if ok {
			w.r.mu.Lock()
			// An EchoReply carries no MAC: at least it must come from the
			// relay the echo went to, and where the session has BindAcks,
			// which nobody else can make up, it tells this node nothing
			// (finding #36).
			ok = sameAddr(w.r.udpAddr, from)
			if ok && !(w.r.bindCheck && !w.r.registered.IsZero()) {
				w.r.udpOK, w.r.rtt, w.r.mapped = time.Now(), time.Since(w.sent), obs
			}
			w.r.mu.Unlock()
		}
		if ok {
			delete(m.echoes, tx)
		}
		m.mu.Unlock()
		return true
	case relayproto.TypeDeliver, relayproto.TypeStatus, relayproto.TypeBindAck:
		if r := m.relayAt(from); r != nil {
			m.handleFrame(r, b, true)
		}
		return true
	}
	return relayproto.Type(b) != relayproto.TypePunch && relayproto.Type(b) != relayproto.TypePunchAck && relayproto.Type(b) != relayproto.TypePunch2
}

func (m *Manager) relayAt(from netip.AddrPort) *relay {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.relays {
		r.mu.Lock()
		a := r.udpAddr
		r.mu.Unlock()
		if sameAddr(a, from) {
			return r
		}
	}
	return nil
}

// macers lends MACers for one session key, each with a buffer to build a
// frame in. Frames are sent from many goroutines and a MACer is for one at a
// time; setting one up for every frame would cost more than the MAC itself.
type macers struct{ p sync.Pool }

type macer struct {
	*relayproto.MACer
	frame []byte // the last frame built, whose room the next one uses
}

func newMACers(key []byte) *macers {
	if len(key) == 0 {
		return nil
	}
	key = append([]byte(nil), key...)
	return &macers{p: sync.Pool{New: func() any { return &macer{MACer: relayproto.NewMACer(key)} }}}
}

func (m *macers) get() *macer  { return m.p.Get().(*macer) }
func (m *macers) put(x *macer) { m.p.Put(x) }

// handleFrame handles a Deliver, Status or BindAck from r. Over UDP (udp)
// the frame must carry a valid MAC with r's current session key and a fresh
// counter, else it is dropped: anyone can send us datagrams from the
// relay's address. On the TLS stream the connection authenticates it.
// A frame type this node doesn't know is ignored.
func (m *Manager) handleFrame(r *relay, f []byte, udp bool) {
	if !relayproto.IsFrame(f) {
		return
	}
	var key []byte
	var macs *macers
	if udp {
		r.mu.Lock()
		key, macs = r.key, r.macs
		r.mu.Unlock()
		if key == nil {
			return
		}
	}
	switch relayproto.Type(f) {
	case relayproto.TypeDeliver:
		var ctr uint64
		var src [relayproto.KeyLen]byte
		var ch byte
		var payload []byte
		var err error
		if macs != nil {
			mac := macs.get()
			ctr, src, ch, payload, err = mac.ParseDeliver(f)
			macs.put(mac)
		} else {
			ctr, src, ch, payload, err = relayproto.ParseDeliver(f, key)
		}
		if err != nil || (udp && !r.accept(key, ctr)) {
			return
		}
		m.delivered(r, src, ch, payload)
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
	case relayproto.TypeBindAck:
		if !udp {
			return // a binding is a UDP matter
		}
		ctr, flags, nonce, observed, err := relayproto.ParseBindAck(f, key)
		if err != nil || !r.accept(key, ctr) {
			return
		}
		r.bindAck(key, flags, nonce, observed)
	}
}

// accept checks a UDP frame's counter against r's replay window; key is
// the session key it was authenticated with (a re-registration in between
// means a new window).
func (r *relay) accept(key []byte, ctr uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if string(r.key) != string(key) || !r.rx.Accept(ctr) {
		return false
	}
	r.asked, r.waiting = 0, time.Time{} // it is there
	return true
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
		hold := unreachableFor
		if code == relayproto.StatusNotRegistered && now.Sub(r.registered) < maxBackoff/2 {
			hold = absentFor
		}
		r.unreachable[dst] = now.Add(hold)
		a := r.away[dst]
		if a.said = (time.Time{}); code == relayproto.StatusNotRegistered {
			a.said = now
		}
		r.setAway(dst, a, now)
		r.hearsLocked(dst, now) // an answer: the relay isn't swallowing frames for dst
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
	for k, a := range r.away {
		if a.over(now) {
			delete(r.away, k)
		}
	}
	for k, t := range r.sentTo {
		if now.Sub(t) > statusWindow {
			delete(r.sentTo, k)
		}
	}
	for k, t := range r.heard {
		if now.Sub(t) > heardFor {
			delete(r.heard, k)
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

// hears notes that the relay delivered a frame from peer, or answered for
// it: it does carry that pair's frames.
func (r *relay) hears(peer [relayproto.KeyLen]byte, now time.Time) {
	r.mu.Lock()
	if a := r.away[peer]; a.lasts(now) { // it has a registration again, and its answer is waited for
		delete(r.unreachable, peer)
		if now.Sub(a.back) > backEvery && now.Sub(a.other) > awayFor {
			a.said, a.back = time.Time{}, now
			r.setAway(peer, a, now)
		}
	}
	r.hearsLocked(peer, now)
	r.mu.Unlock()
}

// setAway keeps a for peer if it says anything and there is room. r.mu is held.
func (r *relay) setAway(peer Key, a absence, now time.Time) {
	if a.over(now) {
		delete(r.away, peer)
		return
	}
	if _, ok := r.away[peer]; !ok && len(r.away) >= maxTracked {
		return
	}
	if r.away == nil {
		r.away = map[Key]absence{}
	}
	r.away[peer] = a
}

// otherway takes note that the datapath heard peer at at. It returns the relays
// that said a moment before that they can't reach the peer, and can't have
// brought what it heard.
func (m *Manager) otherway(peer Key, at, now time.Time) (wrong []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.relays {
		sent, heard, said := r.via(peer)
		if at.Sub(heard) <= otherAfter {
			continue
		}
		if now.Sub(said) < awayFor {
			wrong = append(wrong, r.name)
		}
		if now.Sub(sent) < statusWindow {
			r.mu.Lock()
			a := r.away[peer]
			a.other = at
			r.setAway(peer, a, now)
			r.mu.Unlock()
		}
	}
	return wrong
}

func (r *relay) hearsLocked(peer [relayproto.KeyLen]byte, now time.Time) {
	t, ok := r.heard[peer]
	if ok && now.Sub(t) < time.Second {
		return // fresh enough: this runs per packet
	}
	if !ok && len(r.heard) >= maxTracked {
		if r.prune(now); len(r.heard) >= maxTracked {
			return
		}
	}
	r.heard[peer] = now
}

// via reports when a frame for peer last went to the named relay, when
// that relay last delivered one from peer or answered for it, and when it
// last answered for it (said the peer can't be reached), as far back as
// that is remembered (zero: not within the last seconds, or minutes). A
// delivery is the relay's word until the datapath authenticates it; an
// answer is the relay's to give.
func (m *Manager) via(name string, peer Key) (sent, heard, said time.Time) {
	m.mu.Lock()
	r := m.relays[name]
	m.mu.Unlock()
	if r == nil {
		return
	}
	return r.via(peer)
}

func (r *relay) via(peer Key) (sent, heard, said time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	said = r.away[peer].said
	if until, ok := r.unreachable[peer]; ok && until.Add(-unreachableFor).After(said) {
		said = until.Add(-unreachableFor)
	}
	return r.sentTo[peer], r.heard[peer], said
}

// udpWorks reports whether UDP gets through to any relay. Where it
// doesn't (a network that lets only TCP out), no direct path to a peer
// will work either.
func (m *Manager) udpWorks() bool {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.relays {
		r.mu.Lock()
		ok := now.Sub(r.udpOK) < udpFresh
		r.mu.Unlock()
		if ok {
			return true
		}
	}
	return false
}

// ErrNoRelay means the relay isn't connected or can't reach dst now.
var ErrNoRelay = errors.New("relay unavailable")

var errQueueFull = errors.New("relay send queue full")

// Send forwards payload to dst through the named relay: over UDP when that
// path works, else over the TLS connection. It never blocks (callers are
// the datapath's goroutines): frames for the TLS stream are queued for the
// connection's writer and dropped when the queue is full.
func (m *Manager) Send(name string, dst [relayproto.KeyLen]byte, channel byte, payload []byte) error {
	return m.send(name, dst, channel, payload, time.Now(), m.cfg.SendUDP)
}

// send is Send at now, with the function that sends the frame if it goes
// over UDP; that one doesn't keep the frame.
func (m *Manager) send(name string, dst Key, channel byte, payload []byte, now time.Time, udpSend func([]byte, netip.AddrPort) error) error {
	m.mu.Lock()
	r := m.relays[name]
	m.mu.Unlock()
	if r == nil {
		return ErrNoRelay
	}
	r.mu.Lock()
	q, s, key, macs, addr := r.sendq, r.session, r.key, r.macs, r.udpAddr
	up := addr.IsValid() && !r.registered.IsZero()
	udp := up && r.overUDP(now)
	var ctr uint64
	if udp {
		r.tx++
		ctr = r.tx
		if r.waiting.IsZero() {
			r.waiting = now
		}
		if r.bindCheck && !r.watched {
			r.watched = true
			time.AfterFunc(m.pace.askAfter, r.watch)
		}
	}
	var ask []byte
	if up && r.bindCheck && !r.waiting.IsZero() && now.Sub(r.waiting) >= m.pace.askAfter && now.Sub(r.askedAt) >= m.pace.askEvery {
		ask = r.askLocked(now)
	}
	if udp || q != nil {
		r.sent(dst, now)
	}
	r.mu.Unlock()
	if ask != nil {
		m.cfg.SendUDP(ask, addr)
	}
	if udp && macs != nil {
		mac := macs.get()
		mac.frame = relayproto.AppendData(mac.frame[:0], mac.MACer, s, ctr, dst, channel, payload)
		err := udpSend(mac.frame, addr)
		macs.put(mac)
		return err
	}
	if udp {
		return udpSend(relayproto.Data(s, key, ctr, dst, channel, payload), addr)
	}
	if q == nil {
		return ErrNoRelay
	}
	f, err := relayproto.StreamData(dst, channel, payload)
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
		s := RelayState{Name: r.name, Priority: r.prio, Registered: !r.registered.IsZero(),
			UDP: r.overUDP(time.Now()), RTT: r.rtt, Error: r.lastErr}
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
