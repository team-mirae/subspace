// SPDX-License-Identifier: BSD-2-Clause

// Package engine is the relay itself (docs/relay.md "Relay binary"): node
// registration over mutual TLS, the UDP listener (echo, bind, keepalive,
// data), forwarding between registered nodes under coordinator-signed
// tickets, the daily egress cap, and the configuration the coordinator
// pushes (ticket key, denylist, enabled, served tranches).
//
// The relay only ever sees WireGuard ciphertext and PQ exchange messages;
// payloads are forwarded opaquely, channel byte preserved.
package engine

import (
	"bufio"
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
	"math"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/udpio"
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
	// budget, so idle connects can't lock nodes out: maxPerSource of it per
	// source address (IPv4 address or IPv6 /64) and maxPerSite per IPv6
	// /48, whose /64s are one party's. When the budget is full, a
	// connection of whoever holds most of it makes room for a new one: of an
	// allocation (an IPv4 /16 or an IPv6 /32) that holds more than
	// keptPerWide, or else of any source. A source or a site that holds its
	// share makes room with its own oldest, once that has had preKeep: a
	// node's handshake is done well before, and at the pace below nobody can
	// keep a share full of younger ones.
	maxPreHandshake = 256
	maxPerSource    = 8
	maxPerSite      = 32
	keptPerWide     = maxPreHandshake / 16
	preKeep         = time.Second
	// New connections are also paced, per source address and per IPv6 /48:
	// a handshake costs the relay a key exchange, a signature and about
	// 2.6 kB of answer whether or not a node is behind it, so the number
	// allowed at once doesn't bound what a source can make the relay spend
	// (finding #102). The burst lets the nodes behind one NAT come back
	// together; beyond it they are refused and try again seconds later.
	acceptRate, acceptBurst         = 4, 32
	acceptSiteRate, acceptSiteBurst = 16, 128

	// DefaultNodeShare is the part of the daily cap the nodes of one owner
	// (the owner= of their certificates) may use together.
	DefaultNodeShare = 0.25
	// DefaultNodeRate is the egress rate (bytes per second) one node may
	// cause, with nodeBurst of slack.
	DefaultNodeRate = 12_500_000 // 100 Mbit/s
	nodeBurst       = 2_000_000

	// Per source address (IPv4 address or IPv6 /64): datagrams that name
	// no live session or fail its MAC, and Echo from addresses no node is
	// bound to. Source addresses can be forged, so nothing a node sends
	// with its session is charged here: a flood from a forged copy of a
	// node's address would otherwise take the node's own frames away.
	sourceRate, sourceBurst = 20_000, 20_000
	// Per session: frames that name it and pass its MAC, and frames that
	// name it and fail it. While a session's failures are over their pace,
	// a frame naming it is checked only within its source's budget.
	sessionRate, sessionBurst = 20_000, 20_000
	failRate, failBurst       = 50, 100
	echoRate, echoBurst       = 10, 20
	// All Echo answers together, except those to an address a registered
	// node is bound to: sources can be made up faster than any table of
	// them fills, and each answer is egress nothing else counts.
	echoAllRate, echoAllBurst = 100, 200
	// Status answers per node, over UDP and on the TLS stream together.
	statusRate, statusBurst = 20, 20
	// BindAck answers per node: one goes to wherever a BindCheck claims to
	// come from, before anything shows the node is there.
	bindRate, bindBurst = 2, 10
	// maxLimited bounds each per-node limiter's table, srcBuckets is the
	// size of each per-source one (a power of two).
	maxLimited = 1 << 16
	srcBuckets = 1 << 14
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
	// RequireBindCheck leaves a session that doesn't confirm its bindings
	// (a node before v0.5.8, or one that doesn't list the capability)
	// without a UDP binding: it is still served, with deliveries on its
	// TLS stream. Without this such a session binds whatever source
	// address its Bind comes from, as before v0.5.8, so the address check
	// holds only for nodes that ask for it (finding #100). For when no
	// node older than v0.5.8 is left.
	RequireBindCheck bool
	// RefuseAnyRelayTickets refuses ticket bundles that name no relay
	// (Tickets.Relay empty): the bundle coordinators before v0.5.8 made,
	// and that later ones keep making for clients before v0.5.8. For when
	// no such client is left.
	RefuseAnyRelayTickets bool
	Config                state.Config // cached coordinator configuration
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
	id         atomic.Pointer[identity]
	conns      chan struct{}

	connMu     sync.Mutex
	pre        int                // connections before the handshake
	preBySrc   map[netip.Addr]int // ... per source address
	preBySite  map[netip.Addr]int // ... per IPv6 /48
	preByWide  map[netip.Addr]int // ... per allocation
	preList    list.List          // ... oldest first (*preConn)
	byNode     map[string]int     // authenticated connections per node
	acceptLim  *srcLimiter        // new connections per source address
	acceptSite *srcLimiter        // ... per IPv6 /48

	mu        sync.Mutex
	ticketKey ed25519.PublicKey
	prevKeys  []ed25519.PublicKey // retired keys still accepted while a rotation overlaps
	keySince  time.Time
	denylist  map[[relayproto.KeyLen]byte]bool
	revoked   api.RevokedSet  // revoked node certificate serials
	serves    map[string]bool // tranche ids this relay carries (empty: all)
	enabled   bool
	byKey     map[[relayproto.KeyLen]byte]*reg
	bySession map[[relayproto.SessionLen]byte]*reg
	byAddr    map[netip.AddrPort]*reg // by UDP binding
	meter     *meter
	nodeBytes map[string]uint64 // today's egress per owner of source nodes (shareKey)
	// issued is, per WireGuard key, the newest ticket bundle registered
	// with it (until that bundle expires): an older one is refused.
	issued    map[[relayproto.KeyLen]byte]issuedAt
	nodeRate  *limiter[string]
	statusLim *limiter[string]
	bindLim   *limiter[string]
	sourceLim *srcLimiter
	echoLim   *srcLimiter
	echoAll   budget

	udpMu sync.Mutex
	udp   *net.UDPConn
	// outs are the outboxes for what frames on the TLS streams make the relay
	// send over UDP, each lent to one stream at a time. None before ServeUDP,
	// nor where the system sends one datagram at a time anyway.
	outs chan *outbox
}

// identity is the relay's certificate and what it says.
type identity struct {
	cert  *tls.Certificate
	names []string // the leaf's DNS names, lower case: what a node asks for
	node  string   // the relay's node id, as ticket bundles name it
}

func newIdentity(c *tls.Certificate) *identity {
	id := &identity{cert: c}
	leaf := c.Leaf
	if leaf == nil && len(c.Certificate) > 0 {
		leaf, _ = x509.ParseCertificate(c.Certificate[0])
	}
	if leaf == nil {
		return id
	}
	for _, n := range leaf.DNSNames {
		id.names = append(id.names, strings.ToLower(n))
	}
	if ni, err := api.ParseIdentity(leaf); err == nil {
		id.node = ni.NodeID
	}
	return id
}

// issuedAt is when the newest bundle of a key was issued, when it ends, and
// the ticket key that says so.
type issuedAt struct {
	issued, expires time.Time
	signer          ed25519.PublicKey
}

// reg is one node registration, bound to its TLS connection.
type reg struct {
	nodeID    string
	share     string // what its egress counts against (shareKey)
	tranche   string // tranche id from the node certificate
	serial    string // client certificate serial (hex, as api.RevokedSet)
	key       [relayproto.KeyLen]byte
	dsts      map[[relayproto.KeyLen]byte]bool
	issued    time.Time         // when its ticket bundle was issued
	signer    ed25519.PublicKey // the ticket key its bundle verified under
	expires   time.Time
	session   [relayproto.SessionLen]byte
	mac       []byte
	bindCheck bool // the session confirms UDP bindings (api.RelayCapBindCheck)
	// places is, in a session that takes compact deliveries
	// (api.RelayCapCompactDeliver), the place of each sender in its bundle.
	places map[[relayproto.KeyLen]byte]uint16
	stream *stream

	// macer is the session key's keyed hash, for checking the node's
	// frames and sealing deliveries to it. It has its own lock so that
	// neither happens under the relay's.
	macMu sync.Mutex
	macer *relayproto.MACer

	// Below: guarded by the relay's mutex.
	rx       relayproto.Replay // counters of UDP frames from the node
	tx       uint64            // counter of the last UDP frame to the node
	bindCtr  uint64            // counter of the Bind/Keepalive/BindCheck handled last
	udpAddr  netip.AddrPort    // where deliveries go (bind-check: once confirmed)
	lastSeen time.Time
	refused  refusal   // the last Status sent
	echo     srcBucket // Echo answers to udpAddr
	pkt      srcBucket // UDP frames that passed the MAC
	fail     srcBucket // UDP frames that named the session and failed it
	own      srcBucket // frames from udpAddr checked while fail is over its pace
	// The address the last BindAck went to and the nonce it carried: a
	// BindCheck from there with that nonce confirms the address.
	pendAddr  netip.AddrPort
	pendNonce [relayproto.NonceLen]byte
}

// shareKey is what the daily share is counted by: the owner, so that one
// member's nodes together get one share, not one each.
func shareKey(id api.NodeIdentity) string {
	if id.OwnerID != "" {
		return "owner:" + id.OwnerID
	}
	return "node:" + id.NodeID
}

func (g *reg) checkMAC(b []byte) bool {
	g.macMu.Lock()
	defer g.macMu.Unlock()
	return g.macer.Check(b)
}

// New creates a relay.
func New(opt Options) *Relay {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	// (Written so that NaN takes the default too: it compares false with
	// everything. The command refuses such values before they get here.)
	if !(opt.NodeShare > 0) || math.IsInf(opt.NodeShare, 0) {
		opt.NodeShare = DefaultNodeShare
	}
	if !(opt.NodeRate > 0) || math.IsInf(opt.NodeRate, 0) {
		opt.NodeRate = DefaultNodeRate
	}
	r := &Relay{opt: opt, now: opt.Now, log: opt.Log, conns: make(chan struct{}, maxConns), outs: make(chan *outbox, streamOutboxes),
		preBySrc: map[netip.Addr]int{}, preBySite: map[netip.Addr]int{}, preByWide: map[netip.Addr]int{}, byNode: map[string]int{},
		acceptLim:  newSrcLimiter(acceptRate, acceptBurst, srcBuckets),
		acceptSite: newSrcLimiter(acceptSiteRate, acceptSiteBurst, srcBuckets),
		byKey:      map[[relayproto.KeyLen]byte]*reg{}, bySession: map[[relayproto.SessionLen]byte]*reg{},
		byAddr: map[netip.AddrPort]*reg{}, nodeBytes: map[string]uint64{}, issued: map[[relayproto.KeyLen]byte]issuedAt{},
		nodeRate:  newLimiter[string](opt.NodeRate, max(nodeBurst, opt.NodeRate/4), maxLimited),
		statusLim: newLimiter[string](statusRate, statusBurst, maxLimited),
		bindLim:   newLimiter[string](bindRate, bindBurst, maxLimited),
		sourceLim: newSrcLimiter(sourceRate, sourceBurst, srcBuckets),
		echoLim:   newSrcLimiter(echoRate, echoBurst, srcBuckets),
		echoAll:   budget{rate: echoAllRate, burst: echoAllBurst}}
	if opt.Cert != nil {
		r.id.Store(newIdentity(opt.Cert))
	}
	r.meter = newMeter(opt.DayOffset, opt.Cap, opt.Usage)
	r.meter.onWarn = func(day string, b, c uint64) {
		r.log.Warn("egress at 80% of the daily cap", "day", day, "bytes", b, "cap", c)
	}
	r.meter.onReset = func(day string) {
		clear(r.nodeBytes)
		r.log.Info("new cap day", "day", day)
	}
	r.meter.onBehind = func(clockDay, capDay string) {
		r.log.Warn("the clock is before the cap day; counting against that day until the clock has passed it", "clock_day", clockDay, "cap_day", capDay)
	}
	r.meter.onAhead = func(clockDay, capDay string) {
		r.log.Warn("the cap day is more than a day after the clock's; counting against the clock's day instead", "clock_day", clockDay, "cap_day", capDay)
	}
	r.meter.roll(r.now())
	r.applyLocked(opt.Config.TicketKey, opt.Config.PreviousTicketKeys, opt.Config.Denylist, opt.Config.RevokedSerials, opt.Config.Serves, opt.Config.Enabled)
	if !opt.Config.TicketKeySince.IsZero() {
		r.keySince = opt.Config.TicketKeySince
	}
	return r
}

// SetCertificate swaps the relay's TLS identity (after renewal).
func (r *Relay) SetCertificate(c *tls.Certificate) { r.id.Store(newIdentity(c)) }

// TLSConfig is the listener configuration: TLS 1.3, relay identity, node
// certificate required and verified against the pinned root for client
// auth.
func (r *Relay) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// VerifyConnection does the verifying, for a resumed session too:
		// crypto/tls would do the same without a limit on the length of the
		// chain, and that is the most a stranger can have the relay work.
		ClientAuth: tls.RequireAnyClientCert,
		ClientCAs:  r.opt.Roots,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return api.VerifyPeerChain(cs.PeerCertificates, r.opt.Roots, x509.ExtKeyUsageClientAuth, time.Now())
		},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			id := r.id.Load()
			if id == nil {
				return nil, errors.New("relay: no certificate")
			}
			// Only for a client that asks for this relay by its mesh name,
			// as every node does: failing here ends the handshake before
			// the certificate, or the request for the client's that names
			// the mesh root, is sent, so a blind scan of the port learns
			// neither (finding #126). The name is no secret: it is
			// <name>.relay.<mesh_domain>, and someone who knows the
			// deployment's naming can guess it. This keeps the relay out
			// of indiscriminate scans; it is not access control (that is
			// the node certificate and the tickets).
			if !slices.Contains(id.names, strings.ToLower(strings.TrimSuffix(h.ServerName, "."))) {
				return nil, errors.New("relay: not asked for by name")
			}
			return id.cert, nil
		},
	}
}

// ---- configuration from the coordinator ----

// Apply installs a configuration from the coordinator and returns it as
// it should be cached, and whether it changed anything. Registrations the
// new configuration refuses (denylisted key, revoked certificate, tranche
// no longer served) are dropped at once.
func (r *Relay) Apply(c api.RelaySyncResponse) (state.Config, bool) {
	r.mu.Lock()
	before := r.configLocked()
	closed := r.applyLocked(c.TicketKey, c.PreviousTicketKeys, c.Denylist, c.RevokedSerials, c.Serves, c.Enabled)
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

func (r *Relay) applyLocked(key []byte, prev [][]byte, deny [][]byte, revoked, serves []string, enabled bool) []*stream {
	if len(key) == ed25519.PublicKeySize {
		if !bytes.Equal(key, r.ticketKey) {
			if r.ticketKey != nil {
				r.log.Info("ticket key changed")
			}
			r.ticketKey = bytes.Clone(key)
			r.keySince = r.now()
		}
		// The keys a rotation still accepts: only with a current key, and
		// never the current one again.
		r.prevKeys = r.prevKeys[:0]
		for _, k := range prev {
			if len(k) == ed25519.PublicKeySize && !bytes.Equal(k, key) {
				r.prevKeys = append(r.prevKeys, bytes.Clone(k))
			}
		}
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
	r.serves = make(map[string]bool, len(serves))
	for _, t := range serves {
		r.serves[t] = true
	}
	var closed []*stream
	for k, g := range r.byKey {
		switch {
		case r.denylist[k]:
			r.log.Info("dropping registration of denylisted key", "node", g.nodeID)
			closed = append(closed, r.dropLocked(g))
		case r.revoked[g.serial]:
			r.log.Info("dropping registration with a revoked certificate", "node", g.nodeID, "serial", g.serial)
			closed = append(closed, r.dropLocked(g))
		case !r.servesLocked(g.tranche):
			r.log.Info("dropping registration of a tranche no longer served", "node", g.nodeID, "tranche", g.tranche)
			closed = append(closed, r.dropLocked(g))
		case !r.acceptsKeyLocked(g.signer):
			// Its bundle was signed with a key the coordinator no longer
			// accepts: the node registers again with a newer one.
			r.log.Info("dropping registration made under a retired ticket key", "node", g.nodeID)
			closed = append(closed, r.dropLocked(g))
		}
	}
	// Nor does the retired key say any longer which bundles are too old: no
	// bundle under it registers now, and those of the new key are newer.
	for k, at := range r.issued {
		if !r.acceptsKeyLocked(at.signer) {
			delete(r.issued, k)
		}
	}
	return closed
}

// acceptsKeyLocked reports whether bundles signed with k are accepted: k is
// the current ticket key or one a rotation still overlaps with.
func (r *Relay) acceptsKeyLocked(k ed25519.PublicKey) bool {
	if bytes.Equal(k, r.ticketKey) {
		return true
	}
	for _, p := range r.prevKeys {
		if bytes.Equal(k, p) {
			return true
		}
	}
	return false
}

// servesLocked reports whether this relay carries traffic for nodes of a
// tranche (by id): every tranche unless the coordinator named some.
func (r *Relay) servesLocked(tranche string) bool { return len(r.serves) == 0 || r.serves[tranche] }

func (r *Relay) configLocked() state.Config {
	c := state.Config{TicketKey: bytes.Clone(r.ticketKey), TicketKeySince: r.keySince, Enabled: r.enabled}
	for _, k := range r.prevKeys {
		c.PreviousTicketKeys = append(c.PreviousTicketKeys, bytes.Clone(k))
	}
	for k := range r.denylist {
		c.Denylist = append(c.Denylist, bytes.Clone(k[:]))
	}
	sort.Slice(c.Denylist, func(i, j int) bool { return bytes.Compare(c.Denylist[i], c.Denylist[j]) < 0 })
	for x := range r.revoked {
		c.RevokedSerials = append(c.RevokedSerials, x)
	}
	sort.Strings(c.RevokedSerials)
	for t := range r.serves {
		c.Serves = append(c.Serves, t)
	}
	sort.Strings(c.Serves)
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
	s.Serves = s.Serves[:0]
	for t := range r.serves {
		s.Serves = append(s.Serves, t)
	}
	sort.Strings(s.Serves)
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
	for k, at := range r.issued {
		if !now.Before(at.expires) {
			delete(r.issued, k)
		}
	}
	r.nodeRate.prune(now)
	r.statusLim.prune(now)
	r.bindLim.prune(now)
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
	if r.byAddr[g.udpAddr] == g {
		delete(r.byAddr, g.udpAddr)
	}
	return g.stream
}

// bindLocked makes addr the address g's deliveries go to.
func (r *Relay) bindLocked(g *reg, addr netip.AddrPort, now time.Time) {
	if g.udpAddr != addr {
		if r.byAddr[g.udpAddr] == g {
			delete(r.byAddr, g.udpAddr)
		}
		g.udpAddr = addr
	}
	// A registration that is gone (superseded, dropped) keeps no place in
	// the index; the newest binding to an address has it.
	if r.bySession[g.session] == g {
		r.byAddr[addr] = g
	}
	g.lastSeen = now
}

// ---- registration (TLS) ----

func (r *Relay) register(id api.NodeIdentity, leaf *x509.Certificate, req api.RelayRegister, st *stream) (*reg, api.RelayRegistered, error) {
	now := r.now()
	r.mu.Lock()
	keys := append([]ed25519.PublicKey{r.ticketKey}, r.prevKeys...)
	r.mu.Unlock()
	if keys[0] == nil {
		return nil, api.RelayRegistered{}, errors.New("relay has no ticket key yet")
	}
	self := ""
	if ri := r.id.Load(); ri != nil {
		self = ri.node
	}
	// The current key first; while a rotation overlaps, the one before it.
	var t *api.Tickets
	var signer ed25519.PublicKey
	err := errors.New("no key")
	for _, k := range keys {
		if t, err = req.Tickets.Verify(k); err == nil {
			signer = k
			break
		}
	}
	switch {
	case err != nil:
		return nil, api.RelayRegistered{}, errors.New("bad ticket signature")
	case t.SrcNode != id.NodeID:
		return nil, api.RelayRegistered{}, errors.New("tickets are for another node")
	case t.Relay != "" && t.Relay != self:
		// A bundle made for one relay is no use at another, so a node can't
		// take what a relay it is given lets it do to one it isn't (finding
		// #103). Bundles from coordinators before v0.5.8 name no relay.
		return nil, api.RelayRegistered{}, errors.New("tickets are for another relay")
	case t.Relay == "" && r.opt.RefuseAnyRelayTickets:
		return nil, api.RelayRegistered{}, errors.New("tickets name no relay; update the client")
	case !now.Before(t.Expires):
		return nil, api.RelayRegistered{}, errors.New("tickets expired")
	case len(t.SrcKey) != relayproto.KeyLen:
		return nil, api.RelayRegistered{}, errors.New("malformed tickets")
	}
	g := &reg{nodeID: id.NodeID, share: shareKey(id), tranche: id.TrancheID, serial: leaf.SerialNumber.Text(16), key: [relayproto.KeyLen]byte(t.SrcKey),
		issued: t.Issued, signer: signer, expires: t.Expires, stream: st,
		dsts: make(map[[relayproto.KeyLen]byte]bool, len(t.Dsts)), mac: make([]byte, 32)}
	for _, d := range t.Dsts {
		if len(d) == relayproto.KeyLen {
			g.dsts[[relayproto.KeyLen]byte(d)] = true
		}
	}
	rand.Read(g.session[:])
	rand.Read(g.mac)
	g.macer = relayproto.NewMACer(g.mac)
	resp := api.RelayRegistered{Session: bytes.Clone(g.session[:]), Key: bytes.Clone(g.mac), Expires: t.Expires}
	// Capabilities: the ones the node listed that this relay has.
	if slices.Contains(req.Caps, api.RelayCapBindCheck) {
		g.bindCheck = true
		resp.Caps = append(resp.Caps, api.RelayCapBindCheck)
	}
	// Only together with bind-check: its BindAcks carry the counter that a
	// compact Deliver has the low bits of in full.
	if g.bindCheck && slices.Contains(req.Caps, api.RelayCapCompactDeliver) {
		g.places = relayproto.SenderPlaces(t.Dsts)
		resp.Caps = append(resp.Caps, api.RelayCapCompactDeliver)
	}

	r.mu.Lock()
	if r.denylist[g.key] {
		r.mu.Unlock()
		return nil, api.RelayRegistered{}, errors.New("denied")
	}
	if r.revoked.Has(leaf) {
		r.mu.Unlock()
		return nil, api.RelayRegistered{}, errors.New("certificate revoked")
	}
	if !r.servesLocked(g.tranche) {
		r.mu.Unlock()
		return nil, api.RelayRegistered{}, errors.New("this relay doesn't serve the node's tranche")
	}
	if !r.acceptsKeyLocked(g.signer) { // the key was retired while this one verified
		r.mu.Unlock()
		return nil, api.RelayRegistered{}, errors.New("bad ticket signature")
	}
	// A bundle older than one this key has registered with is out of date:
	// the coordinator has since issued another, which may allow less (a
	// peer removed from the node's policy). Clients register a newer bundle
	// as soon as it allows something else, and never go back to an older
	// one.
	if at, ok := r.issued[g.key]; ok && now.Before(at.expires) && g.issued.Before(at.issued) {
		r.mu.Unlock()
		return nil, api.RelayRegistered{}, errors.New("tickets are older than ones already registered; use the newest")
	}
	if at := r.issued[g.key]; !g.issued.Before(at.issued) || !now.Before(at.expires) {
		r.issued[g.key] = issuedAt{issued: g.issued, expires: g.expires, signer: g.signer}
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
	return g, resp, nil
}

// ServeTLS accepts node connections on ln (a plain TCP listener; the TLS
// layer is added here) until it is closed. A connection first takes a slot
// of the small pre-handshake budget (preAcquire) and has handshakeTimeout to
// complete the handshake with a valid node certificate; only then does it
// move to the main budget (findings #18).
//
// Only the listener being closed ends the loop. Any other error from Accept
// (no descriptors left, a connection reset before it was taken) passes: the
// relay waits, a little longer each time, and goes on. Returning ended the
// whole relay, and with it every registration, for the lack of one
// descriptor (finding #126).
func (r *Relay) ServeTLS(ln net.Listener) error {
	cfg := r.TLSConfig()
	var delay time.Duration
	var said time.Time
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			if time.Since(said) > 30*time.Second {
				said = time.Now()
				r.log.Warn("accepting connections failed; trying again", "err", err)
			}
			time.Sleep(delay)
			continue
		}
		delay = 0
		addr := netip.Addr{}
		if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
			addr = ta.AddrPort().Addr()
		}
		if tc, ok := c.(*net.TCPConn); ok {
			tc.SetKeepAliveConfig(relayproto.TCPKeepAlive)
		}
		pc := r.preAcquire(addr, c, time.Now())
		if pc == nil {
			c.Close()
			continue
		}
		go r.handleConn(tls.Server(c, cfg), pc)
	}
}

// preConn is a connection holding a pre-handshake slot.
type preConn struct {
	src, site netip.Addr // sourceKey and aggregateKey of its address
	wide      netip.Addr // and allocationKey
	c         net.Conn
	since     time.Time
	elem      *list.Element // nil once the slot is given back
}

// preAcquire takes a pre-handshake slot for a connection from addr, or
// returns nil if addr's source or site is over its pace, or holds its share
// with connections younger than preKeep. With the share or the whole budget
// in use, a connection still in its handshake is closed to make room:
// refusing instead would let anyone who can keep 256 idle connects open (a
// few dozen addresses) lock every node out of registering, and an address is
// often many nodes'. The one that goes is the oldest of the source holding
// the most slots, so someone filling the budget loses their own connections
// first, not the one handshake a node has in flight (finding #59). An
// allocation can have a source for every slot, so where one holds more than
// keptPerWide of them, the room is made in it.
func (r *Relay) preAcquire(addr netip.Addr, c net.Conn, now time.Time) *preConn {
	src, site := sourceKey(addr), aggregateKey(addr)
	r.connMu.Lock()
	defer r.connMu.Unlock()
	var old *preConn
	if r.preBySrc[src] >= maxPerSource {
		old = r.preFirstLocked(func(pc *preConn) bool { return pc.src == src })
	} else if site.IsValid() && r.preBySite[site] >= maxPerSite {
		old = r.preFirstLocked(func(pc *preConn) bool { return pc.site == site })
	}
	if old != nil && now.Sub(old.since) < preKeep {
		return nil
	}
	if !r.acceptLim.allow(src, now, 1) || (site.IsValid() && !r.acceptSite.allow(site, now, 1)) {
		return nil
	}
	if old == nil && r.pre >= maxPreHandshake {
		crowd := r.preCrowdLocked()
		old = r.preFirstLocked(func(pc *preConn) bool { return !crowd.IsValid() || pc.wide == crowd })
	}
	if old != nil {
		r.preDropLocked(old)
		if old.c != nil {
			old.c.Close() // its handshake fails; its handler finds the slot gone
		}
	}
	pc := &preConn{src: src, site: site, wide: allocationKey(addr), c: c, since: now}
	pc.elem = r.preList.PushBack(pc)
	r.pre++
	r.preBySrc[src]++
	r.preByWide[pc.wide]++
	if site.IsValid() {
		r.preBySite[site]++
	}
	return pc
}

// preCrowdLocked is the allocation that holds the most slots, if that is
// more than keptPerWide, or the zero Addr.
func (r *Relay) preCrowdLocked() (crowd netip.Addr) {
	most := keptPerWide
	for wide, n := range r.preByWide {
		if n > most {
			crowd, most = wide, n
		}
	}
	return crowd
}

// preFirstLocked is the one of the connections in question that makes room
// first: the oldest of the source that holds the most slots.
func (r *Relay) preFirstLocked(in func(*preConn) bool) (first *preConn) {
	most := 0
	for e := r.preList.Front(); e != nil; e = e.Next() {
		if pc := e.Value.(*preConn); in(pc) && r.preBySrc[pc.src] > most {
			first, most = pc, r.preBySrc[pc.src]
		}
	}
	return first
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
	if r.preByWide[pc.wide]--; r.preByWide[pc.wide] <= 0 {
		delete(r.preByWide, pc.wide)
	}
	if pc.site.IsValid() {
		if r.preBySite[pc.site]--; r.preBySite[pc.site] <= 0 {
			delete(r.preBySite, pc.site)
		}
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
	msg, err := readFrame(c, maxRegisterFrame, nil)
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
	r.log.Info("registered", "node", id.NodeID, "remote", c.RemoteAddr(), "expires", resp.Expires, "caps", resp.Caps)
	go st.run()
	defer r.unregister(g)
	var (
		in  io.Reader     = c
		br  *bufio.Reader // in, once the node sends data over its stream
		buf []byte        // kept between frames; nothing until the node sends one
		out *outbox       // lent while whole frames wait in br
	)
	leave := func() {
		if out != nil {
			out.flush()
			r.outs <- out
			out = nil
		}
	}
	defer leave()
	for {
		if !frameWaiting(br) {
			leave() // nothing waits for a frame that isn't here yet
		}
		f, err := readFrame(in, relayproto.MaxStreamFrame, buf)
		if err != nil {
			return
		}
		if cap(f) > cap(buf) {
			buf = f[:cap(f)]
		}
		if !relayproto.IsFrame(f) || relayproto.Type(f) != relayproto.TypeData {
			continue // nothing else is meaningful node → relay on the stream
		}
		d, err := relayproto.ParseData(f, false)
		if err != nil {
			continue
		}
		if br == nil {
			br = bufio.NewReaderSize(c, relayproto.StreamBatch)
			in = br
		}
		if out == nil && frameWaiting(br) {
			select {
			case out = <-r.outs:
			default: // none, or all lent: one by one
			}
		}
		if code, resume := r.forward(g, d, out); code != 0 {
			// Paced like the answers over UDP, from the same bucket: every
			// refused frame used to get one, about three times its size on
			// the wire, at whatever rate the node sent them and outside
			// every count the relay keeps (finding #95). A node believes
			// one answer for seconds, so nothing is lost.
			r.mu.Lock()
			ok := r.answersLocked(g, code, d.Dst, r.now())
			r.mu.Unlock()
			if ok {
				st.send(relayproto.Status(nil, 0, code, d.Dst, resume))
			}
		}
	}
}

func (r *Relay) unregister(g *reg) {
	r.mu.Lock()
	s := r.dropLocked(g)
	r.mu.Unlock()
	s.close()
}

// readFrame reads one stream frame of at most max bytes, into buf if it is
// large enough (the frame is then only good until the next read).
func readFrame(rd io.Reader, max int, buf []byte) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(rd, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n == 0 || n > max {
		return nil, relayproto.ErrMalformed
	}
	if n > len(buf) {
		buf = make([]byte, n)
	}
	_, err := io.ReadFull(rd, buf[:n])
	return buf[:n], err
}

// frameWaiting reports whether the next stream frame is in br already, as a
// whole.
func frameWaiting(br *bufio.Reader) bool {
	if br == nil || br.Buffered() < 2 {
		return false
	}
	l, _ := br.Peek(2)
	return br.Buffered() >= 2+int(binary.BigEndian.Uint16(l))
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
	b, err := relayproto.AppendStream(nil, frame)
	return err == nil && s.sendFramed(b)
}

// sendFramed queues bytes that already carry the stream framing.
func (s *stream) sendFramed(b []byte) bool {
	if s == nil {
		return false
	}
	select {
	case <-s.done:
		return false
	default:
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
			// With what else is already queued, in as few writes as fit.
			if err := relayproto.WriteQueued(s.c, writeTimeout, b, s.q); err != nil {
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

// ServeUDP handles datagrams on conn until it is closed. Like ServeTLS it
// outlives other errors: a failed read is no reason to stop a relay.
func (r *Relay) ServeUDP(conn *net.UDPConn) error {
	r.udpMu.Lock()
	r.udp = conn
	r.udpMu.Unlock()
	in, out := udpio.NewReader(conn, maxDatagram), newOutbox(conn)
	for range streamOutboxes {
		if o := newOutbox(conn); o != nil {
			select {
			case r.outs <- o:
			default:
			}
		}
	}
	handled := 0
	handle := func(b []byte, from netip.AddrPort) {
		r.handleUDP(b, netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), out)
		// One read may bring many more datagrams than leave together: what
		// the first of them made doesn't wait for all of those, which may
		// be junk that makes nothing.
		if handled++; handled%outboxSize == 0 {
			out.flush()
		}
	}
	for {
		if err := in.Read(handle); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				time.Sleep(5 * time.Millisecond) // never a busy loop on a socket that keeps failing
			}
			continue
		}
		out.flush() // what this read's datagrams made; nothing waits for the next
	}
}

// maxDatagram is the longest datagram the relay reads whole; what is longer
// is cut, and so fails its MAC. A full WireGuard datagram in a Data frame
// is under 1500 bytes.
const maxDatagram = 2048

// outbox is what the relay is about to send over UDP: the deliveries and
// answers that one read's datagrams caused go out together, in the order
// they were made, and so do the deliveries that the frames of one read of a
// TLS stream caused. It belongs to the goroutine that reads the socket or,
// while it is lent (Relay.outs), to the one that reads the stream. A nil
// outbox is one that holds nothing back: each datagram is written at once
// (writeUDP).
type outbox struct {
	w  *udpio.Writer
	n  int
	ds [outboxSize]udpio.Datagram
	// Deliveries are built in these.
	frames [outboxSize][maxDatagram]byte
}

// outboxSize is how many datagrams go out together at the most, and how many
// are worked on before the first of them leaves.
const outboxSize = 64

// streamOutboxes is how many TLS streams at a time have an outbox for their
// frames. A stream has one only while it works on frames that are here; any
// others in that moment send one by one.
const streamOutboxes = 4

// newOutbox returns the outbox for conn: nil where the system sends one
// datagram at a time anyway.
func newOutbox(conn *net.UDPConn) *outbox {
	w := udpio.NewWriter(conn)
	if !w.Batches() {
		return nil
	}
	return &outbox{w: w}
}

// frame returns the buffer to build the next datagram in, if it is one to
// be built (empty; add then takes it).
func (o *outbox) frame() []byte { return o.frames[o.n][:0] }

// add takes b, which is not changed before the flush, for sending to to.
func (o *outbox) add(b []byte, to netip.AddrPort) {
	o.ds[o.n] = udpio.Datagram{B: b, Addr: to}
	if o.n++; o.n == outboxSize {
		o.flush()
	}
}

// flush sends what is there. A datagram that can't be sent is lost, as one
// on the way would be.
func (o *outbox) flush() {
	if o == nil || o.n == 0 {
		return
	}
	o.w.Send(o.ds[:o.n])
	clear(o.ds[:o.n])
	o.n = 0
}

// answer sends b, which the caller made for this, with what else is in out.
func (r *Relay) answer(b []byte, to netip.AddrPort, out *outbox) {
	if out == nil {
		r.writeUDP(b, to)
		return
	}
	out.add(b, to)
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
// authentication is Echo, whose request is padded to the reply's size. What
// it makes the relay send goes into out.
func (r *Relay) handleUDP(b []byte, from netip.AddrPort, out *outbox) {
	if !relayproto.IsFrame(b) {
		return
	}
	now := r.now()
	src := sourceKey(from.Addr())
	t := relayproto.Type(b)
	if t == relayproto.TypeEcho {
		txid, err := relayproto.ParseEcho(b)
		if err != nil {
			return
		}
		// Each source has its pace, and all of them together a budget.
		// The address a registered node is bound to has a pace of its own
		// and is outside both, so a flood of made-up sources, its own
		// address among them, can't take a node's answers away: it is
		// known by its binding, which only its authenticated frames set.
		r.mu.Lock()
		var ok bool
		if g := r.byAddr[from]; g != nil && now.Sub(g.lastSeen) < BindFresh {
			ok = g.echo.take(echoRate, echoBurst, now.UnixNano(), 1)
		} else {
			ok = r.sourceLim.allow(src, now, 1) && r.echoLim.allow(src, now, 1) && r.echoAll.allow(now, 1)
		}
		r.mu.Unlock()
		if ok {
			r.answer(relayproto.EchoReply(txid, from), from, out)
		}
		return
	}
	// Everything else names a session, which is looked up first: a frame
	// naming a live one is paid for by that session, not by its source
	// address, which anyone can forge. What names none costs only the
	// lookup and is dropped. The MAC is checked outside the lock.
	s, ctr, named := relayproto.SessionOf(b)
	nano := now.UnixNano()
	r.mu.Lock()
	var g *reg
	if named {
		g = r.bySession[s]
	}
	if g == nil || !now.Before(g.expires) {
		r.sourceLim.allow(src, now, 1)
		r.mu.Unlock()
		return
	}
	// While the session's MAC failures are within their pace, its frames
	// are checked; beyond it (someone who knows the session id sending
	// junk with it), only within the budget of the address they come from.
	//
	// What comes from the address the session is bound to is the
	// exception: that binding is set only by the node's authenticated
	// frames, and its frames are checked at a pace of their own. Charged
	// to the source's budget like the rest, they were dropped unchecked
	// whenever someone who had seen the session id kept that budget empty
	// with junk from the node's address, which another host behind the
	// same NAT can do without forging anything (round 11).
	ok, bySource := g.pkt.take(sessionRate, sessionBurst, nano, 1), false
	if ok && !g.fail.has(failRate, failBurst, nano, 1) {
		if r.byAddr[from] == g && now.Sub(g.lastSeen) < BindFresh {
			ok = g.own.take(sessionRate, sessionBurst, nano, 1)
		} else {
			ok, bySource = r.sourceLim.allow(src, now, 1), true
		}
		if !ok {
			g.pkt.give(1)
		}
	}
	r.mu.Unlock()
	if !ok {
		return
	}
	if !g.checkMAC(b) {
		r.mu.Lock()
		g.pkt.give(1)
		g.fail.take(failRate, failBurst, nano, 1)
		if !bySource {
			r.sourceLim.allow(src, now, 1)
		}
		r.mu.Unlock()
		return
	}
	switch t {
	case relayproto.TypeBind, relayproto.TypeKeepalive:
		if len(b) != 4+relayproto.SessionLen+relayproto.CounterLen+relayproto.MACLen {
			return
		}
		r.mu.Lock()
		// Only the newest Bind/Keepalive moves the binding: a delayed one
		// from an old address doesn't take it back. In a session that
		// confirms its bindings neither does anything: the node said it
		// would send BindCheck. Nor where the relay insists on confirmed
		// bindings: that session's deliveries stay on its stream.
		if g.rx.Accept(ctr) && !g.bindCheck && !r.opt.RequireBindCheck && ctr > g.bindCtr {
			g.bindCtr = ctr
			r.bindLocked(g, from, now)
		}
		r.mu.Unlock()
	case relayproto.TypeBindCheck:
		nonce, err := relayproto.ParseBindCheck(b)
		if err != nil {
			return
		}
		var ack []byte
		r.mu.Lock()
		// Also newest only; and each is answered at the address it claims
		// to come from, which may be anyone's, so they are paced per node.
		if g.rx.Accept(ctr) && g.bindCheck && ctr > g.bindCtr && r.bindLim.allow(g.nodeID, now, 1) {
			g.bindCtr = ctr
			var flags byte
			// The nonce went to pendAddr and nowhere else: whoever sends
			// it back from there receives at that address.
			if from == g.pendAddr && nonce == g.pendNonce && nonce != ([relayproto.NonceLen]byte{}) {
				r.bindLocked(g, from, now)
				flags = relayproto.BindConfirmed
			}
			g.pendAddr = from
			rand.Read(g.pendNonce[:])
			g.tx++
			ack = relayproto.BindAck(g.mac, g.tx, flags, g.pendNonce, from)
		}
		r.mu.Unlock()
		if ack != nil {
			r.answer(ack, from, out)
		}
	case relayproto.TypeData:
		d, err := relayproto.ParseData(b, true)
		if err != nil {
			return
		}
		r.mu.Lock()
		if !g.rx.Accept(ctr) {
			r.mu.Unlock()
			return
		}
		dl, code, resume := r.planLocked(now, g, d)
		var sctr uint64
		if code != 0 && r.answersLocked(g, code, d.Dst, now) {
			g.tx++
			sctr = g.tx
		}
		r.mu.Unlock()
		if code == 0 {
			r.deliver(g, d, dl, out)
		} else if sctr != 0 {
			r.answer(relayproto.Status(g.mac, sctr, code, d.Dst, resume), from, out)
		}
	}
}

// ---- forwarding ----

// delivery is a forward that was decided and paid for under the relay's
// lock, to be built and sent outside it.
type delivery struct {
	dst  *reg
	to   netip.AddrPort // dst's UDP binding; invalid: its TLS stream
	ctr  uint64         // dst's counter for the frame (UDP)
	size int            // bytes reserved against the cap
	// compact: in the compact form, naming the sender by its place.
	compact bool
	place   uint16
}

// forward delivers d from src, or returns the status code to answer with.
func (r *Relay) forward(src *reg, d relayproto.DataFrame, out *outbox) (byte, time.Time) {
	r.mu.Lock()
	dl, code, resume := r.planLocked(r.now(), src, d)
	r.mu.Unlock()
	if code == 0 {
		r.deliver(src, d, dl, out)
	}
	return code, resume
}

// planLocked decides whether d from src is forwarded and how, reserving its
// bytes and the destination's counter, or returns the status code to answer
// with. A zero delivery with code 0 is a frame dropped silently.
func (r *Relay) planLocked(now time.Time, src *reg, d relayproto.DataFrame) (delivery, byte, time.Time) {
	switch {
	case r.byKey[src.key] != src || !now.Before(src.expires):
		return delivery{}, relayproto.StatusBadSession, time.Time{} // superseded or expired: re-register
	case !r.enabled, r.denylist[src.key], r.denylist[d.Dst], !src.dsts[d.Dst]:
		return delivery{}, relayproto.StatusDenied, time.Time{}
	}
	dst := r.byKey[d.Dst]
	if dst == nil || !now.Before(dst.expires) {
		return delivery{}, relayproto.StatusNotRegistered, time.Time{}
	}
	// Peer sets are mutual: a node's bundle lists every node whose bundle
	// lists it. When the destination registered a bundle issued after the
	// sender's and that bundle doesn't list the sender, the pair is gone
	// from the policy and the sender's bundle is out of date.
	if dst.issued.After(src.issued) && !dst.dsts[src.key] {
		return delivery{}, relayproto.StatusDenied, time.Time{}
	}
	dl := delivery{dst: dst}
	dl.address(src.key)
	if dst.udpAddr.IsValid() && now.Sub(dst.lastSeen) < BindFresh {
		// Over UDP, authenticated for dst with its session key.
		dl.to, dl.size = dst.udpAddr, dl.frameLen(d, true)
	} else {
		dl.size = 2 + dl.frameLen(d, false)
	}
	code, resume, ok := r.takeLocked(now, src, dl.size)
	if !ok {
		return delivery{}, code, resume
	}
	if dl.to.IsValid() {
		dst.tx++
		dl.ctr = dst.tx
	}
	return dl, 0, time.Time{}
}

// frames are buffers for deliveries over UDP that are written before the
// call returns (no outbox): the frame of one packet serves the next.
var frames = sync.Pool{New: func() any { return new([maxDatagram]byte) }}

// deliver builds and sends what planLocked decided; over UDP it goes into
// out. The MAC, the largest part of the work on a packet, is computed here,
// outside the relay's lock.
func (r *Relay) deliver(src *reg, d relayproto.DataFrame, dl delivery, out *outbox) {
	dst := dl.dst
	if dst == nil {
		return
	}
	if dl.to.IsValid() && out != nil {
		dst.macMu.Lock()
		f := dl.appendFrame(out.frame(), dst.macer, src.key, d)
		dst.macMu.Unlock()
		out.add(f, dl.to)
		return
	}
	if dl.to.IsValid() {
		buf := frames.Get().(*[maxDatagram]byte)
		dst.macMu.Lock()
		f := dl.appendFrame(buf[:0], dst.macer, src.key, d)
		dst.macMu.Unlock()
		r.writeUDP(f, dl.to)
		frames.Put(buf)
		return
	}
	// On the stream the frame waits in dst's queue: its own bytes, framing
	// included.
	b := make([]byte, 2, dl.size)
	b = dl.appendFrame(b, nil, src.key, d)
	binary.BigEndian.PutUint16(b, uint16(len(b)-2))
	if !dst.stream.sendFramed(b) {
		r.mu.Lock()
		r.refundLocked(src, dl.size) // backlog full: dropped, not sent
		r.mu.Unlock()
	}
}

// takeLocked reserves n bytes of egress for a frame from src: within its
// rate (else the frame is dropped silently, like congestion would), its
// share of the daily cap and the cap itself (else LimitReached).
func (r *Relay) takeLocked(now time.Time, src *reg, n int) (byte, time.Time, bool) {
	if !r.nodeRate.allow(src.nodeID, now, float64(n)) {
		return 0, time.Time{}, false
	}
	r.meter.roll(now)
	who := src.share
	if r.opt.NodeShare < 1 {
		share := uint64(float64(r.meter.cap) * r.opt.NodeShare)
		if r.nodeBytes[who]+uint64(n) > share {
			r.meter.u.CapReachedTotal++
			r.meter.dirty = true
			return relayproto.StatusLimitReached, r.meter.nextDay(now), false
		}
	}
	if !r.meter.take(now, n) {
		return relayproto.StatusLimitReached, r.meter.nextDay(now), false
	}
	was := r.nodeBytes[who]
	r.nodeBytes[who] = was + uint64(n)
	// Past its share an owner's nodes that need this relay lose each other
	// until the next day, whatever is left of the cap: say so before, once.
	if share := uint64(float64(r.meter.cap) * r.opt.NodeShare); r.opt.NodeShare < 1 && was*5 < share*4 && (was+uint64(n))*5 >= share*4 {
		r.log.Warn("egress for one owner's nodes at 80% of their share of the daily cap", "owner", who, "day", r.meter.u.Day, "bytes", was+uint64(n), "share", share)
	}
	return 0, time.Time{}, true
}

func (r *Relay) refundLocked(src *reg, n int) {
	r.meter.refund(n)
	who := src.share
	if b := r.nodeBytes[who]; uint64(n) <= b {
		r.nodeBytes[who] = b - uint64(n)
	}
}
