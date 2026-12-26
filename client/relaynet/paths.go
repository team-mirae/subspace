// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Key is a WireGuard public key.
type Key = [relayproto.KeyLen]byte

// Path selection timing.
const (
	handshakeLive  = 150 * time.Second // a handshake this recent means the path works
	tryDirectFor   = 5 * time.Second   // per direct candidate before the next one (without traffic counters)
	tryRelayFor    = 15 * time.Second  // on a relay before trying the next one, then direct again
	maxDirectTries = 4                 // candidates tried per round
	maxProbeCands  = 8                 // candidates punched towards per round
	punchHold      = 15 * time.Second  // relayed packets keep a fresh punched endpoint
	// A relay that several times in a row took frames for a peer and gave
	// nothing back (see passOver) is passed over for that peer for
	// relayAvoidFor, doubling with each time up to maxRelayAvoid.
	// One that said it can't reach the peer, while the peer is heard by
	// another way, is passed over for awayFor the first time.
	relayAvoidFor = 10 * time.Minute
	maxRelayAvoid = time.Hour
	passOverAfter = 3 // silent rounds of tryRelayFor in a row

	// With traffic counters from the datapath (PeerStats), a path is judged
	// by what is sent and what comes back.
	//
	// answerWait is how long the answer to a send may take before the
	// endpoint it went to counts as tried: less than WireGuard's 5 s
	// between handshake retries, so the retry goes to the next endpoint.
	answerWait = 3 * time.Second
	// idleAfter without a send, the datapath has given up or has nothing
	// to say: the peer is idle, which says nothing about its path.
	idleAfter = 12 * time.Second
	// Sends more than trickle apart aren't an attempt at anything: a
	// persistent keepalive every 25 s expects no answer.
	trickle = 8 * time.Second
	// Without a session every send is a handshake message. An endpoint is
	// given up after this many went unanswered: one for an address that
	// never worked, two for the one that last did, three for a relay (a
	// peer may be registering there, or its PSK on the way through it).
	triesDirect, triesProven, triesRelay = 1, 2, 3
	// With a session, what goes out may be data that the peer answers
	// only with its keepalive, 10 s later. The endpoint that carried the
	// session is given up after quietProven (the packets, then WireGuard's
	// own new handshake 15 s in, got nothing back), any other after
	// quietOther.
	quietProven = wireguard.KeepaliveTimeout + 2*wireguard.RekeyTimeout
	quietOther  = wireguard.KeepaliveTimeout + answerWait
)

// AnswerWait is how long Evaluate gives a handshake message to be answered
// before the endpoint it went to counts as tried (answerWait). A caller
// that calls Evaluate when something happens, not every second, calls it
// this long after a handshake was begun: an endpoint that didn't answer is
// then passed over before the datapath's retry.
const AnswerWait = answerWait

// probeSteps are the waits between rounds of punch probes to a relayed
// peer that answers none: every 30 s at first, every 5 minutes in the end
// (W6). A peer that is exchanging traffic through the relay is probed at
// least every probeBusy: the relay is costing it something.
var probeSteps = []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute}

const probeBusy = time.Minute

// virtualPrefix holds per-peer virtual addresses: a relayed peer's
// endpoint inside the userspace datapath and its PQ exchange address.
// fd73:7562:7370::/48 is ULA space, never routed.
var virtualPrefix = netip.MustParsePrefix("fd73:7562:7370::/48")

// Ports of virtual addresses. The first two stand for the peer through a
// relay. The third stands for the direct path WireGuard has with the peer,
// as a way for the key exchange: what is sent to it leaves by the Sock, the
// socket WireGuard uses, for wherever the peer's WireGuard is
// (Sock.SendExchange).
const (
	VirtualWGPort   = 1
	VirtualPQPort   = 2
	VirtualPQWGPort = 3
)

// Mode is how a peer is reached.
type Mode string

const (
	ModeDirect  Mode = "direct"
	ModePunched Mode = "punched"
	ModeRelay   Mode = "relay"
	ModeNone    Mode = "none"
)

// PeerStats is what the datapath reports for a peer.
//
// Endpoint and LastHandshake are all a daemon from before v0.5.8 fills in;
// a path is then judged by the age of the handshake, as it always was.
// Once any peer's stats carry one of the other fields, paths are judged by
// traffic: a peer nothing is sent to is idle, not broken, and a path is
// given up only when sends go unanswered.
type PeerStats struct {
	Endpoint      netip.AddrPort
	LastHandshake time.Time
	// RxBytes and TxBytes are the datapath's byte counters for the peer.
	RxBytes, TxBytes uint64
	// LastRx is when an authenticated message last arrived from the peer,
	// LastTx when anything was last sent to it, handshake messages
	// included. Zero when the datapath doesn't say (kernel WireGuard):
	// Paths then goes by the counters growing.
	LastRx, LastTx time.Time
}

// traffic reports whether s carries more than a pre-v0.5.8 daemon filled.
func (s PeerStats) traffic() bool {
	return s.RxBytes != 0 || s.TxBytes != 0 || !s.LastRx.IsZero() || !s.LastTx.IsZero()
}

// Local is this node's own place in the network, for telling which of a
// peer's candidates are worth trying.
type Local struct {
	// Public are the addresses others see this node at: the coordinator's
	// view (api.Self.PublicAddr) and, behind NAT, the mappings relays saw.
	Public []netip.Addr
	// Subnets are the subnets of this node's interfaces.
	Subnets []netip.Prefix
}

// PeerInfo is what the map says about a peer that matters for punching.
// The zero value is a peer on any release whose datapath answers probes.
type PeerInfo struct {
	// NoPunch: the peer can't answer punch probes (kernel WireGuard owns
	// its socket), so it is sent none. A direct path to it is still looked
	// for, by other means (see relayFor and start).
	NoPunch bool
	// Punch2: the peer is on v0.5.8 or later. Probes to it carry a
	// per-pair tag instead of this node's WireGuard key, and its probes of
	// the older form are no longer answered.
	Punch2 bool
	// Call: the peer is on v0.5.16 or later and takes punch calls
	// (relayproto.PunchCall): while it is reached through a relay it is
	// asked to probe this node's addresses (see Rounds).
	Call bool
	// MappedOnly: a punch call to the peer, and an answer to one of its
	// calls, lists only the mappings relays showed this node and none of
	// its interfaces' addresses (api.Peer.CallMappedOnly: a gate host that
	// the map gives none of this node's addresses).
	MappedOnly bool
}

// Paths chooses, per peer, a direct endpoint or a relay.
type Paths struct {
	rel *Manager
	// relayEndpoint is the datapath endpoint that means "relayed" for a
	// peer: its virtual address (userspace) or loopback forwarder (kernel).
	relayEndpoint func(Key) netip.AddrPort

	mu      sync.Mutex
	peers   map[Key]*pathPeer
	gen     uint64 // grows when the set of peers changes
	local   *Local // nil: not told (candidates are taken as listed)
	info    map[Key]PeerInfo
	traffic bool                 // the datapath reports traffic (see PeerStats)
	punches bool                 // a Sock sends and answers punch probes for these peers
	orders  map[Key][]netip.Addr // SetOrders
	// notify is told, on its own goroutine's time, that a punch was
	// confirmed and Evaluate has an endpoint to move (SetNotify).
	notify func()
	// held are the direct addresses that relayed datagrams were given as
	// their source (DeliverFrom), each with the peer it was given for and
	// until when it counts as that peer's alone (PunchHeld). heldUntil is
	// the latest of those times in Unix nanoseconds, read without the lock:
	// most of the time there is none, and it is zero.
	// shared are the direct addresses more than one peer is at, as of the
	// last Evaluate (see noteSent).
	shared    map[netip.AddrPort]bool
	held      map[netip.AddrPort]heldAddr
	heldUntil atomic.Int64
	// direct are the direct paths WireGuard has (noteDirectLocked), read
	// without the lock.
	direct atomic.Pointer[directPaths]
	// holds are the peers that stay on a route of their order for now
	// (MayRoam), read without the lock; nil: none.
	holds atomic.Pointer[map[Key]hold]

	tmu sync.Mutex // direct sends the Sock saw (separate: taken per packet)
	dtx map[netip.AddrPort]time.Time
	// Where peers share an address (several nodes behind one NAT are all
	// given its public address as a guess), a send there is not one to
	// each of them: handshake initiations are told apart by their mac1
	// (macs, one key per peer), and counted per peer and address (dinit).
	macs  map[Key]*wireguard.MAC1Key
	dinit map[peerAddr]time.Time

	vmu    sync.Mutex // virtual addresses (separate: used under mu)
	virt   map[Key]uint32
	byVirt map[uint32]Key
	next   uint32
}

type pathPeer struct {
	raw      []netip.AddrPort // candidates as the map lists them
	cands    []netip.AddrPort // those walked, best first
	probe    []netip.AddrPort // those punched towards, best first
	mode     Mode
	idx      int
	since    time.Time      // when the endpoint was set
	endpoint netip.AddrPort // what we last told the datapath
	punched  netip.AddrPort // punch-confirmed direct address, to switch to
	// Of the addresses probed that answer, the best is the one to use
	// (rankOf): punchedRank is the rank of punched, rank that of the
	// endpoint while the mode is ModePunched.
	punchedRank, rank int
	relay             string               // relay last used
	lastAsk           time.Time            // when a packet last went to it (RelayFor)
	movedAt           time.Time            // when a move to another relay last started the rounds over
	wgAsk             time.Time            // ... a WireGuard packet
	avoid             map[string]relayMark // relays passed over for this peer
	why               string               // why direct failed

	// Rounds of sending through relay without hearing back (passOver).
	roundAt   time.Time // start of the current round; zero: none
	roundSent time.Time // the last frame seen going out in it
	roundEnd  time.Time // when the last round ended
	fails     int

	// Traffic (PeerStats beyond the handshake).
	rxBytes, txBytes uint64
	counted          bool             // the counters above are a datapath's
	lastRx, lastTx   time.Time        // the latest sign of an answer, of a send
	prevTx           time.Time        // the send before lastTx
	good             netip.AddrPort   // the endpoint that last answered
	goodRelay        bool             // ... is the relay endpoint
	streakAt         time.Time        // first unanswered send to the endpoint; zero: none
	streakN          int              // unanswered sends since
	plan             []netip.AddrPort // endpoints of the attempt in progress, in order
	pos              int
	trial            bool // the endpoint is a direct path being tried from a relay

	// The user's order of the peer's routes, and what is known of each
	// (order.go).
	order     []netip.Addr
	orderAt   time.Time // when the order was given or changed
	routes    map[netip.AddrPort]*route
	routeAt   time.Time // the routes that matter for the order are asked again
	routeLast time.Time // ... and were asked last
	measureAt time.Time // all of them are asked again, for their latency
	// away is the last packet of the peer's that came by a route that its
	// order puts after the one in use (MayRoam). doubtAt is since when the
	// peer owes its word that this node's packets arrive all the same, and
	// doubtAsk when it was last asked.
	away              atomic.Pointer[away]
	doubtAt, doubtAsk time.Time
	// pin is the route the peer is held to until pinUntil (Pin), and unpinned
	// where it was before; without that it has gone back there.
	pin, unpinned netip.AddrPort
	pinUntil      time.Time

	// Looking for a direct path while relayed: punch rounds; on a node
	// with a Sock, datagrams copied to a direct candidate (relayFor); on
	// one without, tries at idle (start).
	probeAt   time.Time // the next round is due (zero: now)
	probeLast time.Time // the last round
	probeStep int
	callOwed  bool           // a round went without its call: the peer wasn't heard through the relay yet
	calledAt  time.Time      // when the peer's last punch call arrived (through a relay)
	copyAt    time.Time      // the next try by copies is due (zero: now)
	copyStep  int            // tries since the search began
	copyTo    netip.AddrPort // the candidate of the try in progress
	copyUntil time.Time      // datagrams are copied to it until then
	copyN     int            // tries so far (each takes the next candidate)
	retryAt   time.Time
	retryStep int
}

// relayMark passes a relay over for one peer until a time.
type relayMark struct {
	until time.Time
	hold  time.Duration // doubles with each failure
	said  bool          // for its own word that it can't reach the peer
}

// pick returns the best of us (usable relays, best first) that isn't passed
// over for this peer, or "" when all are.
func (pp *pathPeer) pick(us []string, now time.Time) string {
	for _, u := range us {
		if !now.Before(pp.avoid[u].until) {
			return u
		}
	}
	return ""
}

// NewPaths returns a path selector; relayEndpoint maps a peer to the
// datapath endpoint that sends through the relay.
func NewPaths(rel *Manager, relayEndpoint func(Key) netip.AddrPort) *Paths {
	return &Paths{rel: rel, relayEndpoint: relayEndpoint, peers: map[Key]*pathPeer{}, info: map[Key]PeerInfo{},
		dtx: map[netip.AddrPort]time.Time{}, macs: map[Key]*wireguard.MAC1Key{}, dinit: map[peerAddr]time.Time{}, virt: map[Key]uint32{}, byVirt: map[uint32]Key{}}
}

// Virtual returns a peer's virtual address with port (VirtualWGPort or
// VirtualPQPort), stable for the life of the Paths.
func (p *Paths) Virtual(peer Key, port uint16) netip.AddrPort {
	p.vmu.Lock()
	defer p.vmu.Unlock()
	i, ok := p.virt[peer]
	if !ok {
		p.next++
		i = p.next
		p.virt[peer], p.byVirt[i] = i, peer
	}
	a := virtualPrefix.Addr().As16()
	binary.BigEndian.PutUint32(a[12:], i)
	return netip.AddrPortFrom(netip.AddrFrom16(a), port)
}

// PeerOf returns the peer a virtual address stands for.
func (p *Paths) PeerOf(ap netip.AddrPort) (Key, bool) {
	if !virtualPrefix.Contains(ap.Addr()) {
		return Key{}, false
	}
	a := ap.Addr().As16()
	p.vmu.Lock()
	defer p.vmu.Unlock()
	k, ok := p.byVirt[binary.BigEndian.Uint32(a[12:])]
	return k, ok
}

// IsVirtual reports whether ap is a virtual address.
func IsVirtual(ap netip.AddrPort) bool { return virtualPrefix.Contains(ap.Addr()) }

// IsWGPath reports whether ap is a virtual address that stands for the
// direct path WireGuard has with a peer (VirtualPQWGPort).
func IsWGPath(ap netip.AddrPort) bool { return ap.Port() == VirtualPQWGPort && IsVirtual(ap) }

// IsRelayPath reports whether ap is a virtual address that stands for a
// peer through a relay.
func IsRelayPath(ap netip.AddrPort) bool { return IsVirtual(ap) && ap.Port() != VirtualPQWGPort }

// directPaths are the direct paths WireGuard has, as of the last Evaluate:
// for each peer that has one, the address that last answered, if that is
// where the datapath sends. It is made anew when it changes, never changed.
type directPaths struct {
	at map[Key]netip.AddrPort
	// of is the other way round, without addresses two peers are at.
	of map[netip.AddrPort]Key
}

// noteDirectLocked makes p.direct what the peers' states say. p.mu is held.
func (p *Paths) noteDirectLocked() {
	was, n, same := p.direct.Load(), 0, true
	for k, pp := range p.peers {
		if a, ok := pp.direct(); ok {
			n++
			same = same && was != nil && was.at[k] == a
		}
	}
	if same && (was == nil && n == 0 || was != nil && n == len(was.at)) {
		return
	}
	d := &directPaths{at: make(map[Key]netip.AddrPort, n), of: make(map[netip.AddrPort]Key, n)}
	twice := map[netip.AddrPort]bool{}
	for k, pp := range p.peers {
		a, ok := pp.direct()
		if !ok {
			continue
		}
		d.at[k] = a
		if _, dup := d.of[a]; dup {
			twice[a] = true
		}
		d.of[a] = k
	}
	for a := range twice {
		delete(d.of, a)
	}
	p.direct.Store(d)
}

// direct returns the address of the direct path WireGuard has with the peer:
// where its messages last were answered, as long as it sends there. An
// address that is only being tried, or guessed for a peer nothing was heard
// from, is none.
func (pp *pathPeer) direct() (netip.AddrPort, bool) {
	if !pp.good.IsValid() || pp.goodRelay || pp.endpoint != pp.good || IsVirtual(pp.good) {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(pp.good.Addr().Unmap(), pp.good.Port()), true
}

// Direct returns the address of the direct path WireGuard has with peer, if
// it has one, as of the last Evaluate. It takes no lock.
func (p *Paths) Direct(peer Key) (netip.AddrPort, bool) {
	d := p.direct.Load()
	if d == nil {
		return netip.AddrPort{}, false
	}
	a, ok := d.at[peer]
	return a, ok
}

// directPeer returns the peer whose direct path (Direct) is at addr, if that
// is one peer. It takes no lock: it is asked per datagram of a flood.
func (p *Paths) directPeer(addr netip.AddrPort) (Key, bool) {
	d := p.direct.Load()
	if d == nil {
		return Key{}, false
	}
	k, ok := d.of[addr]
	return k, ok
}

// SetPeers updates candidates (direct addresses, best first) per peer.
// Once SetLocal has said where this node is, the candidates are put in
// order of use before any are left out (see arrange).
func (p *Paths) SetPeers(cands map[Key][]netip.AddrPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k := range p.peers {
		if _, ok := cands[k]; !ok {
			delete(p.peers, k)
			p.gen++
		}
	}
	p.noteDirectLocked()
	for k, c := range cands {
		pp, ok := p.peers[k]
		if !ok {
			pp = &pathPeer{mode: ModeDirect}
			p.peers[k] = pp
			p.gen++
		}
		pp.raw = dedupe(c)
		p.arrangeLocked(pp)
		p.orderLocked(k, pp, time.Now())
	}
	p.noteHoldsLocked(time.Now())
	p.tmu.Lock()
	for k := range p.macs {
		if _, ok := cands[k]; !ok {
			delete(p.macs, k)
		}
	}
	for k := range cands {
		if _, ok := p.macs[k]; !ok {
			m := wireguard.NewMAC1Key(wireguard.PublicKey(k))
			p.macs[k] = &m
		}
	}
	p.tmu.Unlock()
}

// peerAddr is a peer and one of its addresses.
type peerAddr struct {
	k Key
	a netip.AddrPort
}

// SetLocal tells Paths where this node is (see Local); peers' candidates
// are put in order again.
func (p *Paths) SetLocal(l Local) {
	l.Public, l.Subnets = slices.Clone(l.Public), slices.Clone(l.Subnets)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.local = &l
	for _, pp := range p.peers {
		p.arrangeLocked(pp)
	}
}

// SetNotify sets what is called when a punch probe's answer gives Evaluate
// an endpoint to move: the caller has it look then, not at its next look,
// which may be half a minute away on a node that only answered a call. f
// must not block and must not call back into p.
func (p *Paths) SetNotify(f func()) {
	p.mu.Lock()
	p.notify = f
	p.mu.Unlock()
}

// SetPeerInfo sets what is known about peers (see PeerInfo); a peer not in
// info gets the zero value.
func (p *Paths) SetPeerInfo(info map[Key]PeerInfo) {
	c := make(map[Key]PeerInfo, len(info))
	for k, v := range info {
		c[k] = v
	}
	p.mu.Lock()
	p.info = c
	p.mu.Unlock()
}

// peerInfo returns what SetPeerInfo said about peer.
func (p *Paths) peerInfo(peer Key) PeerInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.info[peer]
}

// Kick starts the search for direct paths to relayed peers over: the next
// round of punch probes goes out at once, the next packets are copied to a
// direct candidate (or, without a Sock, the next idle moment tries one),
// and the waits in between begin again at their shortest. For changes no
// map shows: another network, a wake from sleep.
func (p *Paths) Kick() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pp := range p.peers {
		pp.searchAgain()
	}
}

func (pp *pathPeer) searchAgain() {
	pp.probeAt, pp.probeStep, pp.retryAt, pp.retryStep = time.Time{}, 0, time.Time{}, 0
	pp.copyAt, pp.copyStep, pp.copyUntil = time.Time{}, 0, time.Time{}
}

// arrangeLocked works out pp's walk and probe lists from its candidates.
// A change starts the search for a direct path over.
func (p *Paths) arrangeLocked(pp *pathPeer) {
	c := pp.raw
	if p.local != nil {
		c = p.local.arrange(c)
	}
	c, all := pp.ordered(c)
	walk, probe := cut(c, maxDirectTries), all[:min(len(all), maxProbeCands)]
	if slices.Equal(pp.cands, walk) && slices.Equal(pp.probe, probe) {
		return
	}
	pp.cands, pp.probe = walk, slices.Clone(probe)
	if pp.idx >= len(walk) {
		pp.idx = 0
	}
	// The address that last answered is only where the next attempt starts
	// while the map still lists it (the relay endpoint is no address of
	// the peer's, and stays).
	if pp.good.IsValid() && !pp.goodRelay && !slices.Contains(pp.raw, pp.good) {
		pp.good = netip.AddrPort{}
	}
	pp.trial = false
	pp.searchAgain()
}

// dedupe drops repeats, and the virtual addresses that stand for a peer
// through a relay: a candidate a peer reported is never one of them.
func dedupe(c []netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range c {
		if a.IsValid() && !IsVirtual(a) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// private reports whether a is an address that only means something on the
// network it is on.
func private(a netip.Addr) bool { return a.IsPrivate() || cgnat.Contains(a) }

// arrange puts a peer's candidates in the order they are worth trying from
// this node, and leaves out those that can't work from here:
//
//   - A private address only reaches the peer if it is on a subnet of this
//     node, or the peer is behind the same NAT (one of its candidates is
//     an address others see this node at). Then it comes first: a public
//     address of a peer behind the same NAT needs the router to hairpin.
//     On a subnet of this node but with another public address, it is more
//     likely someone else's network with the same numbers: tried last.
//   - Of those that come first, one on a point-to-point subnet of this
//     node (pointToPoint: a cable between two machines) comes before one
//     on a shared subnet, whatever order the peer listed them in: the peer
//     lists the address of its default route first, which is the LAN's,
//     and the cable laid between the two was never used.
//   - Public addresses (the peer's own, mappings, what others observed)
//     stay in the map's order.
//   - IPv6 only if this node has a global IPv6 address.
//
// The walk used to take the first four as listed: for a dual-stack peer
// behind NAT those were its private and IPv6 addresses, and its public
// mapping, the one that works from elsewhere, was never tried.
func (l *Local) arrange(c []netip.AddrPort) []netip.AddrPort {
	hasV6 := slices.ContainsFunc(l.Subnets, func(s netip.Prefix) bool {
		a := s.Addr()
		return a.Is6() && !a.Is4In6() && a.IsGlobalUnicast() && !private(a)
	})
	sameNAT := slices.ContainsFunc(c, func(a netip.AddrPort) bool { return slices.Contains(l.Public, a.Addr().Unmap()) })
	onSubnet := func(a netip.Addr) bool {
		return slices.ContainsFunc(l.Subnets, func(s netip.Prefix) bool { return s.Contains(a) })
	}
	// first, the public ones, last.
	var first, pub, last []netip.AddrPort
	for _, ap := range c {
		a := ap.Addr().Unmap()
		switch {
		case a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast():
			// never an address to reach a peer at from elsewhere
		case !private(a):
			if a.Is4() || hasV6 || onSubnet(a) {
				pub = append(pub, ap)
			}
		case onSubnet(a) && (sameNAT || len(l.Public) == 0):
			first = append(first, ap)
		case onSubnet(a):
			last = append(last, ap)
		case sameNAT:
			first = append(first, ap) // behind the same NAT on another subnet: after those on ours
		}
	}
	near := func(ap netip.AddrPort) int {
		a := ap.Addr().Unmap()
		return b2i(onSubnet(a)) + b2i(slices.ContainsFunc(l.Subnets, func(s netip.Prefix) bool { return PointToPoint(s) && s.Contains(a) }))
	}
	slices.SortStableFunc(first, func(x, y netip.AddrPort) int { return near(y) - near(x) })
	return slices.Concat(first, pub, last)
}

// PointToPoint reports whether a subnet has room for two hosts and no more
// (an IPv4 /30 or /31, an IPv6 /126 or /127): a link between this node and
// one other machine. A peer that answers at an address on it is that
// machine, or is behind it, and nothing is shared on the way.
func PointToPoint(s netip.Prefix) bool {
	return s.IsValid() && s.Addr().BitLen()-s.Bits() <= 2 && s.Addr().BitLen()-s.Bits() >= 1
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// cut keeps the first n of c. If that leaves a whole address family out,
// the last place goes to the best of that family: a peer with several IPv6
// addresses must not lose its one IPv4 mapping that way.
func cut(c []netip.AddrPort, n int) []netip.AddrPort {
	if len(c) <= n {
		return slices.Clone(c)
	}
	out := slices.Clone(c[:n])
	v4 := func(a netip.AddrPort) bool { return a.Addr().Unmap().Is4() }
	for _, fam := range []bool{true, false} {
		is := func(a netip.AddrPort) bool { return v4(a) == fam }
		if !slices.ContainsFunc(out, is) {
			if i := slices.IndexFunc(c[n:], is); i >= 0 {
				out[n-1] = c[n+i]
			}
		}
	}
	return out
}

// Initial is the endpoint a peer gets when first configured.
func (p *Paths) Initial(peer Key) netip.AddrPort {
	p.mu.Lock()
	pp := p.peers[peer]
	var ep netip.AddrPort
	if pp != nil {
		ep = pp.endpoint
		if !ep.IsValid() && len(pp.cands) > 0 {
			ep = pp.cands[0]
		}
	}
	p.mu.Unlock()
	if pp == nil || ep.IsValid() {
		return ep
	}
	return p.relayEndpoint(peer)
}

// AnsweredByRelay is told that a key exchange with peer was finished through a
// relay: its first message went to the peer's own addresses too, or to one of
// them (client/pq), and none answered sooner. If WireGuard has no session with the peer
// either, its handshake begins at the relay as well, and ep is the endpoint to
// give the datapath before it does; ok is false if there is nothing to change.
// The handshake used to go to every direct candidate in turn all the same, 5 s
// each, and to the relay last. The search for a direct path begins at once
// (Rounds), as for any peer on a relay.
//
// Not on a node without a Sock, which has no probes and no copies to search
// with (see start).
func (p *Paths) AnsweredByRelay(peer Key, now time.Time) (ep netip.AddrPort, ok bool) {
	relayEP := p.relayEndpoint(peer)
	p.mu.Lock()
	defer p.mu.Unlock()
	pp := p.peers[peer]
	if pp == nil || !p.punches || pp.endpoint == relayEP || len(p.rel.Usable(peer)) == 0 {
		return ep, false
	}
	if !pp.lastRx.IsZero() && wireguard.Elapsed(now, pp.lastRx) < wireguard.RejectAfterTime {
		return ep, false
	}
	pp.endpoint, pp.mode, pp.since = relayEP, ModeRelay, now
	pp.good, pp.goodRelay = relayEP, true
	pp.streakAt, pp.streakN, pp.plan, pp.trial = time.Time{}, 0, nil, false
	p.noteDirectLocked()
	return relayEP, true
}

// Evaluate looks at each peer's state in the datapath and returns the
// endpoint changes to apply. Without traffic counters (a daemon from
// before v0.5.8) it goes by the handshake's age: walk the direct
// candidates, fall back to the best relay, and go back to direct when a
// punch is confirmed or the relay doesn't help. With them it goes by
// traffic (see byTraffic).
func (p *Paths) Evaluate(stats map[Key]PeerStats, now time.Time) map[Key]netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.traffic {
		for _, st := range stats {
			if st.traffic() {
				p.traffic = true
				break
			}
		}
	}
	defer p.noteDirectLocked()
	defer p.noteHoldsLocked(now)
	p.pruneSent(now)
	p.pruneHeldLocked(now)
	// Addresses more than one peer is at (or is being sent to at): sends
	// there are counted per peer (see noteSent).
	at := map[netip.AddrPort]Key{}
	shared := map[netip.AddrPort]bool{}
	for k, pp := range p.peers {
		for _, a := range [2]netip.AddrPort{pp.endpoint, stats[k].Endpoint} {
			if !a.IsValid() || IsVirtual(a) {
				continue
			}
			if o, ok := at[a]; ok && o != k {
				shared[a] = true
			}
			at[a] = k
		}
	}
	p.shared = shared
	changes := map[Key]netip.AddrPort{}
	set := func(k Key, pp *pathPeer, ep netip.AddrPort, m Mode) {
		pp.mode, pp.since = m, now
		pp.streakAt, pp.streakN = time.Time{}, 0
		if ep.IsValid() && ep != pp.endpoint {
			pp.endpoint = ep
			changes[k] = ep
		}
	}
	for k, pp := range p.peers {
		st := stats[k]
		if pp.since.IsZero() {
			pp.since = now
		}
		relayEP := p.relayEndpoint(k)
		onRelay := st.Endpoint == relayEP || IsVirtual(st.Endpoint)
		if pp.mode == ModeRelay || onRelay {
			p.passOver(k, pp, st, now)
		}
		if p.traffic {
			p.byTraffic(k, pp, st, relayEP, now, set)
			continue
		}
		live := !st.LastHandshake.IsZero() && now.Sub(st.LastHandshake) < handshakeLive
		switch {
		case live && onRelay && pp.punched.IsValid():
			// A punch got through while relayed: go direct; WireGuard keeps
			// its session and the peer roams to us when it sees our packets.
			set(k, pp, pp.punched, ModePunched)
			pp.good, pp.goodRelay = pp.punched, false
			pp.punched, pp.rank = netip.AddrPort{}, pp.punchedRank
		case live && onRelay:
			pp.mode = ModeRelay
		case live:
			if pp.mode != ModePunched {
				pp.mode = ModeDirect
			}
			pp.endpoint, pp.copyStep = st.Endpoint, 0
		case pp.mode == ModeDirect || pp.mode == ModePunched:
			if now.Sub(pp.since) < tryDirectFor {
				break
			}
			if pp.idx+1 < len(pp.cands) {
				pp.idx++
				set(k, pp, pp.cands[pp.idx], ModeDirect)
				break
			}
			pp.idx = 0
			pp.why = "no handshake on any direct address"
			if len(p.rel.Usable(k)) > 0 {
				set(k, pp, relayEP, ModeRelay)
			} else if len(pp.cands) > 0 {
				set(k, pp, pp.cands[0], ModeDirect) // nothing to relay through: keep trying direct
			}
		case pp.mode == ModeRelay:
			if now.Sub(pp.since) < tryRelayFor {
				break
			}
			// The relay didn't produce a handshake either (peer offline,
			// not registered there, or the relay drops what it is given):
			// try direct again, then relays again. Whether the relay is at
			// fault is passOver's to say, from what went through it.
			if len(pp.cands) > 0 {
				pp.idx = 0
				set(k, pp, pp.cands[0], ModeDirect)
			} else {
				pp.since = now
			}
		}
	}
	return changes
}

// passOver watches what goes to a peer through its relay and what comes
// back, whatever the handshakes say. A round is tryRelayFor of frames going
// out with nothing authenticated arriving from the peer and no answer about
// it from the relay; after passOverAfter rounds in a row the relay is
// passed over for that peer, if another can take it. A handshake that was
// merely late used to do that after one round, for up to an hour, and a
// relay of lower priority then carried the peer although nothing was
// wrong. A peer that is offline doesn't come here at all: the relay says
// so (NotRegistered), which is an answer.
//
// What the relay delivers counts once the datapath has authenticated it:
// a relay that dropped a peer's frames used to keep itself chosen by
// delivering one frame of junk "from" the peer per round (R10-05).
//
// A relay that said it can't reach the peer, while the peer is heard by another
// way, is passed over as well: each time it is asked again, the frames on
// their way to it are lost.
func (p *Paths) passOver(k Key, pp *pathPeer, st PeerStats, now time.Time) {
	if pp.relay == "" {
		return
	}
	sent, _, said := p.rel.via(pp.relay, k)
	var heard time.Time
	for _, t := range []time.Time{st.LastHandshake, st.LastRx, pp.lastRx} {
		if t.After(heard) && !t.After(now) {
			heard = t
		}
	}
	if pp.counted && st.RxBytes > pp.rxBytes && st.LastRx.IsZero() {
		heard = now // a counter that grew since the last look: just now
	}
	for _, name := range p.rel.otherway(k, heard, now) {
		if !now.Before(pp.avoid[name].until) {
			p.passOverFor(k, pp, name, awayFor, true, now)
		}
	}
	if said.After(heard) {
		heard = said
	}
	// Rounds in a row start over when the relay delivers (anything heard
	// since the round began, or since the last one ended), and when the
	// sending stopped for a while.
	since := pp.roundAt
	if since.IsZero() {
		since = pp.roundEnd
	}
	if !since.IsZero() && (heard.After(since) || (pp.roundAt.IsZero() && now.Sub(pp.roundEnd) > 2*tryRelayFor)) {
		pp.roundAt, pp.fails = time.Time{}, 0
	}
	over := !pp.roundAt.IsZero() && now.Sub(pp.roundAt) >= tryRelayFor
	// A round that is over counts if frames went out through most of it (a
	// handshake being retried, a connection being opened): a lone packet
	// or a short burst is no sign of a relay that swallows.
	busy := over && pp.roundSent.Sub(pp.roundAt) >= tryRelayFor/2
	if over {
		pp.roundAt, pp.roundEnd = time.Time{}, now
		if !busy {
			pp.fails = 0
		}
	}
	if now.Sub(sent) < 2*time.Second && sent.After(heard) {
		if pp.roundAt.IsZero() {
			pp.roundAt = now // frames are going out: a round begins
		}
		pp.roundSent = now
	}
	if !busy {
		return
	}
	if pp.fails++; pp.fails < passOverAfter {
		return
	}
	pp.fails = 0
	p.passOverFor(k, pp, pp.relay, relayAvoidFor, false, now)
}

// passOverFor passes the named relay over for peer k: for first, or twice as
// long as the last time, up to maxRelayAvoid. said: for its own word that it
// can't reach the peer.
func (p *Paths) passOverFor(k Key, pp *pathPeer, relay string, first time.Duration, said bool, now time.Time) {
	mk := pp.avoid[relay]
	if now.Sub(mk.until) > maxRelayAvoid {
		mk.hold = 0
	}
	mk.hold = min(max(2*mk.hold, first), maxRelayAvoid)
	mk.until, mk.said = now.Add(mk.hold), said
	if pp.avoid == nil {
		pp.avoid = map[string]relayMark{}
	}
	pp.avoid[relay] = mk
	// Once every relay had its turn, the peer is probably the one not
	// answering, which says nothing about any of them.
	if pp.pick(p.rel.Usable(k), now) == "" {
		clear(pp.avoid)
	}
}

// byTraffic is Evaluate for one peer when the datapath reports traffic.
//
// Nothing sent: the peer is idle and its endpoint rests where the next
// attempt should start, the endpoint that last answered, else the best
// candidate. An idle peer's endpoint used to be walked through the
// candidates and the relay around the clock, and was the relay most of the
// time, so that is where sessions began.
//
// Sends that are answered: the path works; the datapath's endpoint (it
// roams to wherever the peer's packets come from) is remembered as good.
//
// Sends that go unanswered: an attempt. Each endpoint of a plan gets its
// tries: where the datapath is sending, the endpoint that last answered,
// the relay at once if a session was running (it is the path most likely
// to work; direct ones are found again from there), the direct
// candidates, the relay.
func (p *Paths) byTraffic(k Key, pp *pathPeer, st PeerStats, relayEP netip.AddrPort, now time.Time, set func(Key, *pathPeer, netip.AddrPort, Mode)) {
	isRelay := func(ep netip.AddrPort) bool { return ep == relayEP || IsVirtual(ep) }
	modeOf := func(ep netip.AddrPort) Mode {
		if isRelay(ep) {
			return ModeRelay
		}
		return ModeDirect
	}
	if st.Endpoint.IsValid() && st.Endpoint != pp.endpoint {
		// The datapath isn't where it was last told to be: the first look
		// at this peer, or it roamed (it follows a handshake the peer
		// begins). That is where sends go now.
		pp.roamed(isRelay(st.Endpoint), now)
		pp.endpoint, pp.mode, pp.since = st.Endpoint, modeOf(st.Endpoint), now
		if r := pp.routeIfOrdered(st.Endpoint); r != nil {
			// The peer was just heard there: what it missed before says
			// nothing now, and would have this node leave it at every look.
			r.asked, r.missed, r.heard = time.Time{}, 0, now
		}
		pp.streakAt, pp.streakN, pp.plan, pp.trial = time.Time{}, 0, nil, false
	}
	sent, answered := p.evidence(k, pp, st, relayEP, now)
	if pp.pinned(now, func(a netip.AddrPort) {
		set(k, pp, a, modeOf(a))
		pp.plan, pp.trial = nil, false
	}) {
		return
	}
	if answered {
		// (Where the relay endpoint is a loopback socket of this process,
		// the kernel datapath, another loopback endpoint is one an earlier
		// process left in the kernel: nothing to go back to.)
		switch {
		case !st.Endpoint.IsValid():
		case isRelay(st.Endpoint):
			pp.good, pp.goodRelay = st.Endpoint, true
		case !(st.Endpoint.Addr().IsLoopback() && relayEP.Addr().IsLoopback()):
			pp.good, pp.goodRelay = st.Endpoint, false
			pp.why, pp.retryStep, pp.copyStep = "", 0, 0
		}
		pp.streakAt, pp.streakN, pp.plan, pp.trial = time.Time{}, 0, nil, false
	}
	if pp.punched.IsValid() && (pp.mode == ModeRelay || pp.mode == ModePunched || isRelay(st.Endpoint)) {
		// A punch got through while relayed: go direct; WireGuard keeps its
		// session and the peer roams to us when it sees our packets. (Or a
		// better address answered a moment after the first: see confirmed.)
		//
		// The probe's answer came from that address: it is the endpoint
		// that last answered, where an idle peer's endpoint rests. It used
		// to stay the relay until a packet of the session was answered
		// directly, so a punch confirmed while nothing was being said was
		// undone at the next look, and a peer with little to say stayed on
		// its relay through every round of probes.
		set(k, pp, pp.punched, ModePunched)
		pp.good, pp.goodRelay = pp.punched, false
		pp.why, pp.retryStep, pp.copyStep = "", 0, 0
		pp.punched, pp.rank, pp.plan, pp.trial = netip.AddrPort{}, pp.punchedRank, nil, false
		return
	}
	pp.punched = netip.AddrPort{} // confirmed for a path that is no longer the peer's
	if p.byOrder(pp, now, func(a netip.AddrPort) {
		set(k, pp, a, ModeDirect)
		pp.good, pp.goodRelay = a, false // it answered a probe just now
		pp.away.Store(nil)
		pp.doubtAt = time.Time{}
		pp.why, pp.retryStep, pp.copyStep, pp.plan, pp.trial = "", 0, 0, nil, false
	}) {
		return
	}
	if pp.lastTx.IsZero() || now.Sub(pp.lastTx) > idleAfter {
		pp.streakAt, pp.streakN, pp.plan = time.Time{}, 0, nil
		ep, trial := p.start(k, pp, relayEP, now)
		if ep.IsValid() && ep != pp.endpoint {
			set(k, pp, ep, modeOf(ep))
			pp.trial = trial
		}
		return
	}
	if sent && !answered {
		// A send that follows the last one closely continues the streak of
		// unanswered ones; after a pause it starts one.
		if pp.streakAt.IsZero() || pp.lastTx.Sub(pp.prevTx) > trickle {
			pp.streakAt, pp.streakN = pp.lastTx, 0
		}
		pp.streakN++
	}
	if pp.streakAt.IsZero() {
		return
	}
	session := !st.LastHandshake.IsZero() && now.Sub(st.LastHandshake) < wireguard.RejectAfterTime
	proven := pp.good.IsValid() && pp.endpoint == pp.good
	var done bool
	switch {
	case pp.trial || !session:
		// Handshake messages, or a try that may fail fast: each send gets
		// answerWait, and the datapath sends the next 5 s after the last.
		tries := triesDirect
		switch {
		case pp.trial:
		case isRelay(pp.endpoint):
			tries = triesRelay
		case proven:
			tries = triesProven
		}
		done = pp.streakN >= tries && now.Sub(pp.streakAt) >= answerWait+time.Duration(tries-1)*wireguard.RekeyTimeout
	case proven:
		done = now.Sub(pp.streakAt) >= quietProven && now.Sub(pp.lastTx) <= trickle
	default:
		done = now.Sub(pp.streakAt) >= quietOther && now.Sub(pp.lastTx) <= trickle
	}
	if !done {
		return
	}
	// This endpoint had its tries: the next one of the plan.
	if pp.plan == nil {
		pp.plan, pp.pos = p.planFor(k, pp, relayEP, session), 0
	}
	if pp.trial {
		pp.trial = false
		pp.why = "no answer on a direct address"
	}
	for range len(pp.plan) {
		pp.pos = (pp.pos + 1) % len(pp.plan)
		if pp.pos == 0 {
			pp.why = "no answer on any path"
		}
		next := pp.plan[pp.pos]
		if isRelay(next) && len(p.rel.Usable(k)) == 0 {
			continue // no relay can take it just now
		}
		if next == pp.endpoint {
			break // the only endpoint there is
		}
		if isRelay(next) && pp.why == "" {
			pp.why = "no answer on any direct address"
		}
		pp.leave(now)
		set(k, pp, next, modeOf(next))
		return
	}
	pp.streakAt, pp.streakN = time.Time{}, 0 // nowhere else to go: its tries start over
}

// evidence takes what the datapath, the socket and the relay manager know
// about sends to the peer and answers from it, and reports whether there
// is a new send, a new answer, since the last look.
func (p *Paths) evidence(k Key, pp *pathPeer, st PeerStats, relayEP netip.AddrPort, now time.Time) (sent, answered bool) {
	rx, tx := pp.lastRx, pp.lastTx
	// A completed handshake is an answer; so is any authenticated message.
	// Where the datapath gives no times, a counter that grew since the
	// last look stands for "just now".
	if st.LastHandshake.After(rx) {
		rx = st.LastHandshake
	}
	if st.LastRx.After(rx) {
		rx = st.LastRx
	}
	if pp.counted && st.RxBytes > pp.rxBytes && st.LastRx.IsZero() && now.After(rx) {
		rx = now
	}
	if st.LastTx.After(tx) {
		tx = st.LastTx
	}
	if pp.counted && st.TxBytes > pp.txBytes && st.LastTx.IsZero() && now.After(tx) {
		tx = now
	}
	// The userspace datapath counts no handshake messages, and a daemon may
	// not pass on when it last sent: what the socket saw go to the endpoint,
	// and what went through the relay, are sends too. An address another
	// peer is at too counts only the initiations made for this one: the
	// other's handshakes there used to count against an idle peer and move
	// it off a path that worked (R10-06).
	if t := p.sentTo(k, pp.endpoint, p.shared[pp.endpoint]); t.After(tx) {
		tx = t
	}
	if (pp.endpoint == relayEP || IsVirtual(pp.endpoint)) && pp.wgAsk.After(tx) {
		tx = pp.wgAsk
	}
	pp.rxBytes, pp.txBytes, pp.counted = st.RxBytes, st.TxBytes, true
	sent, answered = tx.After(pp.lastTx), rx.After(pp.lastRx)
	if sent {
		pp.prevTx = pp.lastTx
	}
	pp.lastRx, pp.lastTx = rx, tx
	return sent, answered
}

// start is where an idle peer's endpoint rests, for its next attempt to
// begin there: the endpoint that last answered, else the best candidate,
// else the relay.
//
// On a node without a Sock (kernel WireGuard owns the socket: no punch
// probes, no copies to a direct candidate), nothing would ever take a peer
// off a relay it last answered through. There the endpoint of such a peer
// rests on its best direct candidate now and then instead (trial), with
// the waits of probeSteps in between, if UDP gets out of this network at
// all: the next packets try the direct path, and go back to the relay
// within answerWait if nothing answers.
func (p *Paths) start(k Key, pp *pathPeer, relayEP netip.AddrPort, now time.Time) (ep netip.AddrPort, trial bool) {
	relayed := pp.good.IsValid() && pp.goodRelay
	switch {
	case pp.good.IsValid() && !relayed:
		return pp.good, false
	case relayed && len(p.rel.Usable(k)) > 0:
		if pp.trial && pp.endpoint.IsValid() && pp.endpoint != relayEP {
			return pp.endpoint, true // a try that waits for traffic
		}
		if len(pp.cands) > 0 && !p.punches && !now.Before(pp.retryAt) && p.rel.udpWorks() {
			pp.retryAt = now.Add(probeSteps[min(pp.retryStep, len(probeSteps)-1)])
			pp.retryStep++
			return pp.cands[0], true
		}
		return relayEP, false
	case len(pp.cands) > 0:
		return pp.cands[0], false
	}
	return relayEP, false
}

// Trying reports whether some peer's endpoint is a direct address on trial
// (see start): its working path is a relay, and it rests on a direct
// candidate until its next packets show whether that one answers. A caller
// that calls Evaluate less often while nothing is going on must not while
// this is so: packets sent there and not answered go back to the relay
// within answerWait only if Evaluate is there to see them go out.
func (p *Paths) Trying() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pp := range p.peers {
		if pp.trial {
			return true
		}
	}
	return false
}

// planFor lists the endpoints of an attempt that just had its first
// endpoint fail, in the order they get their tries; it starts with that
// endpoint, and the attempt goes round until something answers or the
// datapath stops sending.
func (p *Paths) planFor(k Key, pp *pathPeer, relayEP netip.AddrPort, session bool) []netip.AddrPort {
	var plan []netip.AddrPort
	add := func(ep netip.AddrPort) {
		if ep.IsValid() && !slices.Contains(plan, ep) {
			plan = append(plan, ep)
		}
	}
	add(pp.endpoint)
	add(pp.good)
	if session {
		add(relayEP)
	}
	for _, c := range pp.cands {
		add(c)
	}
	add(relayEP)
	return plan
}

// noteSent records that the socket sent datagram b to a direct address
// (the userspace datapath's every packet passes here). A handshake
// initiation is also recorded for the peer it is made for, which costs a
// MAC per peer until it is found; there is one every few seconds per peer
// at most.
func (p *Paths) noteSent(to netip.AddrPort, b []byte, now time.Time) {
	p.tmu.Lock()
	defer p.tmu.Unlock()
	if t, ok := p.dtx[to]; !ok || now.Sub(t) > 250*time.Millisecond {
		p.dtx[to] = now
	}
	if len(b) != wireguard.MessageInitiationSize || b[0] != wireguard.MessageInitiationType {
		return
	}
	for k, m := range p.macs {
		if m.Initiates(b) {
			p.dinit[peerAddr{k, to}] = now
			return
		}
	}
}

// sentTo returns when the socket last sent to ep, for peer k; shared: ep is
// another peer's address too, and only initiations made for k count.
func (p *Paths) sentTo(k Key, ep netip.AddrPort, shared bool) time.Time {
	p.tmu.Lock()
	defer p.tmu.Unlock()
	if shared {
		return p.dinit[peerAddr{k, ep}]
	}
	return p.dtx[ep]
}

func (p *Paths) pruneSent(now time.Time) {
	p.tmu.Lock()
	for a, t := range p.dtx {
		if d := now.Sub(t); d > time.Minute || d < -time.Minute {
			delete(p.dtx, a)
		}
	}
	for a, t := range p.dinit {
		if d := now.Sub(t); d > time.Minute || d < -time.Minute {
			delete(p.dinit, a)
		}
	}
	p.tmu.Unlock()
}

// RelayFor returns the relay to send through for peer: the best usable one
// not passed over for it (see passOver), or the best usable when all are.
func (p *Paths) RelayFor(peer Key) (string, bool) {
	name, _, ok := p.relayFor(peer, false, time.Now())
	return name, ok
}

// copyFor is how long a relayed peer's datagrams also go to a direct
// candidate when it is tried directly (see relayFor): long enough for the
// peer's answer to come back and for what it had sent through the relay
// before to arrive.
const copyFor = time.Second

// relayFor is RelayFor; wg says the frame is a WireGuard datagram, which
// counts as a send for path selection (a PQ exchange message doesn't: it
// goes to every address a peer has).
//
// For a WireGuard datagram on a node with a Sock, also may name a direct
// candidate to send a copy to. That is how a relayed peer gets tried
// directly without a packet lost for it: its datagrams go both ways for
// copyFor, at first with each candidate (maxDirectTries at most) in turn,
// then with one now and then (the waits of probeSteps). If the direct copy
// arrives first, the peer's WireGuard takes it (the relayed one is then a
// replay), roams to where it came from and answers there; this node's
// WireGuard roams when that answer arrives, and from then on writes to the
// direct address. If no copy arrives, nothing happened. Every datagram of
// that second is copied, not a few: one that went through the relay alone
// would take the peer back there before its answer got here. Punch probes
// can't do this for a peer whose datapath owns its socket (kernel
// WireGuard), which otherwise stays on the relay for good.
//
// It runs for every relayed datagram, and allocates nothing.
func (p *Paths) relayFor(peer Key, wg bool, now time.Time) (name string, also netip.AddrPort, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pp := p.peers[peer]
	var avoid map[string]relayMark
	if pp != nil {
		avoid = pp.avoid
	}
	if name, ok = p.rel.choose(peer, avoid, now); !ok {
		return "", also, false
	}
	if pp != nil {
		if name != pp.relay {
			pp.roundAt, pp.roundEnd, pp.fails = time.Time{}, time.Time{}, 0 // rounds are one relay's
			if pp.relay != "" && pp.mode == ModeRelay && (pp.movedAt.IsZero() || now.Sub(pp.movedAt) > roundsGap()) {
				// A move to another relay is a change on the path (a
				// relay or the peer went away): punching starts over.
				// Not more than once a longest wait, so relays that
				// trade places don't keep the rounds at the first.
				pp.roundsAgain(now)
				pp.movedAt = now
			}
		}
		pp.relay, pp.lastAsk = name, now
		if wg {
			pp.wgAsk = now
		}
		switch {
		case !wg || !p.punches || len(pp.cands) == 0:
		case now.Before(pp.copyUntil):
			also = pp.copyTo
		case !now.Before(pp.copyAt) && p.rel.udpWorks():
			// A try: each takes the next candidate in turn.
			pp.copyTo = pp.cands[pp.copyN%len(pp.cands)]
			pp.copyN++
			pp.copyUntil = now.Add(copyFor)
			// The first tries follow each other until every candidate had
			// one: a peer whose exchange a relay answered begins there
			// (AnsweredByRelay), and the address that works may be its last.
			wait := copyFor
			if n := pp.copyStep - (len(pp.cands) - 1); n >= 0 {
				wait = probeSteps[min(n, len(probeSteps)-1)]
			}
			pp.copyAt = now.Add(wait)
			pp.copyStep++
			also = pp.copyTo
		}
	}
	return name, also, true
}

// Has reports whether peer is a current peer (in the last SetPeers). Relay
// deliveries and punch probes from other keys are dropped.
func (p *Paths) Has(peer Key) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.peers[peer]
	return ok
}

// keys returns the current peers and a number that changes when they do.
func (p *Paths) keys() ([]Key, uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Key, 0, len(p.peers))
	for k := range p.peers {
		out = append(out, k)
	}
	return out, p.gen
}

// DeliverFrom is the source address a datagram relayed from peer is given
// in the userspace datapath: normally its virtual address, but its punched
// address once we moved it there. WireGuard roams to the source of every
// authenticated packet, and the peer keeps sending through the relay until
// our direct packets reach it; if those relayed packets came from the
// virtual address, WireGuard would roam back to the relay before any reply
// went out directly, and the switch would never stick. Only for punchHold
// after the switch: once the peer has moved too, nothing comes through the
// relay, and if the direct path breaks, roaming back to the relay heals it.
func (p *Paths) DeliverFrom(peer Key) netip.AddrPort {
	now := time.Now()
	p.mu.Lock()
	pp := p.peers[peer]
	var ep netip.AddrPort
	if pp != nil && pp.mode == ModePunched && now.Sub(pp.since) < punchHold && pp.endpoint.IsValid() && !IsVirtual(pp.endpoint) {
		ep = pp.endpoint
		p.holdLocked(peer, ep, now)
	}
	p.mu.Unlock()
	if ep.IsValid() {
		return ep
	}
	return p.Virtual(peer, VirtualWGPort)
}

// heldAddr is a direct address that relayed datagrams of a peer were given
// as their source.
type heldAddr struct {
	peer  Key
	until time.Time
}

// holdLocked notes that a relayed datagram of peer is given addr as its
// source now. p.mu is held.
func (p *Paths) holdLocked(peer Key, addr netip.AddrPort, now time.Time) {
	until := now.Add(punchHold)
	// (This runs per relayed datagram: written when it says something new.)
	if h, ok := p.held[addr]; ok && h.peer == peer && until.Sub(h.until) < time.Second {
		return
	}
	if p.held == nil {
		p.held = map[netip.AddrPort]heldAddr{}
	}
	p.pruneHeldLocked(now)
	p.held[addr] = heldAddr{peer, until}
	if ns := until.UnixNano(); ns > p.heldUntil.Load() {
		p.heldUntil.Store(ns)
	}
}

// pruneHeldLocked drops the holds that are over; with none left, PunchHeld
// needn't look at the clock either. p.mu is held.
func (p *Paths) pruneHeldLocked(now time.Time) {
	for a, h := range p.held {
		if !now.Before(h.until) {
			delete(p.held, a)
		}
	}
	if len(p.held) == 0 {
		p.heldUntil.Store(0)
	}
}

// PunchHeld returns the peer that a direct address is held for: one that
// relayed datagrams of that peer were given as their source (DeliverFrom),
// until punchHold after the last of them.
//
// A datagram from a peer's virtual address came through a relay, which
// names its sender, and whoever takes datagrams by their source (the
// WireGuard device) takes one from a virtual address for the peer it
// stands for only (PeerOf): a relay must not be able to move one peer's
// endpoint to another's address by delivering the first one's packets
// under the second one's name. A datagram relabelled by DeliverFrom has a
// real address for its source and came through a relay all the same, so
// that address needs the same rule while it is used so: taken for the peer
// PunchHeld names, and for no other (finding #57). The peer's own direct
// packets come from there too, so nothing of its is refused.
//
// It is called per packet: while no address is held, which is nearly
// always, it takes no lock and doesn't read the clock.
func (p *Paths) PunchHeld(addr netip.AddrPort) (Key, bool) {
	if p == nil {
		return Key{}, false
	}
	until := p.heldUntil.Load()
	if until == 0 {
		return Key{}, false
	}
	now := time.Now()
	if now.UnixNano() >= until {
		return Key{}, false
	}
	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	p.mu.Lock()
	defer p.mu.Unlock()
	h, ok := p.held[addr]
	if !ok || !now.Before(h.until) {
		return Key{}, false
	}
	// (Also when the peer has left meanwhile: what was relabelled for it may
	// still be on its way to the device, and is then nobody's.)
	return h.peer, true
}

// Confirmed records a punch-confirmed direct address for peer.
func (p *Paths) Confirmed(peer Key, addr netip.AddrPort) { p.confirmed(peer, addr, 0) }

// confirmed is Confirmed for an address with a rank (rankOf: the lower the
// better). A round's probes are answered within a moment of each other, in
// no order that means anything, and the last answer used to win: of a LAN
// address and a cable's, either. Now the best one does: a relayed peer
// moves to the first address confirmed, and to a better one if that answers
// after the move.
func (p *Paths) confirmed(peer Key, addr netip.AddrPort, rank int) {
	p.mu.Lock()
	pp := p.peers[peer]
	ok := false
	switch {
	case pp == nil:
	case pp.routes[unmapPort(addr)] != nil && time.Now().Before(pp.routes[unmapPort(addr)].barred):
		// It answers probes and carried nothing else (route.bar).
	case pp.punched.IsValid() && rank >= pp.punchedRank:
	case pp.mode == ModePunched:
		// A better address; or, after a call, the one it is on: the peer is
		// on a relay again, which this node's next look will see, and the
		// address still answers.
		ok = rank < pp.rank || (rank == pp.rank && time.Since(pp.calledAt) < calledFor)
	case pp.mode == ModeRelay || time.Since(pp.calledAt) < calledFor:
		ok = true
	}
	if ok {
		pp.punched, pp.punchedRank = addr, rank
	}
	notify := p.notify
	p.mu.Unlock()
	if ok && notify != nil {
		notify()
	}
}

// probed notes a valid punch probe from peer: it is looking for a direct
// path, so something may have changed on its side. The rounds towards it
// start over, the next one soon, but no sooner than a round after the last
// (two nodes must not answer each other's probes with probes forever).
func (p *Paths) probed(peer Key, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pp := p.peers[peer]; pp != nil && pp.mode == ModeRelay {
		pp.roundsAgain(now)
	}
}

// roundsAgain starts a relayed peer's rounds over: the waits between them go
// back to the first, and one due further off than that comes now.
func (pp *pathPeer) roundsAgain(now time.Time) {
	pp.probeStep = 0
	if pp.probeAt.After(now.Add(probeSteps[0])) {
		pp.probeAt = now
	}
}

// ProbeTargets returns the relayed peers due for a round of punch probes,
// each with the candidates to probe. Call it often (every 30 s or less):
// a peer is returned when its next round is due, at first every 30 s and
// less and less often while nothing answers (see probeSteps). Peers that
// can't answer probes (PeerInfo.NoPunch) are never returned.
//
// It is Rounds without the calls, for a caller that sends none.
func (p *Paths) ProbeTargets() map[Key][]netip.AddrPort { return p.probeTargets(time.Now()) }

func (p *Paths) probeTargets(now time.Time) map[Key][]netip.AddrPort {
	out := map[Key][]netip.AddrPort{}
	for k, r := range p.rounds(now) {
		if len(r.Probe) > 0 {
			out[k] = r.Probe
		}
	}
	return out
}

// Round is what a relayed peer is due: probes to Probe, its candidates
// (Sock.Probe), and, with Call, a punch call (Sock.Call).
type Round struct {
	Probe []netip.AddrPort
	Call  bool
}

// Rounds returns the relayed peers that are due something in the search
// for a direct path, on the schedule of ProbeTargets.
//
// A peer that takes punch calls (PeerInfo.Call) gets one with each round,
// on a node whose Sock can answer the probes that follow, once the relay
// has delivered something from it: a call goes through the relay to a peer
// that is there, and tells it this node's addresses, which are for a peer
// this node is talking to and for no other. A round that came before the
// peer was heard (the first one does: the session is only being opened
// through the relay then) leaves the call owed, and it goes as soon as the
// peer is heard, not a round later. Such a peer has its rounds even when
// the map lists no address to probe: the call is then all there is.
func (p *Paths) Rounds() map[Key]Round { return p.rounds(time.Now()) }

func (p *Paths) rounds(now time.Time) map[Key]Round {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[Key]Round{}
	for k, pp := range p.peers {
		if pp.mode != ModeRelay {
			// Its rounds, and the copies' waits, start over when it is
			// relayed again.
			pp.probeAt, pp.probeStep, pp.callOwed = time.Time{}, 0, false
			pp.copyAt, pp.copyStep = time.Time{}, 0
			continue
		}
		info := p.info[k]
		probe := pp.probe
		if info.NoPunch {
			probe = nil
		}
		calls := info.Call && p.punches
		if len(probe) == 0 && !calls {
			continue
		}
		heard := false
		if calls && pp.relay != "" {
			_, at, _ := p.rel.via(pp.relay, k)
			heard = !at.IsZero() && now.Sub(at) < handshakeLive
		}
		// A little early is on time: whoever calls does so on a timer of
		// its own.
		busy := now.Sub(pp.wgAsk) < probeBusy
		if now.Before(pp.probeAt) && !(busy && now.Sub(pp.probeLast) >= probeBusy-time.Second) {
			if pp.callOwed && heard {
				pp.callOwed = false
				pp.probeStep++ // the owed round has gone out now
				out[k] = Round{Call: true}
			}
			continue
		}
		pp.probeAt = now.Add(probeSteps[min(pp.probeStep, len(probeSteps)-1)] - time.Second)
		pp.probeLast = now
		pp.callOwed = calls && !heard
		// The waits grow only with rounds that went out: one with nothing
		// to probe and its call owed hasn't, yet.
		if len(probe) > 0 || heard {
			pp.probeStep++
			out[k] = Round{Probe: slices.Clone(probe), Call: heard}
		}
	}
	return out
}

// reflexive says whether a valid probe of peer's that came from addr is a
// reason to probe addr in turn, and with what rank. It is while the peer
// is on a relay and nothing as good was confirmed: the probe got here, so
// an answer gets back, and a probe sent there now passes whatever lets
// that answer through. For a peer behind a NAT that is an address no map
// lists (the NAT made it for this one path), and this node's only way to
// move to the path the peer is finding; a peer with nothing to send would
// otherwise move alone, and this node stay on the relay until its next
// packet came the direct way.
//
// A probe is sent only for an address better (rankOf) than what is
// confirmed, so two nodes can't answer each other's probes with probes for
// long.
func (p *Paths) reflexive(peer Key, addr netip.AddrPort) bool {
	rank := p.rankOf(peer, addr, 0)
	p.mu.Lock()
	defer p.mu.Unlock()
	pp := p.peers[peer]
	switch {
	case pp == nil:
	case pp.punched.IsValid() && (pp.punched == addr || pp.punchedRank <= rank):
	case pp.mode == ModePunched:
		return addr != pp.endpoint && rank < pp.rank
	case pp.mode == ModeRelay:
		return true
	}
	return false
}

// rankOf ranks an address that is probed as the i-th of its list, for
// choosing among those that answer (confirmed): first by this node's own
// view of it, on a point-to-point subnet of its own, on another subnet of
// its own, elsewhere; then by its place in the list. The lists come from
// different hands (the map's candidates as arrange ordered them, the
// addresses of a peer's punch call in the peer's order, the one address a
// probe came from), and this is what makes their places comparable: a path
// over this node's own cable or LAN is taken before one that leaves them,
// whoever listed it and wherever.
//
// An address in the peer's order comes before all of these, by its place there.
func (p *Paths) rankOf(peer Key, addr netip.AddrPort, i int) int {
	a := addr.Addr().Unmap()
	view := 2
	p.mu.Lock()
	if pp := p.peers[peer]; pp != nil && pp.orderOf(addr) < len(pp.order) {
		defer p.mu.Unlock()
		return pp.orderOf(addr) - MaxOrder
	}
	if p.local != nil {
		for _, s := range p.local.Subnets {
			if !s.Contains(a) {
				continue
			}
			if PointToPoint(s) {
				view = 0
				break
			}
			view = 1
		}
	}
	p.mu.Unlock()
	return view*rankStep + min(i, rankStep-1)
}

// rankStep is more than any list of probed addresses is long.
const rankStep = 16

// calledFor is how long after a peer's punch call an address it answers a
// probe at is taken as a path to move to, whatever mode the peer is in.
const calledFor = 5 * time.Second

// called notes a punch call from peer. A call comes through a relay, so
// that is where the peer is sending; this node's own view may be a look
// behind (its looks are far apart while nothing passes, and the call
// follows the peer's handshake through the relay at once). What the probes
// that follow confirm counts for calledFor, then, though the mode isn't
// ModeRelay yet. Evaluate moves the endpoint only if the datapath is in
// fact on the relay by its next look.
func (p *Paths) called(peer Key, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pp := p.peers[peer]; pp != nil {
		// A call after a longer silence than any wait between rounds is
		// the peer starting its search over (it restarted, moved or came
		// back to the relay): this node's rounds start over with it. Calls
		// within the waits are the peer's rounds going on, and must not
		// restart them, or two nodes would keep each other at the first
		// wait for as long as there is no direct path.
		if pp.mode == ModeRelay && (pp.calledAt.IsZero() || now.Sub(pp.calledAt) > roundsGap()) {
			pp.roundsAgain(now)
		}
		pp.calledAt = now
	}
}

// roundsGap is longer than any wait between one node's rounds.
func roundsGap() time.Duration { return probeSteps[len(probeSteps)-1] + time.Minute }

// PathInfo describes how a peer is reached, for status.
type PathInfo struct {
	Mode  Mode   `json:"mode"`
	Relay string `json:"relay,omitempty"`
	Why   string `json:"why,omitempty"`
}

// Info returns a peer's path for display.
func (p *Paths) Info(peer Key, st PeerStats, now time.Time) PathInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	pp := p.peers[peer]
	if pp == nil {
		return PathInfo{Mode: ModeNone}
	}
	seen := st.LastHandshake
	if pp.lastRx.After(seen) {
		seen = pp.lastRx
	}
	live := !seen.IsZero() && now.Sub(seen) < handshakeLive
	switch {
	case !live:
		why := pp.why
		if p.traffic && why == "" && pp.streakAt.IsZero() {
			why = "idle"
		}
		return PathInfo{Mode: ModeNone, Why: why}
	case IsVirtual(st.Endpoint) || st.Endpoint == p.relayEndpoint(peer):
		return PathInfo{Mode: ModeRelay, Relay: pp.relay, Why: pp.why}
	default:
		return PathInfo{Mode: pp.mode}
	}
}
