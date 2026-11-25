// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// Key is a WireGuard public key.
type Key = [relayproto.KeyLen]byte

// Path selection timing.
const (
	handshakeLive  = 150 * time.Second // a handshake this recent means the path works
	tryDirectFor   = 5 * time.Second   // per direct candidate before the next one
	tryRelayFor    = 15 * time.Second  // on a relay before trying the next one, then direct again
	maxDirectTries = 4                 // candidates tried per round
	punchHold      = 15 * time.Second  // relayed packets keep a fresh punched endpoint
	// A relay that gave a peer no handshake although packets went to it is
	// passed over for that peer for relayAvoidFor, doubling with each
	// failure up to maxRelayAvoid.
	relayAvoidFor = 10 * time.Minute
	maxRelayAvoid = time.Hour
)

// virtualPrefix holds per-peer virtual addresses: a relayed peer's
// endpoint inside the userspace datapath and its PQ exchange address.
// fd73:7562:7370::/48 is ULA space, never routed.
var virtualPrefix = netip.MustParsePrefix("fd73:7562:7370::/48")

// Ports of virtual addresses.
const (
	VirtualWGPort = 1
	VirtualPQPort = 2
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
type PeerStats struct {
	Endpoint      netip.AddrPort
	LastHandshake time.Time
}

// Paths chooses, per peer, a direct endpoint or a relay.
type Paths struct {
	rel *Manager
	// relayEndpoint is the datapath endpoint that means "relayed" for a
	// peer: its virtual address (userspace) or loopback forwarder (kernel).
	relayEndpoint func(Key) netip.AddrPort

	mu    sync.Mutex
	peers map[Key]*pathPeer

	vmu    sync.Mutex // virtual addresses (separate: used under mu)
	virt   map[Key]uint32
	byVirt map[uint32]Key
	next   uint32
}

type pathPeer struct {
	cands     []netip.AddrPort
	mode      Mode
	idx       int
	since     time.Time
	endpoint  netip.AddrPort       // what we last told the datapath
	confirmed netip.AddrPort       // punch-confirmed direct address
	relay     string               // relay last used
	lastAsk   time.Time            // when a packet last went to it (RelayFor)
	avoid     map[string]relayMark // relays passed over for this peer
	why       string               // why direct failed
}

// relayMark passes a relay over for one peer until a time.
type relayMark struct {
	until time.Time
	hold  time.Duration // doubles with each failure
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
	return &Paths{rel: rel, relayEndpoint: relayEndpoint, peers: map[Key]*pathPeer{}, virt: map[Key]uint32{}, byVirt: map[uint32]Key{}}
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

// SetPeers updates candidates (direct addresses, best first) per peer.
func (p *Paths) SetPeers(cands map[Key][]netip.AddrPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k := range p.peers {
		if _, ok := cands[k]; !ok {
			delete(p.peers, k)
		}
	}
	for k, c := range cands {
		c = dedupe(c)
		if len(c) > maxDirectTries {
			c = c[:maxDirectTries]
		}
		pp, ok := p.peers[k]
		if !ok {
			pp = &pathPeer{mode: ModeDirect}
			p.peers[k] = pp
		}
		if !slices.Equal(pp.cands, c) {
			pp.cands = c
			if pp.idx >= len(c) {
				pp.idx = 0
			}
		}
	}
}

func dedupe(c []netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range c {
		if a.IsValid() && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// Initial is the endpoint a peer gets when first configured.
func (p *Paths) Initial(peer Key) netip.AddrPort {
	p.mu.Lock()
	pp := p.peers[peer]
	p.mu.Unlock()
	if pp == nil {
		return netip.AddrPort{}
	}
	if pp.endpoint.IsValid() {
		return pp.endpoint
	}
	if len(pp.cands) > 0 {
		return pp.cands[0]
	}
	return p.relayEndpoint(peer)
}

// Evaluate looks at each peer's handshake and returns the endpoint changes
// to apply: walk the direct candidates, fall back to the best relay, and go
// back to direct when a punch is confirmed or the relay doesn't help.
func (p *Paths) Evaluate(stats map[Key]PeerStats, now time.Time) map[Key]netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	changes := map[Key]netip.AddrPort{}
	set := func(k Key, pp *pathPeer, ep netip.AddrPort, m Mode) {
		pp.mode, pp.since = m, now
		if ep.IsValid() && ep != pp.endpoint {
			pp.endpoint = ep
			changes[k] = ep
		}
	}
	for k, pp := range p.peers {
		st := stats[k]
		live := !st.LastHandshake.IsZero() && now.Sub(st.LastHandshake) < handshakeLive
		if pp.since.IsZero() {
			pp.since = now
		}
		relayEP := p.relayEndpoint(k)
		onRelay := st.Endpoint == relayEP || IsVirtual(st.Endpoint)
		switch {
		case live && onRelay && pp.confirmed.IsValid():
			// A punch got through while relayed: go direct; WireGuard keeps
			// its session and the peer roams to us when it sees our packets.
			set(k, pp, pp.confirmed, ModePunched)
			pp.confirmed = netip.AddrPort{}
		case live && onRelay:
			pp.mode = ModeRelay
		case live:
			if pp.mode != ModePunched {
				pp.mode = ModeDirect
			}
			pp.endpoint = st.Endpoint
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
			// not registered there, or the relay drops what it is given).
			// If packets did go to it, pass it over for this peer and give
			// the next relay its turn. Once every relay had one, the peer
			// is probably offline, which says nothing about any of them.
			if pp.relay != "" && now.Sub(pp.lastAsk) < tryRelayFor {
				mk := pp.avoid[pp.relay]
				if now.Sub(mk.until) > maxRelayAvoid {
					mk.hold = 0
				}
				mk.hold = min(max(2*mk.hold, relayAvoidFor), maxRelayAvoid)
				mk.until = now.Add(mk.hold)
				if pp.avoid == nil {
					pp.avoid = map[string]relayMark{}
				}
				pp.avoid[pp.relay] = mk
				if pp.pick(p.rel.Usable(k), now) != "" {
					pp.since = now
					break
				}
				clear(pp.avoid)
			}
			// Try direct again, then relays again.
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

// RelayFor returns the relay to send through for peer: the best usable one
// not passed over for it (see Evaluate), or the best usable when all are.
func (p *Paths) RelayFor(peer Key) (string, bool) {
	us := p.rel.Usable(peer)
	if len(us) == 0 {
		return "", false
	}
	now := time.Now()
	name := us[0]
	p.mu.Lock()
	if pp := p.peers[peer]; pp != nil {
		if n := pp.pick(us, now); n != "" {
			name = n
		}
		pp.relay, pp.lastAsk = name, now
	}
	p.mu.Unlock()
	return name, true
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
	p.mu.Lock()
	pp := p.peers[peer]
	var ep netip.AddrPort
	if pp != nil && pp.mode == ModePunched && time.Since(pp.since) < punchHold && pp.endpoint.IsValid() && !IsVirtual(pp.endpoint) {
		ep = pp.endpoint
	}
	p.mu.Unlock()
	if ep.IsValid() {
		return ep
	}
	return p.Virtual(peer, VirtualWGPort)
}

// Confirmed records a punch-confirmed direct address for peer.
func (p *Paths) Confirmed(peer Key, addr netip.AddrPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pp := p.peers[peer]; pp != nil && pp.mode == ModeRelay {
		pp.confirmed = addr
	}
}

// ProbeTargets returns, for each relayed peer, its direct candidates to
// punch towards.
func (p *Paths) ProbeTargets() map[Key][]netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[Key][]netip.AddrPort{}
	for k, pp := range p.peers {
		if pp.mode == ModeRelay && len(pp.cands) > 0 {
			out[k] = slices.Clone(pp.cands)
		}
	}
	return out
}

// PathInfo describes how a peer is reached, for status.
type PathInfo struct {
	Mode  Mode   `json:"mode"`
	Relay string `json:"relay,omitempty"`
	Why   string `json:"why,omitempty"`
}

// Info returns a peer's path for display.
func (p *Paths) Info(peer Key, st PeerStats, now time.Time) PathInfo {
	p.mu.Lock()
	pp := p.peers[peer]
	p.mu.Unlock()
	if pp == nil {
		return PathInfo{Mode: ModeNone}
	}
	live := !st.LastHandshake.IsZero() && now.Sub(st.LastHandshake) < handshakeLive
	switch {
	case !live:
		return PathInfo{Mode: ModeNone, Why: pp.why}
	case IsVirtual(st.Endpoint) || st.Endpoint == p.relayEndpoint(peer):
		return PathInfo{Mode: ModeRelay, Relay: pp.relay, Why: pp.why}
	default:
		return PathInfo{Mode: pp.mode}
	}
}
