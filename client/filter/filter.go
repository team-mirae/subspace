// SPDX-License-Identifier: BSD-2-Clause

// Package filter is the stateful inbound packet filter of the userspace
// datapath (docs/spec.md §4): destination-side enforcement with connection
// tracking. It has the same semantics as the nftables ruleset the kernel
// datapath installs:
//
//   - only packets addressed to the node's own mesh address(es) pass: the
//     mesh never reaches other addresses of the host or whatever the host
//     forwards to (there are no subnet routes);
//   - packets belonging to a connection this node opened (or already
//     accepted) pass;
//   - a new inbound connection passes only if its source address and
//     protocol/port match an inbound rule from the network map;
//   - ICMP echo requests pass from sources that have any inbound rule;
//   - everything else is dropped.
//
// Flows the remote side opened are re-checked whenever the rules change and
// dropped if they no longer match, a bare TCP SYN is always checked against
// the rules, TCP entries end on RST (and soon after the last packet this
// node sends once a FIN was seen), and only this node's own packets extend
// an entry's lifetime, so a remote peer alone can't keep a tuple open.
//
// A TCP connection that has seen packets both ways may then stay silent for
// a day, as with the kernel's conntrack: an idle ssh or database connection
// is still there on its next use. (Until v0.5.7 it was cut after 15 silent
// minutes, and nothing could bring it back: this node's next packet is no
// SYN, and the peer's matches no flow.)
package filter

import (
	"container/list"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
)

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58

	// tcpTimeout is for a connection not yet answered: packets one way only.
	tcpTimeout = 15 * time.Minute
	// tcpEstablishedTimeout is how long a connection that has seen packets
	// both ways may be silent (findings P5).
	tcpEstablishedTimeout = 24 * time.Hour
	udpTimeout            = 2 * time.Minute
	icmpTimeout           = 30 * time.Second
	// closingTimeout applies once a FIN was seen: from each packet this
	// node still sends. Enough for the close handshake; a half-closed
	// connection lives while this node keeps sending or acknowledging.
	closingTimeout = 30 * time.Second
	// openingTimeout is for a connection the remote side opened whose
	// handshake has not completed: until the remote side sends something
	// after this node's first answer (the final ACK).
	openingTimeout = 60 * time.Second

	maxFlows = 65536
	// maxFlowsPerPeer caps one remote address's share of the table, so a
	// peer with one allowed port can't push out everyone else's flows.
	maxFlowsPerPeer = maxFlows / 16
)

type flowKey struct {
	proto  uint8
	remote netip.AddrPort
	local  netip.AddrPort
}

type flow struct {
	key     flowKey
	exp     time.Time
	inbound bool // opened by the remote side: subject to the rules
	closing bool // FIN seen: expires soon after this node's last packet
	// in and out: a packet was seen from the remote side, from this node.
	// With both, a TCP connection is established and may be idle for long.
	in, out bool
	// revoked: an inbound flow the rules stopped allowing. It is kept as a
	// tombstone that passes nothing, so this node's own packets on the
	// tuple (a server still answering) can't re-open it as an outbound
	// flow; it lives while this node keeps sending.
	revoked bool
	// opening: a TCP connection the remote side opened, whose handshake
	// it has not completed. It is not established however many packets
	// this node sends on it.
	opening bool
	elem    *list.Element
}

// Filter is safe for concurrent use.
type Filter struct {
	mu    sync.Mutex
	rules []api.InboundRule
	local []netip.Addr
	// exitClients may send packets through this node to public addresses
	// (an exit node; SetExit). mesh are the mesh ranges, never an exit
	// destination.
	exitClients []netip.Addr
	mesh        []netip.Prefix
	exited      uint64
	flows       map[flowKey]*flow
	// peers holds each remote address's flows, least recently used first
	// (eviction order).
	peers   map[netip.Addr]*list.List
	now     func() time.Time
	lastGC  time.Time
	dropped uint64
}

// New returns a filter that admits nothing until SetLocal and SetRules.
func New() *Filter {
	return &Filter{flows: map[flowKey]*flow{}, peers: map[netip.Addr]*list.List{}, now: time.Now}
}

// SetRules replaces the inbound rules. Flows the remote side opened that
// the new rules no longer allow are dropped at once (revoking access cuts
// established connections); flows this node opened are kept.
func (f *Filter) SetRules(rules []api.InboundRule) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = rules
	for _, fl := range f.flows {
		if fl.inbound {
			fl.revoked = !Allows(rules, fl.key.proto, fl.key.remote.Addr(), fl.key.local.Port())
		}
	}
}

// SetLocal sets the node's own mesh addresses: inbound packets addressed
// anywhere else are dropped. Flows to addresses no longer local are
// dropped.
func (f *Filter) SetLocal(addrs ...netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.local = slices.Clone(addrs)
	for _, fl := range f.flows {
		if !slices.Contains(f.local, fl.key.local.Addr()) {
			f.remove(fl)
		}
	}
}

// SetExit makes this node an exit for clients (none: it is not one):
// packets from them to a public address (ExitDestination) pass Inbound
// to the OS, which forwards and NATs them. mesh are the mesh ranges.
func (f *Filter) SetExit(clients []netip.Addr, mesh []netip.Prefix) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exitClients, f.mesh = slices.Clone(clients), slices.Clone(mesh)
}

// Exited counts the packets passed on as an exit node.
func (f *Filter) Exited() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exited
}

// nonPublic are the IPv4 ranges an exit never forwards to: this host's
// own networks, the cloud's metadata and internal services, and every
// other range that is not the public internet.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

// ExitDestination reports whether an exit node may forward a packet to
// dst: a public IPv4 address outside the mesh ranges.
func ExitDestination(dst netip.Addr, mesh []netip.Prefix) bool {
	if !dst.Is4() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(dst) {
			return false
		}
	}
	for _, p := range mesh {
		if p.Contains(dst) {
			return false
		}
	}
	return true
}

// savedFlow is one flow in a Save.
type savedFlow struct {
	Proto   uint8          `json:"proto"`
	Remote  netip.AddrPort `json:"remote"`
	Local   netip.AddrPort `json:"local"`
	Exp     time.Time      `json:"exp"`
	Inbound bool           `json:"inbound,omitempty"`
	Closing bool           `json:"closing,omitempty"`
	// Est: packets were seen both ways (v0.5.8). A table from an older
	// daemon has none: its flows are established again by their next
	// packets.
	Est bool `json:"est,omitempty"`
	// Until is the flow's expiry when that is later than a daemon before
	// v0.5.8 takes from a table: such a daemon refuses a flow that expires
	// more than tcpTimeout from now, and would cut every established
	// connection when an update is rolled back to it. Exp is then the
	// latest it accepts, which is all the idle time it would have given
	// the flow itself.
	Until time.Time `json:"until,omitzero"`
}

type saved struct {
	At    time.Time   `json:"at"`
	Flows []savedFlow `json:"flows"`
}

// Save returns the flow table, for Restore in the daemon that replaces
// this one (an update re-executes it): without it, a restart would cut
// every connection into this node, because their packets no longer belong
// to a known flow and aren't connection openings.
func (f *Filter) Save() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	out := saved{At: now, Flows: []savedFlow{}}
	for _, fl := range f.flows {
		if now.Before(fl.exp) {
			s := savedFlow{Proto: fl.key.proto, Remote: fl.key.remote, Local: fl.key.local, Exp: fl.exp, Inbound: fl.inbound, Closing: fl.closing, Est: fl.in && fl.out && !fl.opening}
			if old := now.Add(tcpTimeout); s.Exp.After(old) {
				s.Exp, s.Until = old, fl.exp
			}
			out.Flows = append(out.Flows, s)
		}
	}
	b, _ := json.Marshal(out)
	return b
}

// Restore loads a Save no older than maxAge into an empty filter and
// returns the number of flows taken. Nothing is admitted on its word
// alone: flows the remote side opened pass nothing until SetRules has
// judged them against the current rules, flows to an address that is not
// local go with SetLocal, and every flow keeps its expiry.
func (f *Filter) Restore(b []byte, maxAge time.Duration) int {
	var in saved
	if json.Unmarshal(b, &in) != nil {
		return 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	if age := now.Sub(in.At); len(f.flows) != 0 || age < 0 || age > maxAge {
		return 0
	}
	n := 0
	for _, s := range in.Flows {
		k := flowKey{s.Proto, s.Remote, s.Local}
		fl := &flow{key: k, inbound: s.Inbound, closing: s.Closing, in: s.Est, out: s.Est}
		exp := s.Exp
		if !s.Until.IsZero() {
			exp = s.Until
		}
		// An expiry further out than a flow can have was not written by Save.
		if !s.Remote.IsValid() || !s.Local.IsValid() || !now.Before(exp) || exp.After(now.Add(lifetime(fl))) || f.flows[k] != nil {
			continue
		}
		fl = f.add(k, s.Inbound)
		fl.exp, fl.closing, fl.revoked = exp, s.Closing, s.Inbound
		fl.in, fl.out = s.Est, s.Est
		n++
	}
	return n
}

// Dropped returns the number of packets dropped so far.
func (f *Filter) Dropped() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dropped
}

type parsed struct {
	proto         uint8
	src, dst      netip.AddrPort
	syn, ack      bool
	fin, rst      bool
	ok            bool
	isEchoRequest bool
	isEchoReply   bool
	// icmpErr: an ICMP error; errSrc and errDst are the addresses of the
	// packet it quotes (as that packet had them), valid if errOK.
	icmpErr        bool
	errOK          bool
	errProto       uint8
	errSrc, errDst netip.AddrPort
}

func parse(p []byte) parsed { return parsePacket(p, false) }

// parsePacket parses an IP packet. quoted: p is the start of a packet
// quoted in an ICMP error (often only its first 8 transport bytes), so
// only the addresses are wanted.
func parsePacket(p []byte, quoted bool) parsed {
	var r parsed
	var l4 []byte
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		ihl := int(p[0]&0xf) * 4
		if ihl < 20 || len(p) < ihl {
			return r
		}
		if binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
			return r // non-first fragment: no transport header
		}
		r.proto = p[9]
		r.src = netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[12:16])), 0)
		r.dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[16:20])), 0)
		l4 = p[ihl:]
	case len(p) >= 40 && p[0]>>4 == 6:
		r.proto = p[6] // extension headers are not followed: such packets drop
		r.src = netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[8:24])), 0)
		r.dst = netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[24:40])), 0)
		l4 = p[40:]
	default:
		return r
	}
	switch r.proto {
	case protoTCP:
		if quoted && len(l4) >= 4 {
			r.src = netip.AddrPortFrom(r.src.Addr(), binary.BigEndian.Uint16(l4[0:2]))
			r.dst = netip.AddrPortFrom(r.dst.Addr(), binary.BigEndian.Uint16(l4[2:4]))
			break
		}
		if len(l4) < 14 {
			return r
		}
		r.src = netip.AddrPortFrom(r.src.Addr(), binary.BigEndian.Uint16(l4[0:2]))
		r.dst = netip.AddrPortFrom(r.dst.Addr(), binary.BigEndian.Uint16(l4[2:4]))
		fl := l4[13]
		r.fin, r.syn, r.rst, r.ack = fl&0x01 != 0, fl&0x02 != 0, fl&0x04 != 0, fl&0x10 != 0
	case protoUDP:
		if len(l4) < 8 {
			return r
		}
		r.src = netip.AddrPortFrom(r.src.Addr(), binary.BigEndian.Uint16(l4[0:2]))
		r.dst = netip.AddrPortFrom(r.dst.Addr(), binary.BigEndian.Uint16(l4[2:4]))
	case protoICMP, protoICMPv6:
		if len(l4) < 8 {
			return r
		}
		typ, id := l4[0], binary.BigEndian.Uint16(l4[4:6])
		v6 := r.proto == protoICMPv6
		// Echo flows are tracked by identifier, which stands in the port
		// slot of whoever sent the request. A ping from the peer and a
		// ping to the peer are then different flows even with one
		// identifier, and each admits only its own direction.
		switch {
		case !v6 && typ == 8, v6 && typ == 128:
			r.isEchoRequest = true
			r.src = netip.AddrPortFrom(r.src.Addr(), id)
		case !v6 && typ == 0, v6 && typ == 129:
			r.isEchoReply = true
			r.dst = netip.AddrPortFrom(r.dst.Addr(), id)
		case !quoted && (!v6 && (typ == 3 || typ == 11 || typ == 12) || v6 && typ >= 1 && typ <= 4):
			// Destination unreachable, time exceeded, parameter problem,
			// packet too big: judged by the packet they quote.
			r.icmpErr = true
			if q := parsePacket(l4[8:], true); q.ok {
				r.errOK, r.errProto, r.errSrc, r.errDst = true, q.proto, q.src, q.dst
			}
		default:
			return r // nothing else is tracked or admitted
		}
	default:
		return r
	}
	r.ok = true
	return r
}

// lifetime is how long a flow lives past a packet this node sends on it.
func lifetime(fl *flow) time.Duration {
	switch {
	case fl.key.proto == protoUDP:
		return udpTimeout
	case fl.key.proto != protoTCP:
		return icmpTimeout
	case fl.closing:
		return closingTimeout
	case fl.opening:
		return openingTimeout
	case fl.in && fl.out && !fl.revoked:
		return tcpEstablishedTimeout
	}
	return tcpTimeout
}

// Outbound records a packet this node sends, so replies are admitted. Only
// this node's packets extend a flow's lifetime.
func (f *Filter) Outbound(pkt []byte) {
	p := parse(pkt)
	if !p.ok {
		return
	}
	if p.icmpErr {
		return // an error this node sends starts nothing
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	k := flowKey{p.proto, p.dst, p.src}
	fl := f.lookup(k)
	if fl != nil && fl.revoked {
		f.touch(fl, false) // keep the tombstone while we keep sending
		return
	}
	if p.isEchoReply && fl == nil {
		return // only an echo request starts tracking an ICMP flow
	}
	if p.proto == protoTCP {
		switch {
		case p.rst:
			if fl != nil {
				f.remove(fl)
			}
			return
		case fl == nil && (p.fin || !p.syn || p.ack):
			// Only an opening SYN starts tracking an outbound TCP flow.
			// (A reply to a dropped inbound packet must not open a hole.)
			return
		case fl != nil && p.syn && !p.ack:
			// This node opens a new connection on a tuple it used before:
			// it is neither closing nor answered yet.
			fl.closing, fl.in = false, false
		}
	}
	if fl == nil {
		fl = f.add(k, false)
	}
	fl.out = true
	f.touch(fl, p.fin)
}

// Inbound decides whether a decrypted packet may reach the OS.
func (f *Filter) Inbound(pkt []byte) bool {
	p := parse(pkt)
	f.mu.Lock()
	defer f.mu.Unlock()
	if p.ok && !slices.Contains(f.local, p.dst.Addr()) && len(f.exitClients) > 0 &&
		slices.Contains(f.exitClients, p.src.Addr()) && ExitDestination(p.dst.Addr(), f.mesh) {
		// Through this exit node: the OS forwards and NATs it, and its own
		// connection tracking admits the replies.
		f.exited++
		return true
	}
	if !p.ok || !slices.Contains(f.local, p.dst.Addr()) {
		f.dropped++
		return false
	}
	if p.icmpErr {
		// An ICMP error passes only if it quotes a packet this node sent
		// to that same peer on a live flow. It changes no flow.
		if p.errOK && p.errDst.Addr() == p.src.Addr() && slices.Contains(f.local, p.errSrc.Addr()) {
			if fl := f.lookup(flowKey{p.errProto, p.errDst, p.errSrc}); fl != nil && !fl.revoked {
				return true
			}
		}
		f.dropped++
		return false
	}
	k := flowKey{p.proto, p.src, p.dst}
	fl := f.lookup(k)
	opening := p.proto == protoTCP && p.syn && !p.ack
	switch {
	case p.isEchoReply && (fl == nil || fl.inbound || fl.revoked):
		// An echo reply needs an echo request this node sent.
		f.dropped++
		return false
	case p.isEchoRequest && fl != nil && !fl.inbound:
		// (Identifier 0 both ways makes a ping to the peer and a ping from
		// it one key.) A flow this node opened admits replies, not
		// requests: judge the request as new, leave the flow alone.
		if !f.newAllowed(p) {
			f.dropped++
			return false
		}
		return true
	case fl != nil && fl.inbound && (opening || fl.revoked):
		// A new connection on a tracked tuple is still a new connection:
		// it needs the rules, not the old entry. A revoked flow passes
		// only a fresh, allowed opening.
		if !f.newAllowed(p) {
			if !fl.revoked {
				f.remove(fl)
			}
			f.dropped++
			return false
		}
		fl.closing, fl.revoked = false, false
		fl.in, fl.out = true, false
		fl.opening = true
		f.touch(fl, false)
		return true
	case fl != nil:
		if p.proto == protoTCP && p.rst {
			f.remove(fl)
			return true
		}
		// The remote side alone doesn't extend the entry: seeing its packet
		// only makes the connection established, and the next packet this
		// node sends gives it the long lifetime. Its first FIN starts the
		// short one.
		fl.in = true
		if fl.opening && fl.out && !p.syn {
			// The remote side answered this node's SYN-ACK: the handshake
			// is complete, and the connection lives as long past this
			// node's last packet as an established one does.
			fl.opening = false
			if !fl.closing {
				fl.exp = fl.exp.Add(lifetime(fl) - openingTimeout)
			}
		}
		if p.proto == protoTCP && p.fin && !fl.closing {
			fl.closing = true
			fl.exp = f.now().Add(closingTimeout)
		}
		return true
	case f.newAllowed(p):
		fl = f.add(k, true)
		fl.in = true
		fl.opening = p.proto == protoTCP
		f.touch(fl, false)
		return true
	}
	f.dropped++
	return false
}

func (f *Filter) newAllowed(p parsed) bool {
	if p.proto == protoTCP && (!p.syn || p.ack || p.rst || p.fin) {
		return false // not a connection opening
	}
	if (p.proto == protoICMP || p.proto == protoICMPv6) && !p.isEchoRequest {
		return false
	}
	return Allows(f.rules, p.proto, p.src.Addr(), p.dst.Port())
}

// Allows reports whether rules admit a new inbound connection from src:
// TCP or UDP to dstPort, or (for ICMP and ICMPv6) an echo request, which
// any rule for the source allows. The kernel datapath uses it to judge
// existing conntrack entries the same way.
func Allows(rules []api.InboundRule, proto uint8, src netip.Addr, dstPort uint16) bool {
	name := map[uint8]string{protoTCP: "tcp", protoUDP: "udp"}[proto]
	for _, r := range rules {
		if !containsAddr(r.Sources, src) {
			continue
		}
		if proto == protoICMP || proto == protoICMPv6 {
			return true
		}
		if name != "" && portAllowed(r.Ports, name, dstPort) {
			return true
		}
	}
	return false
}

// ---- flow table ----

// lookup returns the live flow for k, removing it if it has expired.
func (f *Filter) lookup(k flowKey) *flow {
	fl := f.flows[k]
	if fl != nil && !f.now().Before(fl.exp) {
		f.remove(fl)
		return nil
	}
	return fl
}

// add creates a flow, evicting if the peer or the table is full: first
// the peer's own least recently used flow, else expired entries, else the
// least recently used flow of the peer holding the most.
func (f *Filter) add(k flowKey, inbound bool) *flow {
	peer := k.remote.Addr()
	l := f.peers[peer]
	if l == nil {
		l = list.New()
		f.peers[peer] = l
	}
	if l.Len() >= maxFlowsPerPeer {
		f.remove(l.Front().Value.(*flow))
	}
	if len(f.flows) >= maxFlows {
		if now := f.now(); now.Sub(f.lastGC) > time.Second {
			f.lastGC = now
			f.gc()
		}
	}
	if len(f.flows) >= maxFlows {
		var big *list.List
		for _, pl := range f.peers {
			if big == nil || pl.Len() > big.Len() {
				big = pl
			}
		}
		f.remove(big.Front().Value.(*flow))
	}
	if f.peers[peer] == nil { // removed above as the peer's last flow
		f.peers[peer] = l
	}
	fl := &flow{key: k, inbound: inbound}
	fl.elem = l.PushBack(fl)
	f.flows[k] = fl
	return fl
}

// touch extends a flow after one of this node's packets (fin: it carries a
// FIN) and marks it most recently used. A closing flow is extended too, by
// the short closing time: a connection one side has finished sending on
// lives while this node still sends or acknowledges, and ends soon after
// its last packet.
func (f *Filter) touch(fl *flow, fin bool) {
	if fin {
		fl.closing = true
	}
	fl.exp = f.now().Add(lifetime(fl))
	f.peers[fl.key.remote.Addr()].MoveToBack(fl.elem)
}

func (f *Filter) remove(fl *flow) {
	if f.flows[fl.key] != fl {
		return
	}
	delete(f.flows, fl.key)
	peer := fl.key.remote.Addr()
	if l := f.peers[peer]; l != nil {
		l.Remove(fl.elem)
		if l.Len() == 0 {
			delete(f.peers, peer)
		}
	}
}

func (f *Filter) gc() {
	now := f.now()
	for _, fl := range f.flows {
		if !now.Before(fl.exp) {
			f.remove(fl)
		}
	}
}

func containsAddr(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func portAllowed(rs []model.PortRange, proto string, port uint16) bool {
	for _, r := range rs {
		if r.Proto == proto && port >= r.From && port <= r.To {
			return true
		}
	}
	return false
}
