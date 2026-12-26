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

	// maxFlows is how many flows of one kind the table holds. There are
	// three kinds, and a flow is only ever pushed out by one of its own
	// kind: flows peers opened, flows this node opened to peers, and flows
	// this node opened to addresses beyond a peer (the internet, through
	// an exit node). What this node's own users send can then cost a peer
	// none of its connections into the node, nor the other way round.
	maxFlows = 65536
	// maxFlowsPerPeer caps one remote address's share of a kind, so a peer
	// with one allowed port can't push out everyone else's flows, and a
	// sender here can't push out the flows to every other peer.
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
	// finIn and finOut: a FIN was seen from the remote side, from this node,
	// and endIn and endOut are the numbers after them. ackedIn and ackedOut:
	// the other side has acknowledged it. See closing and ended.
	finIn, finOut     bool
	ackedIn, ackedOut bool
	endIn, endOut     uint32
	// closed: a FIN was seen by the daemon before this one (Restore). The
	// table it saved doesn't say more, so the flow doesn't count as ended.
	closed bool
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
	// The flow's place in the table: among holder's flows, in list.
	holder *holder
	list   *list.List
	elem   *list.Element
}

// closing: one side is done sending, and the flow expires soon after this
// node's last packet. The other may have much to send still.
func (fl *flow) closing() bool { return fl.finIn || fl.finOut || fl.closed }

// ended: both are done, and each has what the other sent. (A FIN alone says
// only that no more follows: what was lost before it comes again after it.)
func (fl *flow) ended() bool { return fl.ackedIn && fl.ackedOut }

// fin takes what a TCP packet says of the end of its connection, from the
// remote side (in) or from this node.
func (fl *flow) fin(p *parsed, in bool) {
	mine, end, acked := &fl.finOut, &fl.endOut, &fl.ackedIn
	theirs, theirEnd := fl.finIn, fl.endIn
	if in {
		mine, end, acked = &fl.finIn, &fl.endIn, &fl.ackedOut
		theirs, theirEnd = fl.finOut, fl.endOut
	}
	if p.fin {
		*mine, *end = true, p.end
	}
	if theirs && p.ack && int32(p.ackNo-theirEnd) >= 0 {
		*acked = true
	}
}

// reopen forgets the end of the connection before, on the same tuple.
func (fl *flow) reopen() {
	fl.finIn, fl.finOut, fl.ackedIn, fl.ackedOut, fl.closed = false, false, false, false, false
}

// holder is the flows with one remote address (or, for far, with every
// address beyond a peer), each list least recently used first: that is the
// order they are pushed out in.
type holder struct {
	// in: flows the remote side opened. unanswered and answered: flows this
	// node opened, before and after the remote side sent anything on them.
	in, unanswered, answered list.List
	// inEnded and sentEnded: those of either kind that have ended (a FIN from
	// both sides, and both acknowledged).
	inEnded, sentEnded list.List
	// cut: UDP flows the remote side opened and the rules stopped allowing.
	// They stay until they expire: without one this node's next datagram
	// would open the tuple again, as a flow of its own, and a peer that may
	// still reach another port (or ping) could push it out itself.
	cut   list.List
	swept time.Time // when add last took the expired ones out
}

// received is the number of flows the remote side opened, sent of those
// this node opened.
func (h *holder) received() int { return h.in.Len() + h.inEnded.Len() + h.cut.Len() }
func (h *holder) sent() int     { return h.unanswered.Len() + h.answered.Len() + h.sentEnded.Len() }

// oldest is the flow that gives way first among those the remote side
// opened (inbound), or this node; nil if all there are have been cut.
//
// One that has ended goes before all others, or an open connection would go
// before those closed after its last packet. One that only one side has
// closed counts as open: it may be busy still, and if the rules have cut it
// (revoked) its entry keeps this node's packets back. So does one that both
// have closed, while something may still have to be sent again.
//
// Of those this node opened an unanswered one goes before an answered one,
// while they are more than a quarter, or once it has waited for five seconds:
// whoever fills the table with flows nobody answers pushes out their own. Were
// they always first, then in a share full of answered flows the ones opened at
// the same moment would push each other out before their answers are here.
func (h *holder) oldest(inbound bool, now time.Time) *flow {
	l := &h.in
	late := func(fl *flow) bool { return now.Sub(fl.exp.Add(-lifetime(fl))) > 5*time.Second }
	switch {
	case inbound && h.inEnded.Len() > 0:
		l = &h.inEnded
	case inbound && h.in.Len() == 0:
		return nil
	case inbound:
	case h.sentEnded.Len() > 0:
		l = &h.sentEnded
	case h.unanswered.Len() > 0 && (4*h.unanswered.Len() > h.sent() || late(h.unanswered.Front().Value.(*flow))):
		l = &h.unanswered
	default:
		l = &h.answered
	}
	return l.Front().Value.(*flow)
}

// Filter is safe for concurrent use.
type Filter struct {
	mu      sync.Mutex
	rules   []api.InboundRule
	pinhole pinhole // SetPinhole
	local   []netip.Addr
	// exit is what this node forwards as an exit node (SetExit): from its
	// clients to public addresses, and only while exitOpen (SetExitOpen).
	exit     Exit
	exitOpen bool
	exited   uint64
	flows    map[flowKey]*flow
	// peers holds each remote address's flows: nIn of them opened by the
	// remote side, nOut by this node. far holds the flows this node opened
	// to addresses that are no peer's own.
	peers     map[netip.Addr]*holder
	nIn, nOut int
	far       holder
	// hosts are the peers' own addresses, nets what peers carry beyond
	// their own (SetPeers).
	hosts   map[netip.Addr]bool
	nets    []netip.Prefix
	now     func() time.Time
	lastGC  time.Time
	dropped uint64
}

// New returns a filter that admits nothing until SetLocal and SetRules.
func New() *Filter {
	return &Filter{flows: map[flowKey]*flow{}, peers: map[netip.Addr]*holder{}, now: time.Now}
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
			fl.revoked = !f.allows(fl.key.proto, fl.key.remote.Addr(), fl.key.local)
			f.place(fl)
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

// SetPeers says where this node's packets can go: routes are the prefixes
// the datapath has a peer for, a peer's own address (a single address) or
// what a peer carries for others (the exit node's share of IPv4). A packet
// this node sends starts a flow only toward one of them: nothing comes
// back from an address without a peer, and one flow for every address a
// local sender can name would be the table. Flows that exist are kept.
func (f *Filter) SetPeers(routes []netip.Prefix) {
	hosts := make(map[netip.Addr]bool, len(routes))
	var nets []netip.Prefix
	for _, r := range routes {
		if r = r.Masked(); r.IsSingleIP() {
			hosts[r.Addr()] = true
		} else if r.IsValid() {
			nets = append(nets, r)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hosts, f.nets = hosts, nets
}

// Exit is what an exit node forwards for others (SetExit).
type Exit struct {
	// Clients are the mesh addresses that may send packets through this
	// node; none: it is no exit node.
	Clients []netip.Addr
	// Mesh are the mesh ranges, and Host the addresses this host itself
	// holds on any interface: neither is ever a destination. What comes
	// through the tunnel for this host is for its mesh address, under the
	// inbound rules, or it is dropped; a host address in a public range is
	// no part of the internet the exit carries its clients to.
	Mesh []netip.Prefix
	Host []netip.Addr
}

// SetExit makes this node an exit for e.Clients (none: it is not one):
// packets from them to a public address (ExitDestination) pass Inbound to
// the OS, which forwards and NATs them, once SetExitOpen has said that it
// does.
func (f *Filter) SetExit(e Exit) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exit = Exit{Clients: slices.Clone(e.Clients), Mesh: slices.Clone(e.Mesh), Host: slices.Clone(e.Host)}
}

// SetExitOpen says whether the OS is set up to forward and NAT what the
// filter passes for exit clients. While it is not (the default; the exit's
// packet filter table is being installed, or another program removed it),
// nothing is passed for them: a packet handed to the OS then would leave
// as it came, under the client's mesh address, or not be held to the
// table's rules.
func (f *Filter) SetExitOpen(open bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exitOpen = open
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
	netip.MustParsePrefix("168.63.129.16/32"), // a cloud's host services, at a public-range address
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

// OffInternet are the address ranges, IPv4 and IPv6, that are not the
// public internet's: what a node that sends everything else through an
// exit node may still send by the network it is on (its LAN, link-local
// and multicast neighbours).
func OffInternet() []netip.Prefix {
	return append(slices.Clone(nonPublic),
		netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("ff00::/8"))
}

// ExitBlocked are the IPv4 ranges an exit node never forwards to: the
// ranges that are not the public internet, and the mesh ranges. (The
// exit's packet filter table holds them a second time.)
func ExitBlocked(mesh []netip.Prefix) []netip.Prefix {
	out := slices.Clone(nonPublic)
	for _, p := range mesh {
		if p.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out
}

// ExitDestination reports whether an exit node may forward a packet to
// dst: a public IPv4 address outside the mesh ranges, and none of the
// host's own addresses (host).
func ExitDestination(dst netip.Addr, mesh []netip.Prefix, host []netip.Addr) bool {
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
	return !slices.Contains(host, dst)
}

// ExitRoutes are the prefixes a node gives the exit node it uses, as that
// peer's allowed IPs: all of IPv4 that an exit forwards to, which is
// everything but ExitBlocked. The mesh ranges are not among them, so a mesh
// address is only ever reached through, and heard from, the peer that holds
// it; one that no peer holds leads nowhere. The other ranges an exit never
// forwards to are left out with them: it has nothing to send from there.
func ExitRoutes(mesh []netip.Prefix) []netip.Prefix {
	out := []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0)}
	for _, cut := range ExitBlocked(mesh) {
		cut = cut.Masked()
		var next []netip.Prefix
		for _, p := range out {
			switch {
			case cut.Bits() <= p.Bits() && cut.Contains(p.Addr()):
				// All of p is cut.
			case p.Bits() < cut.Bits() && p.Contains(cut.Addr()):
				// cut lies inside p: what is left of p is, at each length
				// from p's to cut's, the half that cut is not in.
				for bits := p.Bits() + 1; bits <= cut.Bits(); bits++ {
					half := netip.PrefixFrom(cut.Addr(), bits).Masked()
					a := half.Addr().As4()
					a[(bits-1)/8] ^= 0x80 >> ((bits - 1) % 8)
					next = append(next, netip.PrefixFrom(netip.AddrFrom4(a), bits))
				}
			default:
				next = append(next, p)
			}
		}
		out = next
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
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
			s := savedFlow{Proto: fl.key.proto, Remote: fl.key.remote, Local: fl.key.local, Exp: fl.exp, Inbound: fl.inbound, Closing: fl.closing(), Est: fl.in && fl.out && !fl.opening}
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
		fl := &flow{key: k, inbound: s.Inbound, closed: s.Closing, in: s.Est, out: s.Est}
		exp := s.Exp
		if !s.Until.IsZero() {
			exp = s.Until
		}
		// An expiry further out than a flow can have was not written by Save.
		if !s.Remote.IsValid() || !s.Local.IsValid() || !now.Before(exp) || exp.After(now.Add(lifetime(fl))) || f.flows[k] != nil {
			continue
		}
		// (The peers are not known yet: what this node opened to an address
		// that is not one of theirs is held with the flows beyond them.)
		if fl = f.add(k, s.Inbound, !s.Inbound && !f.hosts[s.Remote.Addr()], now); fl == nil {
			continue
		}
		fl.exp, fl.closed, fl.revoked = exp, s.Closing, s.Inbound
		fl.in, fl.out = s.Est, s.Est
		f.place(fl)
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
	ackNo, end    uint32 // TCP: what it acknowledges, and the number after what it carries
	ok            bool
	options       bool // an IPv4 header with options
	fragment      bool // the first fragment of an IPv4 packet: more follow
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
		// (The addresses are there for a packet that is not ok, too.)
		r.src = netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[12:16])), 0)
		r.dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[16:20])), 0)
		if binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
			return r // non-first fragment: no transport header
		}
		r.proto = p[9]
		r.options = ihl > 20
		r.fragment = p[6]&0x20 != 0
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
		if r.ackNo = binary.BigEndian.Uint32(l4[8:12]); r.fin {
			// (The header says how long the packet is: p may be padded.)
			n := int(binary.BigEndian.Uint16(p[2:4])) - (len(p) - len(l4))
			if p[0]>>4 == 6 {
				n = int(binary.BigEndian.Uint16(p[4:6]))
			}
			r.end = binary.BigEndian.Uint32(l4[4:8]) + uint32(max(0, n-int(l4[12]>>4)*4)) + 1
		}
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
	case fl.closing():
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
func (f *Filter) Outbound(pkt []byte) { f.OutboundAllowed(pkt) }

// Inbound decides whether a decrypted packet may reach the OS.
func (f *Filter) Inbound(pkt []byte) bool {
	p := parse(pkt)
	f.mu.Lock()
	defer f.mu.Unlock()
	// The clock is read once per packet, and never kept for the next one.
	now := f.now()
	if p.fragment {
		// The fragments that follow say nothing of ports and are never let in
		// (parsePacket). The first would only wait for them in the host's
		// reassembly queue.
		f.dropped++
		return false
	}
	if p.ok && !p.options && f.exitOpen && !slices.Contains(f.local, p.dst.Addr()) && len(f.exit.Clients) > 0 &&
		slices.Contains(f.exit.Clients, p.src.Addr()) && ExitDestination(p.dst.Addr(), f.exit.Mesh, f.exit.Host) {
		// Through this exit node: the OS forwards and NATs it, and its own
		// connection tracking admits the replies. (Not a packet with IP
		// options: one of them could name another way than its
		// destination's.)
		if p.icmpErr && !(p.errOK && p.errDst.Addr() == p.src.Addr()) {
			// An ICMP error is about a packet its sender was sent.
			// Connection tracking goes by the packet it quotes alone and
			// would pass it on for any connection through this host: another
			// client's, or one of the host's own.
			f.dropped++
			return false
		}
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
			if fl := f.lookup(flowKey{p.errProto, p.errDst, p.errSrc}, now); fl != nil && !fl.revoked {
				return true
			}
		}
		f.dropped++
		return false
	}
	k := flowKey{p.proto, p.src, p.dst}
	fl := f.lookup(k, now)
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
		fl.reopen()
		fl.revoked = false
		fl.in, fl.out = true, false
		fl.opening = true
		f.touch(fl, now)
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
			if !fl.closing() {
				fl.exp = fl.exp.Add(lifetime(fl) - openingTimeout)
			}
		}
		if p.proto == protoTCP {
			if p.fin && !fl.closing() {
				fl.exp = now.Add(closingTimeout)
			}
			fl.fin(&p, true)
		}
		f.place(fl)
		return true
	case f.newAllowed(p):
		if fl = f.add(k, true, false, now); fl == nil {
			break
		}
		fl.in = true
		fl.opening = p.proto == protoTCP
		f.touch(fl, now)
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
	return f.allows(p.proto, p.src.Addr(), p.dst)
}

// allows reports whether src may open a connection to local: the rules say so,
// or the pinhole is for it. f.mu is held.
func (f *Filter) allows(proto uint8, src netip.Addr, local netip.AddrPort) bool {
	h := f.pinhole
	return Allows(f.rules, proto, src, local.Port()) || proto == protoTCP && src.IsValid() && h.from == src && h.to == local && f.now().Before(h.until)
}

// pinhole is one TCP port of this node's that one address may open for a
// moment, whatever the rules say.
type pinhole struct {
	from  netip.Addr
	to    netip.AddrPort
	until time.Time
}

// SetPinhole lets from open TCP connections to the address and port to until
// then, for a test of a route through the tunnel (client/daemon). There is one
// at a time; an invalid from closes it, and what was opened through it is
// revoked with it.
func (f *Filter) SetPinhole(from netip.Addr, to netip.AddrPort, until time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	was := f.pinhole
	f.pinhole = pinhole{from, to, until}
	for _, fl := range f.flows {
		if fl.inbound && fl.key.proto == protoTCP && fl.key.local == was.to && fl.key.remote.Addr() == was.from {
			fl.revoked = !f.allows(fl.key.proto, fl.key.remote.Addr(), fl.key.local)
			f.place(fl)
		}
	}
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

// lookup returns the live flow for k, removing it if it has expired by now.
func (f *Filter) lookup(k flowKey, now time.Time) *flow {
	fl := f.flows[k]
	if fl != nil && !now.Before(fl.exp) {
		f.remove(fl)
		return nil
	}
	return fl
}

// add creates a flow: one the remote side opened (inbound), or one this
// node opened, to a peer or (far) to an address beyond the peers. If its
// holder or its kind is full another flow of the same kind gives way:
// first the holder's own, else expired entries, else one of whoever holds
// the most. Of a holder's own the expired go first (looked for once a
// second), then the one that oldest names. If that is none, there is no room,
// and add returns nil.
func (f *Filter) add(k flowKey, inbound, far bool, now time.Time) *flow {
	peer := k.remote.Addr()
	h := &f.far
	if !far {
		if h = f.peers[peer]; h == nil {
			h = &holder{}
		}
	}
	size := func(h *holder) int {
		if inbound {
			return h.received()
		}
		return h.sent()
	}
	total := func() int {
		switch {
		case far:
			return f.far.sent()
		case inbound:
			return f.nIn
		}
		return f.nOut
	}
	if !far && size(h) >= maxFlowsPerPeer && now.Sub(h.swept) > time.Second {
		h.swept = now
		f.sweep(h, now)
	}
	if !far && size(h) >= maxFlowsPerPeer {
		fl := h.oldest(inbound, now)
		if fl == nil {
			return nil
		}
		f.remove(fl)
	}
	if total() >= maxFlows {
		if now.Sub(f.lastGC) > time.Second {
			f.lastGC = now
			f.gc(now)
		}
	}
	if total() >= maxFlows {
		// (What the rules have cut doesn't give way, so it doesn't count
		// here: or a peer with nothing else would keep everybody out.)
		gives := func(h *holder) int {
			if inbound {
				return size(h) - h.cut.Len()
			}
			return size(h)
		}
		big := h
		if !far {
			for _, ph := range f.peers {
				if gives(ph) > gives(big) {
					big = ph
				}
			}
		}
		fl := big.oldest(inbound, now)
		if fl == nil {
			return nil
		}
		f.remove(fl)
	}
	if !far {
		f.peers[peer] = h // (not there if it had no flows, or lost its last ones above)
	}
	fl := &flow{key: k, inbound: inbound, holder: h}
	switch {
	case inbound:
		fl.list = &h.in
		f.nIn++
	case far:
		fl.list = &h.unanswered
	default:
		fl.list = &h.unanswered
		f.nOut++
	}
	fl.elem = fl.list.PushBack(fl)
	f.flows[k] = fl
	return fl
}

// place puts a flow into the list of its holder's that it belongs to by now,
// as the most recently used there.
func (f *Filter) place(fl *flow) {
	want := &fl.holder.unanswered
	switch {
	case fl.inbound && fl.revoked && fl.key.proto == protoUDP:
		want = &fl.holder.cut
	case fl.inbound && fl.ended():
		want = &fl.holder.inEnded
	case fl.inbound:
		want = &fl.holder.in
	case fl.ended():
		want = &fl.holder.sentEnded
	case fl.in:
		want = &fl.holder.answered
	}
	if fl.list != want {
		fl.list.Remove(fl.elem)
		fl.list = want
		fl.elem = want.PushBack(fl)
	}
}

// touch extends a flow after one of this node's packets and marks it most
// recently used. A closing flow is extended too, by
// the short closing time: a connection one side has finished sending on
// lives while this node still sends or acknowledges, and ends soon after
// its last packet.
func (f *Filter) touch(fl *flow, now time.Time) {
	fl.exp = now.Add(lifetime(fl))
	f.place(fl)
	fl.list.MoveToBack(fl.elem)
}

func (f *Filter) remove(fl *flow) {
	if f.flows[fl.key] != fl {
		return
	}
	delete(f.flows, fl.key)
	fl.list.Remove(fl.elem)
	h := fl.holder
	if h == &f.far {
		return
	}
	if fl.inbound {
		f.nIn--
	} else {
		f.nOut--
	}
	if peer := fl.key.remote.Addr(); h.received()+h.sent() == 0 && f.peers[peer] == h {
		delete(f.peers, peer)
	}
}

func (f *Filter) gc(now time.Time) {
	for _, fl := range f.flows {
		if !now.Before(fl.exp) {
			f.remove(fl)
		}
	}
}

// sweep takes a holder's expired flows out.
func (f *Filter) sweep(h *holder, now time.Time) {
	for _, l := range []*list.List{&h.inEnded, &h.in, &h.cut, &h.sentEnded, &h.unanswered, &h.answered} {
		for e := l.Front(); e != nil; {
			fl := e.Value.(*flow)
			if e = e.Next(); !now.Before(fl.exp) {
				f.remove(fl)
			}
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
