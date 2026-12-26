// SPDX-License-Identifier: BSD-2-Clause

package filter

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
)

var (
	self  = netip.MustParseAddr("10.97.0.2")
	core  = netip.MustParseAddr("10.96.0.2") // allowed to open tcp/22 and udp/53
	edge  = netip.MustParseAddr("10.98.0.2") // no inbound rule
	rules = []api.InboundRule{{Peer: "core", Sources: []netip.Prefix{netip.PrefixFrom(core, 32)},
		Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}, {Proto: "udp", From: 53, To: 53}}}}
)

// newFilter is New for a node whose peers are core and edge.
func newFilter() *Filter {
	f := New()
	f.SetPeers(hosts(core, edge))
	return f
}

func hosts(addrs ...netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

func ip4(src, dst netip.Addr, proto byte, l4 []byte) []byte {
	p := make([]byte, 20+len(l4))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[9] = proto
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	copy(p[20:], l4)
	return p
}

func tcp(src, dst netip.Addr, sport, dport uint16, flags byte) []byte {
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:], sport)
	binary.BigEndian.PutUint16(l4[2:], dport)
	l4[12] = 5 << 4
	l4[13] = flags
	return ip4(src, dst, protoTCP, l4)
}

func udp(src, dst netip.Addr, sport, dport uint16) []byte {
	l4 := make([]byte, 8)
	binary.BigEndian.PutUint16(l4[0:], sport)
	binary.BigEndian.PutUint16(l4[2:], dport)
	return ip4(src, dst, protoUDP, l4)
}

func icmpEcho(src, dst netip.Addr, typ byte, id uint16) []byte {
	l4 := make([]byte, 8)
	l4[0] = typ
	binary.BigEndian.PutUint16(l4[4:], id)
	return ip4(src, dst, protoICMP, l4)
}

const (
	syn    = 0x02
	synack = 0x12
	ack    = 0x10
)

func TestNewConnections(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	f.SetRules(rules)
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"core ssh syn", tcp(core, self, 40000, 22, syn), true},
		{"core ssh continues", tcp(core, self, 40000, 22, ack), true},
		{"core other port", tcp(core, self, 40001, 80, syn), false},
		{"core dns", udp(core, self, 5353, 53), true},
		{"edge ssh syn", tcp(edge, self, 40000, 22, syn), false},
		{"edge bare ack (no flow)", tcp(edge, self, 40000, 22, ack), false},
		{"core ping", icmpEcho(core, self, 8, 7), true},
		{"edge ping", icmpEcho(edge, self, 8, 7), false},
		{"edge unsolicited echo reply", icmpEcho(edge, self, 0, 9), false},
		{"garbage", []byte{0x45, 0, 0}, false},
	}
	for _, c := range cases {
		if got := f.Inbound(c.pkt); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	if f.Dropped() == 0 {
		t.Fatal("drops not counted")
	}
}

// Trust flows downhill: this node may open connections to edge, and edge's
// replies come back even though edge can't open anything.
func TestRepliesToOutbound(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	f.SetRules(rules)
	f.Outbound(tcp(self, edge, 50000, 443, syn))
	if !f.Inbound(tcp(edge, self, 443, 50000, synack)) {
		t.Fatal("reply to our connection dropped")
	}
	if f.Inbound(tcp(edge, self, 443, 50001, synack)) {
		t.Fatal("reply to a connection we never opened accepted")
	}
	f.Outbound(icmpEcho(self, edge, 8, 42))
	if !f.Inbound(icmpEcho(edge, self, 0, 42)) || f.Inbound(icmpEcho(edge, self, 0, 43)) {
		t.Fatal("echo reply tracking wrong")
	}
	f.Outbound(udp(self, edge, 6000, 53))
	if !f.Inbound(udp(edge, self, 53, 6000)) {
		t.Fatal("udp reply dropped")
	}
}

func TestFlowExpiryAndRuleChange(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	now := time.Unix(1000, 0)
	f.now = func() time.Time { return now }
	f.SetRules(rules)
	f.Outbound(udp(self, edge, 6000, 53))
	now = now.Add(udpTimeout + time.Second)
	if f.Inbound(udp(edge, self, 53, 6000)) {
		t.Fatal("expired flow accepted")
	}
	// Rules removed: flows the peer opened are cut, new ones refused, and
	// flows this node opened continue.
	if !f.Inbound(tcp(core, self, 41000, 22, syn)) || !f.Inbound(udp(core, self, 5000, 53)) {
		t.Fatal("setup")
	}
	f.Outbound(tcp(self, core, 42000, 443, syn))
	f.SetRules(nil)
	if f.Inbound(tcp(core, self, 41000, 22, ack)) {
		t.Fatal("established inbound tcp flow survived the rule change")
	}
	if f.Inbound(udp(core, self, 5000, 53)) {
		t.Fatal("established inbound udp flow survived the rule change")
	}
	if f.Inbound(tcp(core, self, 41001, 22, syn)) {
		t.Fatal("new connection after rules removed")
	}
	if !f.Inbound(tcp(core, self, 443, 42000, synack)) {
		t.Fatal("our own connection cut by the rule change")
	}
	// The local server still answering doesn't re-open the revoked flows.
	f.Outbound(tcp(self, core, 22, 41000, ack))
	f.Outbound(udp(self, core, 53, 5000))
	if f.Inbound(tcp(core, self, 41000, 22, ack)) || f.Inbound(udp(core, self, 5000, 53)) {
		t.Fatal("revoked flow re-opened by our replies")
	}
	// Access granted again: the tuple works again.
	f.SetRules(rules)
	if !f.Inbound(udp(core, self, 5000, 53)) {
		t.Fatal("flow not restored when the rule came back")
	}
}

func TestDestinationMustBeLocal(t *testing.T) {
	f := newFilter()
	f.SetRules(rules)
	if f.Inbound(tcp(core, self, 40000, 22, syn)) {
		t.Fatal("accepted before the local address is known")
	}
	f.SetLocal(self)
	other := netip.MustParseAddr("172.17.0.2") // e.g. a container the host forwards to
	if f.Inbound(tcp(core, other, 40000, 22, syn)) || f.Inbound(udp(core, other, 5000, 53)) || f.Inbound(icmpEcho(core, other, 8, 1)) {
		t.Fatal("packet to a non-local address accepted")
	}
	f.Outbound(udp(self, edge, 6000, 53))
	if f.Inbound(udp(edge, other, 53, 6000)) {
		t.Fatal("reply-shaped packet to a non-local address accepted")
	}
	if !f.Inbound(tcp(core, self, 40000, 22, syn)) {
		t.Fatal("packet to the mesh address dropped")
	}
	// The address changes: flows to the old one go.
	f.Outbound(tcp(self, edge, 50000, 443, syn))
	newSelf := netip.MustParseAddr("10.97.0.9")
	f.SetLocal(newSelf)
	if f.Inbound(tcp(edge, self, 443, 50000, ack)) {
		t.Fatal("flow to the old address survived")
	}
}

func TestTCPLifecycle(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	now := time.Unix(1000, 0)
	f.now = func() time.Time { return now }
	f.SetRules(rules)

	// RST ends the flow at once.
	f.Inbound(tcp(core, self, 40000, 22, syn))
	f.Inbound(tcp(core, self, 40000, 22, 0x04|ack))
	if f.Inbound(tcp(core, self, 40000, 22, ack)) {
		t.Fatal("flow survived RST")
	}
	f.Outbound(tcp(self, edge, 50000, 443, syn))
	f.Outbound(tcp(self, edge, 50000, 443, 0x04))
	if f.Inbound(tcp(edge, self, 443, 50000, ack)) {
		t.Fatal("outbound flow survived our RST")
	}

	// FIN: the close handshake passes, then the entry ends soon.
	f.Inbound(tcp(core, self, 40001, 22, syn))
	f.Inbound(tcp(core, self, 40001, 22, 0x01|ack))
	f.Outbound(tcp(self, core, 22, 40001, ack))
	f.Outbound(tcp(self, core, 22, 40001, 0x01|ack))
	if !f.Inbound(tcp(core, self, 40001, 22, ack)) {
		t.Fatal("final ACK dropped")
	}
	now = now.Add(closingTimeout + time.Second)
	if f.Inbound(tcp(core, self, 40001, 22, ack)) {
		t.Fatal("closed flow lived on")
	}

	// The remote side alone doesn't keep an entry alive.
	f.Inbound(tcp(core, self, 40002, 22, syn))
	for range 20 {
		now = now.Add(tcpTimeout / 10)
		f.Inbound(tcp(core, self, 40002, 22, ack))
	}
	if f.Inbound(tcp(core, self, 40002, 22, ack)) {
		t.Fatal("remote packets alone kept the flow alive")
	}
	// ...but this node's packets do, once the handshake is complete.
	f.Inbound(tcp(core, self, 40003, 22, syn))
	f.Outbound(tcp(self, core, 22, 40003, synack))
	f.Inbound(tcp(core, self, 40003, 22, ack))
	for range 20 {
		now = now.Add(tcpTimeout / 10)
		f.Outbound(tcp(self, core, 22, 40003, ack))
	}
	if !f.Inbound(tcp(core, self, 40003, 22, ack)) {
		t.Fatal("flow with local traffic expired")
	}

	// A mid-stream packet from this node opens nothing.
	f.Outbound(tcp(self, edge, 51000, 443, ack))
	if f.Inbound(tcp(edge, self, 443, 51000, ack)) {
		t.Fatal("mid-stream outbound packet opened a flow")
	}
}

// A bare SYN on a tuple with an entry is checked against the rules.
func TestSYNRechecked(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	f.SetRules(rules)
	if !f.Inbound(tcp(core, self, 40000, 22, syn)) {
		t.Fatal("setup")
	}
	narrow := []api.InboundRule{{Peer: "core", Sources: rules[0].Sources, Ports: []model.PortRange{{Proto: "udp", From: 53, To: 53}}}}
	f.SetRules(narrow)
	if f.Inbound(tcp(core, self, 40000, 22, syn)) {
		t.Fatal("SYN on a known tuple bypassed the rules")
	}
}

// One peer filling the table only pushes out its own flows.
func TestEvictionPerPeer(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	f.SetRules(rules)
	f.Outbound(tcp(self, edge, 50000, 443, syn)) // someone else's flow
	if !f.Inbound(tcp(core, self, 1, 22, syn)) {
		t.Fatal("setup")
	}
	for i := range maxFlows {
		f.Inbound(udp(core, self, uint16(1000+i%60000), 53))
		f.Inbound(tcp(core, self, uint16(2+i%60000), 22, syn))
	}
	if n := f.peers[core].in.Len(); n > maxFlowsPerPeer {
		t.Fatalf("peer holds %d flows, cap %d", n, maxFlowsPerPeer)
	}
	if !f.Inbound(tcp(edge, self, 443, 50000, synack)) {
		t.Fatal("another peer's flow was evicted")
	}
	if f.Inbound(tcp(core, self, 1, 22, ack)) {
		t.Fatal("the flooding peer's oldest flow was not the one evicted")
	}
	if len(f.flows) != f.peers[core].in.Len()+f.peers[edge].sent() || f.nIn != f.peers[core].in.Len() || f.nOut != 1 {
		t.Fatalf("flow table (%d; %d in, %d out) and peer lists disagree", len(f.flows), f.nIn, f.nOut)
	}
}

// When the table is full, the largest peer gives way.
func TestEvictionGlobal(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	var rs []api.InboundRule
	n := maxFlows/maxFlowsPerPeer + 1
	for i := range n {
		a := netip.AddrFrom4([4]byte{10, 96, 1, byte(i)})
		rs = append(rs, api.InboundRule{Sources: []netip.Prefix{netip.PrefixFrom(a, 32)}, Ports: []model.PortRange{{Proto: "udp", From: 1, To: 65535}}})
	}
	f.SetRules(rs)
	for i := range n - 1 {
		a := netip.AddrFrom4([4]byte{10, 96, 1, byte(i)})
		for p := range maxFlowsPerPeer {
			f.Inbound(udp(a, self, uint16(1+p), 53))
		}
	}
	if len(f.flows) != maxFlows {
		t.Fatalf("table holds %d, want %d", len(f.flows), maxFlows)
	}
	last := netip.AddrFrom4([4]byte{10, 96, 1, byte(n - 1)})
	if !f.Inbound(udp(last, self, 7, 53)) {
		t.Fatal("new peer refused on a full table")
	}
	if len(f.flows) > maxFlows {
		t.Fatalf("table over its cap: %d", len(f.flows))
	}
}

func TestFragmentsDropped(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	f.SetRules(rules)
	p := udp(core, self, 5353, 53)
	binary.BigEndian.PutUint16(p[6:], 0x0010) // fragment offset != 0
	if f.Inbound(p) {
		t.Fatal("non-first fragment accepted")
	}
	// Nor the first, which has the ports and nothing to be put together with:
	// not to a port the rules allow, not as an answer, not through an exit.
	first := func(p []byte) []byte {
		p = slices.Clone(p)
		binary.BigEndian.PutUint16(p[6:], 0x2000) // more fragments
		return p
	}
	if whole := udp(core, self, 5353, 53); f.Inbound(first(whole)) || !f.Inbound(whole) {
		t.Fatal("a first fragment to an allowed port was accepted, or the whole packet was not")
	}
	// What this node sends in fragments still leaves, and its answer comes in.
	later := udp(self, core, 0, 0)
	binary.BigEndian.PutUint16(later[6:], 0x0010)
	if !f.OutboundAllowed(first(udp(self, core, 40000, 9999))) || !f.OutboundAllowed(later) {
		t.Fatal("this node's own fragments are held back")
	}
	if answer := udp(core, self, 9999, 40000); f.Inbound(first(answer)) || !f.Inbound(answer) {
		t.Fatal("an answer's first fragment was accepted, or the whole answer was not")
	}
	// "Don't fragment" is another bit.
	df := udp(core, self, 5353, 53)
	binary.BigEndian.PutUint16(df[6:], 0x4000)
	if !f.Inbound(df) {
		t.Fatal("a whole packet with DF set was dropped")
	}
}

func TestSaveRestore(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	f := newFilter()
	f.now = clock
	f.SetLocal(self)
	f.SetRules(rules)
	// core opened tcp/22 here; this node opened tcp/443 on edge.
	if !f.Inbound(tcp(core, self, 40000, 22, syn)) {
		t.Fatal("allowed SYN dropped")
	}
	f.Outbound(tcp(self, core, 22, 40000, synack))
	f.Outbound(tcp(self, edge, 50000, 443, syn))
	if !f.Inbound(tcp(edge, self, 443, 50000, synack)) {
		t.Fatal("reply dropped")
	}
	b := f.Save()

	// The next daemon: nothing passes on the saved table's word alone.
	now = now.Add(2 * time.Second)
	g := newFilter()
	g.now = clock
	if n := g.Restore(b, time.Minute); n != 2 {
		t.Fatalf("restored %d flows, want 2", n)
	}
	if g.Inbound(tcp(edge, self, 443, 50000, ack)) {
		t.Fatal("passed before the local address is known")
	}
	g.SetLocal(self)
	if !g.Inbound(tcp(edge, self, 443, 50000, ack)) {
		t.Fatal("reply on a connection this node opened was cut by the restart")
	}
	if g.Inbound(tcp(core, self, 40000, 22, ack)) {
		t.Fatal("a connection the remote side opened passed before the rules judged it")
	}
	g.SetRules(rules)
	if !g.Inbound(tcp(core, self, 40000, 22, ack)) {
		t.Fatal("allowed inbound connection was cut by the restart")
	}
	if g.Inbound(tcp(core, self, 40001, 22, ack)) {
		t.Fatal("mid-stream packet of an unknown connection passed")
	}

	// Rules that no longer allow it: the restored flow stays shut, and
	// this node's own packets don't re-open it.
	h := newFilter()
	h.now = clock
	h.Restore(b, time.Minute)
	h.SetLocal(self)
	h.SetRules(nil)
	h.Outbound(tcp(self, core, 22, 40000, ack))
	if h.Inbound(tcp(core, self, 40000, 22, ack)) {
		t.Fatal("restored inbound flow passed without a rule")
	}
	if !h.Inbound(tcp(edge, self, 443, 50000, ack)) {
		t.Fatal("outbound flow needs no rule")
	}

	// Refused: a stale table, a table into a filter in use, garbage.
	old := newFilter()
	old.now = func() time.Time { return now.Add(time.Hour) }
	if n := old.Restore(b, time.Minute); n != 0 {
		t.Fatalf("restored %d flows from a stale table", n)
	}
	if n := g.Restore(b, time.Minute); n != 0 {
		t.Fatalf("restored %d flows into a filter in use", n)
	}
	if n := newFilter().Restore([]byte("{"), time.Minute); n != 0 {
		t.Fatal("restored garbage")
	}
}

func TestRestoreKeepsExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	f := newFilter()
	f.now = clock
	f.SetLocal(self)
	f.SetRules(rules)
	f.Inbound(udp(core, self, 5353, 53))
	f.Outbound(udp(self, core, 53, 5353))
	now = now.Add(udpTimeout - 10*time.Second)
	b := f.Save()
	g := newFilter()
	g.now = clock
	g.Restore(b, time.Minute)
	g.SetLocal(self)
	g.SetRules([]api.InboundRule{{Peer: "core", Sources: rules[0].Sources, Ports: []model.PortRange{{Proto: "udp", From: 53, To: 53}}}})
	// A forged far-off expiry is not taken.
	forged := []byte(`{"at":"` + now.Format(time.RFC3339) + `","flows":[{"proto":6,"remote":"10.98.0.2:1","local":"10.97.0.2:2","exp":"` + now.Add(24*time.Hour).Format(time.RFC3339) + `"}]}`)
	if n := newFilter().Restore(forged, time.Minute); n != 0 {
		t.Fatalf("took %d flows with an impossible expiry", n)
	}
	now = now.Add(11 * time.Second)
	g.SetRules(nil) // no rule would re-admit it as new
	if g.Inbound(udp(core, self, 5353, 53)) {
		t.Fatal("restored flow outlived its expiry")
	}
}

// icmpError is an ICMP error (type 3: destination unreachable) from src
// that quotes the start of a packet.
func icmpError(src, dst netip.Addr, quoted []byte) []byte {
	l4 := make([]byte, 8, 8+28)
	l4[0], l4[1] = 3, 3
	return ip4(src, dst, protoICMP, append(l4, quoted[:min(len(quoted), 28)]...))
}

// A peer that may open nothing gets no ICMP in, whatever this node sends it,
// except the reply to this node's own echo request and errors about this
// node's own packets.
func TestICMPOnlyAnswersWhatWasSent(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	f.SetRules(rules)
	const echoReq, echoReply, timestamp = 8, 0, 13

	// This node talks UDP to edge; a late reply finds the socket closed and
	// the OS answers with port unreachable (identifier bytes zero).
	f.Outbound(udp(self, edge, 40000, 53))
	if !f.Inbound(udp(edge, self, 53, 40000)) {
		t.Fatal("UDP reply dropped")
	}
	f.Outbound(icmpError(self, edge, udp(edge, self, 53, 40000)))
	for _, typ := range []byte{echoReq, echoReply, timestamp} {
		if f.Inbound(icmpEcho(edge, self, typ, 0)) {
			t.Fatalf("an outbound ICMP error let ICMP type %d in", typ)
		}
	}

	// An error about this node's own packet passes, from that peer only.
	if !f.Inbound(icmpError(edge, self, udp(self, edge, 40000, 53))) {
		t.Fatal("ICMP error about a live flow dropped")
	}
	if f.Inbound(icmpError(edge, self, udp(self, edge, 40001, 53))) {
		t.Fatal("ICMP error about an unknown flow passed")
	}
	if f.Inbound(icmpError(core, self, udp(self, edge, 40000, 53))) {
		t.Fatal("ICMP error about another peer's flow passed")
	}
	if f.Inbound(icmpError(edge, self, nil)) {
		t.Fatal("ICMP error quoting nothing passed")
	}

	// This node pings edge with identifier 7: only that reply comes back.
	f.Outbound(icmpEcho(self, edge, echoReq, 7))
	if !f.Inbound(icmpEcho(edge, self, echoReply, 7)) {
		t.Fatal("echo reply dropped")
	}
	if f.Inbound(icmpEcho(edge, self, echoReply, 8)) {
		t.Fatal("echo reply with another identifier passed")
	}
	if f.Inbound(icmpEcho(edge, self, echoReq, 7)) {
		t.Fatal("pinging a peer let it ping back")
	}
	if f.Inbound(icmpEcho(edge, self, timestamp, 7)) {
		t.Fatal("pinging a peer let another ICMP type in")
	}
	// Identifier 0 in both directions is one key: still no way in.
	f.Outbound(icmpEcho(self, edge, echoReq, 0))
	if f.Inbound(icmpEcho(edge, self, echoReq, 0)) {
		t.Fatal("pinging a peer with identifier 0 let it ping back")
	}

	// core has a rule, so it may ping; its ping doesn't admit echo replies
	// this node never asked for.
	if !f.Inbound(icmpEcho(core, self, echoReq, 9)) {
		t.Fatal("allowed echo request dropped")
	}
	f.Outbound(icmpEcho(self, core, echoReply, 9))
	if f.Inbound(icmpEcho(core, self, echoReply, 9)) {
		t.Fatal("unsolicited echo reply passed")
	}
	if !f.Inbound(icmpEcho(core, self, echoReq, 9)) {
		t.Fatal("second echo request of a tracked ping dropped")
	}
	// An echo reply this node sends without a tracked request starts nothing.
	f.Outbound(icmpEcho(self, edge, echoReply, 11))
	if f.Inbound(icmpEcho(edge, self, echoReq, 11)) {
		t.Fatal("an outbound echo reply opened a flow")
	}
}

// A connection the remote side opened is established only once it
// completes the handshake: a SYN answered by this node's SYN-ACK, and
// nothing after, is half-open and ends after openingTimeout however long
// this node keeps answering.
func TestHalfOpenInboundExpiresSoon(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	now := time.Unix(1000, 0)
	f.now = func() time.Time { return now }
	f.SetRules(rules)

	if !f.Inbound(tcp(core, self, 41000, 22, syn)) {
		t.Fatal("SYN dropped")
	}
	f.Outbound(tcp(self, core, 22, 41000, synack))
	now = now.Add(openingTimeout + time.Second)
	f.Outbound(tcp(self, core, 22, 41000, synack)) // retransmitted
	now = now.Add(openingTimeout + time.Second)
	if f.Inbound(tcp(core, self, 41000, 22, ack)) {
		t.Fatal("a half-open connection outlived the opening timeout")
	}

	// Completed: the long lifetime from this node's next packet.
	f.Inbound(tcp(core, self, 41001, 22, syn))
	f.Outbound(tcp(self, core, 22, 41001, synack))
	if !f.Inbound(tcp(core, self, 41001, 22, ack)) {
		t.Fatal("final ACK dropped")
	}
	f.Outbound(tcp(self, core, 22, 41001, ack))
	now = now.Add(tcpTimeout + time.Hour)
	if !f.Inbound(tcp(core, self, 41001, 22, ack)) {
		t.Fatal("an established connection expired early")
	}
}

// The filter reads the clock once per packet it tracks, and a packet never
// sees the time read for the one before it.
func TestClockReadOncePerPacket(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	f.SetRules(rules)
	reads, t0 := 0, time.Now()
	f.now = func() time.Time { reads++; return t0.Add(time.Duration(reads) * time.Second) }
	packets := []struct {
		in  bool
		pkt []byte
	}{
		{false, tcp(self, edge, 50000, 443, syn)},
		{true, tcp(edge, self, 443, 50000, synack)},
		{false, tcp(self, edge, 50000, 443, ack)},
		{true, tcp(edge, self, 443, 50000, ack)},
		{true, udp(core, self, 40000, 53)},
		{false, udp(self, core, 53, 40000)},
		{true, tcp(edge, self, 443, 50000, 0x11)}, // FIN+ACK
	}
	for i, p := range packets {
		before := reads
		if p.in {
			if !f.Inbound(p.pkt) {
				t.Fatalf("packet %d dropped", i)
			}
		} else {
			f.Outbound(p.pkt)
		}
		if reads-before != 1 {
			t.Fatalf("packet %d read the clock %d times", i, reads-before)
		}
	}
}

// The pinhole is for one address, one port and a time, and what came through it
// ends with it.
func TestPinhole(t *testing.T) {
	f := newFilter()
	now := time.Now()
	f.now = func() time.Time { return now }
	f.SetLocal(self)
	f.SetRules(rules)
	at := netip.AddrPortFrom(self, 50100)
	open := func(from netip.Addr, sport, dport uint16) bool { return f.Inbound(tcp(from, self, sport, dport, syn)) }
	if open(edge, 40000, 50100) {
		t.Fatal("open before")
	}
	f.SetPinhole(edge, at, now.Add(time.Second))
	if !open(edge, 40001, 50100) || !f.Inbound(tcp(edge, self, 40001, 50100, ack)) {
		t.Fatal("not open")
	}
	if open(edge, 40002, 50101) || open(edge, 40002, 22) || open(core, 40002, 50100) || f.Inbound(udp(edge, self, 40002, 50100)) {
		t.Fatal("open for more than it is for")
	}
	f.SetRules(rules) // (a new map during the test)
	if !f.Inbound(tcp(edge, self, 40001, 50100, ack)) {
		t.Fatal("new rules ended it")
	}
	f.SetPinhole(netip.Addr{}, netip.AddrPort{}, time.Time{})
	if open(edge, 40003, 50100) || f.Inbound(tcp(edge, self, 40001, 50100, ack)) {
		t.Fatal("open after it was closed")
	}
	if !open(core, 40004, 22) {
		t.Fatal("the rules don't hold any more")
	}
	f.SetPinhole(edge, at, now.Add(time.Second))
	now = now.Add(time.Second)
	if open(edge, 40005, 50100) {
		t.Fatal("open after its time")
	}
	// What the rules allow is not ended with it.
	ssh := netip.AddrPortFrom(self, 22)
	f.SetPinhole(core, ssh, now.Add(time.Second))
	if !open(core, 40006, 22) {
		t.Fatal("ssh")
	}
	f.SetPinhole(netip.Addr{}, netip.AddrPort{}, time.Time{})
	if !f.Inbound(tcp(core, self, 40006, 22, ack)) {
		t.Fatal("a connection of the rules' ended with the pinhole")
	}
}
