// SPDX-License-Identifier: BSD-2-Clause

package filter

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// consistent checks the table's books: every flow is in the list its kind
// says, and the counts are the lists'.
func consistent(t *testing.T, f *Filter) {
	t.Helper()
	in, out := 0, 0
	for a, h := range f.peers {
		if h.in.Len()+h.sent() == 0 {
			t.Errorf("an empty holder for %v", a)
		}
		in, out = in+h.in.Len(), out+h.sent()
	}
	if in != f.nIn || out != f.nOut || in+out+f.far.sent() != len(f.flows) || f.far.in.Len() != 0 {
		t.Errorf("%d flows; lists: %d in, %d out, %d far; counts: %d in, %d out", len(f.flows), in, out, f.far.sent(), f.nIn, f.nOut)
	}
	for _, fl := range f.flows {
		want := &fl.holder.unanswered
		switch {
		case fl.inbound:
			want = &fl.holder.in
		case fl.in:
			want = &fl.holder.answered
		}
		if fl.list != want {
			t.Errorf("flow %+v is in the wrong list", fl.key)
		}
	}
}

// What a local sender sends costs the peers none of their connections into
// this node: not to addresses nobody holds, which start no
// flow at all; not to the peers themselves, whose flows of this node's
// making have a budget of their own; and not to the internet through an
// exit node, which has another.
func TestLocalSenderCannotEvictPeersFlows(t *testing.T) {
	f := New()
	f.SetLocal(self)
	f.SetRules(rules)
	var peers []netip.Addr
	for i := range maxFlows/maxFlowsPerPeer + 2 {
		peers = append(peers, netip.AddrFrom4([4]byte{10, 96, 3, byte(i + 1)}))
	}
	f.SetPeers(append(hosts(append(peers, core, edge)...), ExitRoutes([]netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")})...))
	// core has three established connections into this node, and this node
	// one to edge.
	ports := []uint16{40001, 40002, 40003}
	for _, sp := range ports {
		if !f.Inbound(tcp(core, self, sp, 22, syn)) || !f.OutboundAllowed(tcp(self, core, 22, sp, synack)) || !f.Inbound(tcp(core, self, sp, 22, ack)) {
			t.Fatal("setup: core's connection refused")
		}
	}
	if !f.OutboundAllowed(tcp(self, edge, 50000, 443, syn)) || !f.Inbound(tcp(edge, self, 443, 50000, synack)) {
		t.Fatal("setup: the connection to edge")
	}
	established := func(when string) {
		t.Helper()
		for _, sp := range ports {
			if !f.Inbound(tcp(core, self, sp, 22, ack)) {
				t.Fatalf("%s: core's connection from port %d was pushed out", when, sp)
			}
		}
		if !f.Inbound(tcp(edge, self, 443, 50000, ack)) {
			t.Fatalf("%s: the answered connection to edge was pushed out", when)
		}
		consistent(t, f)
	}

	// One datagram to every address of a mesh range that no peer holds.
	before := len(f.flows)
	for i := range maxFlows + 16 {
		dst := netip.AddrFrom4([4]byte{10, 99, byte(i >> 8), byte(i)})
		if !f.OutboundAllowed(udp(self, dst, 5000, 9)) {
			t.Fatal("a packet to an address without a peer was held back (the device drops it)")
		}
	}
	if len(f.flows) != before {
		t.Fatalf("%d flows toward addresses nobody holds", len(f.flows)-before)
	}
	established("after datagrams to addresses without a peer")

	// As many as the table takes to the peers themselves, core included.
	for _, p := range append(peers, core) {
		for i := range maxFlowsPerPeer + 8 {
			f.OutboundAllowed(udp(self, p, uint16(1024+i), 9))
		}
	}
	if f.nOut > maxFlows || f.peers[core].sent() > maxFlowsPerPeer || f.nIn != len(ports) {
		t.Fatalf("%d flows to peers (%d to core), %d from them", f.nOut, f.peers[core].sent(), f.nIn)
	}
	established("after datagrams to every peer")

	// And to the internet, through the exit node.
	for i := range maxFlows + 16 {
		f.OutboundAllowed(udp(self, netip.AddrFrom4([4]byte{93, 184, byte(i >> 8), byte(i)}), 5000, 9))
	}
	f.OutboundAllowed(udp(self, netip.MustParseAddr("93.185.0.1"), 5000, 9))
	if n := f.far.sent(); n != maxFlows {
		t.Fatalf("%d flows beyond the peers, want the budget of %d", n, maxFlows)
	}
	established("after datagrams to the internet")
	// (The answers are taken from where the flows lead.)
	if !f.Inbound(udp(netip.MustParseAddr("93.185.0.1"), self, 9, 5000)) {
		t.Fatal("the answer to a flow through the exit node was dropped")
	}
	if f.Inbound(udp(netip.MustParseAddr("10.99.0.7"), self, 9, 5000)) {
		t.Fatal("an answer from an address without a peer was taken")
	}
}

// Among the flows this node opened, the ones nobody answered give way
// first: filling a peer's share with them pushes out none that the peer
// answered.
func TestUnansweredFlowsGiveWayFirst(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	if !f.OutboundAllowed(udp(self, core, 7000, 53)) || !f.Inbound(udp(core, self, 53, 7000)) {
		t.Fatal("setup")
	}
	for i := range 3 * maxFlowsPerPeer {
		f.OutboundAllowed(udp(self, core, uint16(10000+i), 9))
	}
	if n := f.peers[core].sent(); n != maxFlowsPerPeer {
		t.Fatalf("%d flows to the peer, cap %d", n, maxFlowsPerPeer)
	}
	if !f.Inbound(udp(core, self, 53, 7000)) {
		t.Fatal("the answered flow gave way to unanswered ones")
	}
	// A new connection on the tuple is unanswered again.
	if !f.OutboundAllowed(tcp(self, core, 7001, 22, syn)) || !f.Inbound(tcp(core, self, 22, 7001, synack)) || !f.OutboundAllowed(tcp(self, core, 7001, 22, ack)) {
		t.Fatal("setup: a connection to the peer")
	}
	fl := f.flows[flowKey{protoTCP, netip.AddrPortFrom(core, 22), netip.AddrPortFrom(self, 7001)}]
	if fl == nil || fl.list != &fl.holder.answered {
		t.Fatal("an answered connection is not among the answered")
	}
	f.OutboundAllowed(tcp(self, core, 7001, 22, syn))
	if fl.list != &fl.holder.unanswered {
		t.Fatal("a connection opened anew on its tuple is still among the answered")
	}
	consistent(t, f)
}

// Only this node's own packets go into the mesh: one the
// host forwarded from elsewhere is dropped and starts no flow. An exit
// node forwards back to its clients, from outside the mesh, while it is
// open; that starts no flow either.
func TestOutboundSourceIsThisNodes(t *testing.T) {
	f := newFilter()
	f.SetLocal(self)
	f.SetRules(rules)
	lan, public := netip.MustParseAddr("192.0.2.50"), netip.MustParseAddr("198.51.100.7")
	client := core
	foreign := [][]byte{
		tcp(lan, core, 40000, 22, syn),
		udp(public, core, 53, 40000),
		udp(edge, core, 53, 40000), // another node's address
		icmpEcho(lan, core, 8, 1),
		ip4(lan, core, 47, make([]byte, 16)), // a protocol the filter does not track
	}
	frag := udp(lan, core, 1, 2)
	binary.BigEndian.PutUint16(frag[6:], 0x0010)
	foreign = append(foreign, frag)
	for i, pkt := range foreign {
		if f.OutboundAllowed(pkt) {
			t.Errorf("packet %d from an address that is not this node's was sent on", i)
		}
	}
	if len(f.flows) != 0 {
		t.Fatalf("%d flows from packets that were not this node's", len(f.flows))
	}
	own := ip4(self, core, 47, make([]byte, 16))
	if !f.OutboundAllowed(own) || !f.OutboundAllowed(tcp(self, core, 40000, 22, syn)) {
		t.Fatal("this node's own packets were held back")
	}

	// As an exit node for client.
	f.SetExit(Exit{Clients: []netip.Addr{client}, Mesh: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}})
	if f.OutboundAllowed(udp(public, client, 53, 40000)) {
		t.Fatal("forwarded to a client before the exit was open")
	}
	f.SetExitOpen(true)
	n := len(f.flows)
	for name, c := range map[string]struct {
		pkt  []byte
		want bool
	}{
		"an answer from the internet to a client":    {udp(public, client, 53, 40000), true},
		"an error from a router on the way":          {udp(netip.MustParseAddr("100.64.0.1"), client, 53, 40000), true},
		"from the internet to a node not a client":   {udp(public, edge, 53, 40000), false},
		"from a mesh address, forwarded to a client": {udp(edge, client, 53, 40000), false},
	} {
		if got := f.OutboundAllowed(c.pkt); got != c.want {
			t.Errorf("%s: sent on %v, want %v", name, got, c.want)
		}
	}
	if len(f.flows) != n {
		t.Fatal("what an exit node forwards started a flow")
	}
	consistent(t, f)
}

// A table saved by a daemon is taken by the next before it knows its
// peers; the flows this node opened are then held with those beyond the
// peers, and work as before.
func TestRestoreBeforeThePeersAreKnown(t *testing.T) {
	a := newFilter()
	a.SetLocal(self)
	a.SetRules(rules)
	if !a.Inbound(tcp(core, self, 40001, 22, syn)) || !a.OutboundAllowed(tcp(self, core, 22, 40001, synack)) || !a.Inbound(tcp(core, self, 40001, 22, ack)) ||
		!a.OutboundAllowed(tcp(self, edge, 50000, 443, syn)) || !a.Inbound(tcp(edge, self, 443, 50000, synack)) || !a.OutboundAllowed(udp(self, edge, 50001, 53)) {
		t.Fatal("setup")
	}
	b := New()
	if n := b.Restore(a.Save(), tcpTimeout); n != 3 {
		t.Fatalf("%d flows restored, want 3", n)
	}
	b.SetLocal(self)
	b.SetRules(rules)
	b.SetPeers(hosts(core, edge))
	consistent(t, b)
	if b.nIn != 1 || b.nOut != 0 || b.far.answered.Len() != 1 || b.far.unanswered.Len() != 1 {
		t.Fatalf("restored: %d in, %d out, %d+%d far", b.nIn, b.nOut, b.far.answered.Len(), b.far.unanswered.Len())
	}
	if !b.Inbound(tcp(core, self, 40001, 22, ack)) || !b.Inbound(tcp(edge, self, 443, 50000, ack)) || !b.Inbound(udp(edge, self, 53, 50001)) {
		t.Fatal("a restored flow passes nothing")
	}
	consistent(t, b)
}
