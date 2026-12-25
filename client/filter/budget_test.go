// SPDX-License-Identifier: BSD-2-Clause

package filter

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
)

// consistent checks the table's books: every flow is in the list its kind
// says, and the counts are the lists'.
func consistent(t *testing.T, f *Filter) {
	t.Helper()
	in, out := 0, 0
	for a, h := range f.peers {
		if h.received()+h.sent() == 0 {
			t.Errorf("an empty holder for %v", a)
		}
		in, out = in+h.received(), out+h.sent()
	}
	if in != f.nIn || out != f.nOut || in+out+f.far.sent() != len(f.flows) || f.far.received() != 0 {
		t.Errorf("%d flows; lists: %d in, %d out, %d far; counts: %d in, %d out", len(f.flows), in, out, f.far.sent(), f.nIn, f.nOut)
	}
	for _, fl := range f.flows {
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

// A share full of connections that are closed is as good as an empty one:
// connections opened at once are all answered, and an open one stays, however
// long it has been silent. What has expired is out of the way as well, a
// lookup's flow for one, which nothing ends.
func TestClosedFlowsGiveWayFirst(t *testing.T) {
	const ack, fin = 0x10, 0x11
	for _, inbound := range []bool{false, true} {
		for _, later := range []time.Duration{0, 2 * closingTimeout} {
			f, now := newFilter(), time.Now()
			f.SetLocal(self)
			f.SetRules(rules)
			f.now = func() time.Time { return now }
			// send and answer are a packet of whoever opens the connections,
			// from port sp, and one of the other side.
			sendNo := func(sp uint16, flags byte, seq, ackNo uint32) bool {
				if inbound {
					return f.Inbound(tcpNo(core, self, sp, 22, flags, seq, ackNo, 0))
				}
				return f.OutboundAllowed(tcpNo(self, core, sp, 22, flags, seq, ackNo, 0))
			}
			answerNo := func(sp uint16, flags byte, seq, ackNo uint32) bool {
				if inbound {
					return f.OutboundAllowed(tcpNo(self, core, 22, sp, flags, seq, ackNo, 0))
				}
				return f.Inbound(tcpNo(core, self, 22, sp, flags, seq, ackNo, 0))
			}
			send := func(sp uint16, flags byte) bool { return sendNo(sp, flags, 1, 1) }
			answer := func(sp uint16, flags byte) bool { return answerNo(sp, flags, 1, 1) }
			open := func(sp uint16) bool { return send(sp, syn) && answer(sp, synack) && send(sp, ack) }
			if !open(9000) {
				t.Fatal("setup: the open connection")
			}
			for i := range 2 * maxFlowsPerPeer {
				if sp := uint16(10000 + i); !open(sp) || !sendNo(sp, fin, 1, 1) || !answerNo(sp, fin, 1, 2) || !sendNo(sp, ack, 2, 2) {
					t.Fatalf("inbound %v: connection %d", inbound, i)
				}
			}
			consistent(t, f)
			now = now.Add(later)
			for i := range uint16(100) {
				if !send(40000+i, syn) {
					t.Fatal("setup: a new connection")
				}
			}
			for i := range uint16(100) {
				if !answer(40000+i, synack) || !send(40000+i, ack) {
					t.Fatalf("inbound %v, %v after 4096 were closed: of 100 connections opened at once number %d is cut", inbound, later, i)
				}
			}
			if !answer(9000, ack) || !send(9000, ack) {
				t.Fatalf("inbound %v, %v later: an open connection was pushed out by closed ones", inbound, later)
			}
			consistent(t, f)
		}
	}

	f, now := newFilter(), time.Now()
	f.SetLocal(self)
	f.now = func() time.Time { return now }
	for i := range uint16(maxFlowsPerPeer) {
		if !f.OutboundAllowed(udp(self, core, 10000+i, 53)) || !f.Inbound(udp(core, self, 53, 10000+i)) {
			t.Fatal("setup: a lookup")
		}
	}
	now = now.Add(udpTimeout)
	f.OutboundAllowed(udp(self, core, 40000, 53))
	f.OutboundAllowed(udp(self, core, 40001, 53))
	if n := f.peers[core].sent(); n != 2 || !f.Inbound(udp(core, self, 53, 40000)) || !f.Inbound(udp(core, self, 53, 40001)) {
		t.Fatalf("of two lookups at once, long after 4096 others, one is not answered (%d flows)", n)
	}
	consistent(t, f)
}

// tcpNo is tcp with numbers and n bytes of data.
func tcpNo(src, dst netip.Addr, sport, dport uint16, flags byte, seq, ackNo uint32, n int) []byte {
	l4 := append(tcp(src, dst, sport, dport, flags)[20:], make([]byte, n)...)
	binary.BigEndian.PutUint32(l4[4:], seq)
	binary.BigEndian.PutUint32(l4[8:], ackNo)
	return ip4(src, dst, protoTCP, l4)
}

// A connection has ended once each side has acknowledged the other's FIN. Until
// then it keeps its place in a full share: what was lost before a FIN comes
// again after it, and has to be acknowledged; and so has the last FIN.
func TestFlowsEndOnceAcknowledged(t *testing.T) {
	const ack, fin = 0x10, 0x11
	for _, byPeer := range []bool{false, true} {
		f, c := idleFilter()
		// A packet of whoever opens the connection, and one of the other side.
		send := func(flags byte, seq, ackNo uint32, n int) bool {
			if byPeer {
				return f.Inbound(tcpNo(core, self, 9000, 22, flags, seq, ackNo, n))
			}
			return f.OutboundAllowed(tcpNo(self, core, 9000, 22, flags, seq, ackNo, n))
		}
		answer := func(flags byte, seq, ackNo uint32, n int) bool {
			if byPeer {
				return f.OutboundAllowed(tcpNo(self, core, 22, 9000, flags, seq, ackNo, n))
			}
			return f.Inbound(tcpNo(core, self, 22, 9000, flags, seq, ackNo, n))
		}
		next := uint16(10000)
		lookups := func(n int) {
			for range n {
				if next++; byPeer {
					f.Inbound(udp(core, self, next, 53))
					f.OutboundAllowed(udp(self, core, 53, next))
				} else {
					f.OutboundAllowed(udp(self, core, next, 53))
					f.Inbound(udp(core, self, 53, next))
				}
			}
			c.advance(10 * time.Millisecond)
		}
		there := func() bool {
			lp, rp := uint16(9000), uint16(22)
			if byPeer {
				lp, rp = rp, lp
			}
			return f.flows[flowKey{protoTCP, netip.AddrPortFrom(core, rp), netip.AddrPortFrom(self, lp)}] != nil
		}
		lookups(maxFlowsPerPeer)
		// A request with a FIN (from 1, ends at 101); of the answer's three
		// segments (from 1, ends at 3001 and a FIN) the second is lost.
		if !send(syn, 0, 0, 0) || !answer(synack, 0, 1, 0) || !send(fin, 1, 1, 100) || !answer(ack, 1, 102, 1000) || !answer(fin, 2001, 102, 1000) || !send(ack, 102, 1001, 0) {
			t.Fatal("setup")
		}
		lookups(100)
		if !answer(ack, 1001, 102, 1000) || !send(ack, 102, 3002, 0) {
			t.Fatalf("opened by peer=%v: what was lost before the second FIN doesn't get through after it", byPeer)
		}
		if !there() {
			t.Fatalf("opened by peer=%v: setup: gone before it ended", byPeer)
		}
		if lookups(1); there() {
			t.Fatalf("opened by peer=%v: a connection that has ended did not give way first", byPeer)
		}
		// Closed one after the other: the last FIN waits for its answer.
		if !send(syn, 0, 0, 0) || !answer(synack, 0, 1, 0) || !send(ack, 1, 1, 0) || !answer(fin, 1, 1, 1000) || !send(ack, 1, 1002, 0) || !send(fin, 1, 1002, 0) {
			t.Fatal("setup")
		}
		if lookups(100); !answer(ack, 1002, 2, 0) || !there() {
			t.Fatalf("opened by peer=%v: the answer to the last FIN doesn't get through", byPeer)
		}
		if lookups(1); there() {
			t.Fatalf("opened by peer=%v: a connection that has ended did not give way first", byPeer)
		}
		consistent(t, f)
	}

	// The next daemon knows only that one side had closed it, or both.
	f, c := idleFilter()
	f.OutboundAllowed(tcpNo(self, core, 9000, 22, syn, 0, 0, 0))
	f.Inbound(tcpNo(core, self, 22, 9000, synack, 0, 1, 0))
	f.OutboundAllowed(tcpNo(self, core, 9000, 22, fin, 1, 1, 0))
	b := f.Save()
	f, _ = idleFilter()
	f.now = c.now
	if n := f.Restore(b, time.Minute); n != 1 {
		t.Fatalf("setup: %d flows restored", n)
	}
	for _, fl := range f.flows {
		if !fl.closing() || fl.ended() {
			t.Fatalf("a connection closed by one side, after a restart: %+v", fl)
		}
	}
}

// A connection that only one side has closed may be busy still: a download
// whose request is sent, an upgraded connection at a gate. It keeps its place
// in a full share, against datagrams nobody answers and against the peer's
// other connections; and if the rules have cut it, its entry goes on keeping
// this node's packets back.
func TestHalfClosedFlowsKeepTheirPlace(t *testing.T) {
	for _, byPeer := range []bool{false, true} {
		for _, peersFIN := range []bool{false, true} {
			f, c := idleFilter()
			lp, rp := open(t, f, byPeer)
			if peersFIN {
				f.Inbound(tcp(core, self, rp, lp, finack))
			} else {
				f.OutboundAllowed(tcp(self, core, lp, rp, finack))
			}
			for i := range 2 * maxFlowsPerPeer {
				if p := uint16(10000 + i); byPeer {
					f.Inbound(tcp(core, self, p, 22, syn))
					f.OutboundAllowed(tcp(self, core, 22, p, synack))
					f.Inbound(tcp(core, self, p, 22, ack))
				} else {
					f.OutboundAllowed(udp(self, core, p, 9))
				}
				if i%100 == 0 {
					c.advance(10 * time.Millisecond)
					if !f.OutboundAllowed(tcp(self, core, lp, rp, pshack)) || !f.Inbound(tcp(core, self, rp, lp, pshack)) {
						t.Fatalf("opened by peer=%v, closed by peer=%v: cut after %d others", byPeer, peersFIN, i+1)
					}
				}
			}
			consistent(t, f)
		}
	}

	f, c := idleFilter()
	lp, rp := open(t, f, true)
	f.Inbound(tcp(core, self, rp, lp, finack))
	f.SetRules([]api.InboundRule{{Sources: hosts(core), Ports: []model.PortRange{{Proto: "udp", From: 53, To: 53}}}})
	for i := range 2 * maxFlowsPerPeer {
		if !f.Inbound(udp(core, self, uint16(10000+i), 53)) {
			t.Fatal("setup: a datagram the rules allow")
		}
		if i%100 == 0 {
			c.advance(10 * time.Millisecond)
			if f.OutboundAllowed(tcp(self, core, lp, rp, pshack)) {
				t.Fatalf("this node's data leaves on a connection the rules cut, after %d datagrams of the peer's", i+1)
			}
		}
	}
	consistent(t, f)
}

// In a share full of flows that are answered and have not expired (4096
// lookups within two minutes), those opened at the same moment don't push
// each other out: the one silent for longest gives way. What nobody answers
// takes a quarter of the share that way, and no more.
func TestShareFullOfAnsweredFlows(t *testing.T) {
	f, c := idleFilter()
	lookup := func(p uint16) { f.OutboundAllowed(udp(self, core, p, 53)) }
	answered := func(p uint16) bool { return f.Inbound(udp(core, self, 53, p)) }
	for i := range uint16(maxFlowsPerPeer) {
		if lookup(10000 + i); !answered(10000 + i) {
			t.Fatal("setup: a lookup")
		}
	}
	c.advance(time.Second)
	for i := range uint16(100) {
		lookup(40000 + i)
	}
	for i := range uint16(100) {
		if !answered(40000 + i) {
			t.Fatalf("of 100 lookups at once number %d is not answered", i)
		}
	}
	for i := range 3 * maxFlowsPerPeer {
		f.OutboundAllowed(udp(self, core, uint16(20000+i), 9))
	}
	if n := f.peers[core].answered.Len(); n < maxFlowsPerPeer*3/4-1 || !answered(40000) {
		t.Fatalf("%d answered flows are left of %d after a flood of datagrams nobody answers", n, maxFlowsPerPeer)
	}
	consistent(t, f)
}

// Datagrams nobody answers, ten a second, push out none of 4000 open sessions:
// what has had no answer for five seconds makes room for the next.
func TestLateUnansweredGiveWay(t *testing.T) {
	f, c := idleFilter()
	const sessions = 4000
	for i := range uint16(sessions) {
		f.OutboundAllowed(tcp(self, core, 10000+i, 22, syn))
		if !f.Inbound(tcp(core, self, 22, 10000+i, synack)) || !f.OutboundAllowed(tcp(self, core, 10000+i, 22, ack)) {
			t.Fatal("setup: a session")
		}
	}
	for i := range uint16(1200) {
		c.advance(100 * time.Millisecond)
		f.OutboundAllowed(udp(self, core, 20000+i, 9))
	}
	if n := f.peers[core].answered.Len(); n != sessions {
		t.Fatalf("%d of %d sessions are left after two minutes of datagrams nobody answers", n, sessions)
	}
	consistent(t, f)
}

// A peer can't get back to a UDP service the rules took from it by pushing out
// the entry that keeps it off (the service's next datagram would open the
// tuple again): not with flows to a port it still has, and not where it holds
// nothing but such entries. Once the service is silent for as long as a UDP
// flow lives, there is room again.
func TestCutUDPFlowsStayCut(t *testing.T) {
	only22 := []api.InboundRule{{Sources: hosts(core), Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}}}
	for _, held := range []int{1, maxFlowsPerPeer} { // UDP flows when the rules change
		f, c := idleFilter()
		for i := range held {
			if p := uint16(10000 + i); !f.Inbound(udp(core, self, p, 53)) || !f.OutboundAllowed(udp(self, core, 53, p)) {
				t.Fatal("setup")
			}
		}
		f.SetRules(only22)
		opened := 0
		for i := range 2 * maxFlowsPerPeer {
			if f.Inbound(tcp(core, self, uint16(20000+i), 22, syn)) {
				opened++
			}
			f.Inbound(icmpEcho(core, self, 8, uint16(i)))
		}
		if held == 1 && opened != 2*maxFlowsPerPeer {
			t.Fatalf("%d connections of %d the rules allow", opened, 2*maxFlowsPerPeer)
		}
		for i := range held {
			if p := uint16(10000 + i); f.OutboundAllowed(udp(self, core, 53, p)) || f.Inbound(udp(core, self, p, 53)) {
				t.Fatalf("%d flows were cut: number %d is open again", held, i)
			}
		}
		consistent(t, f)
		c.advance(udpTimeout)
		if !f.Inbound(tcp(core, self, 9000, 22, syn)) {
			t.Fatal("no room for a connection the rules allow, though the cut flows have expired")
		}
		consistent(t, f)
		// Given back, the service answers as before.
		f.SetRules(rules)
		if !f.Inbound(udp(core, self, 10000, 53)) || !f.OutboundAllowed(udp(self, core, 53, 10000)) {
			t.Fatal("the service is not back with the rule")
		}
		consistent(t, f)
	}
}

// A table full of flows the rules have cut has no room for anyone's until they
// expire.
func TestTableFullOfCutFlows(t *testing.T) {
	f, c := idleFilter()
	var peers []netip.Addr
	for i := range maxFlows / maxFlowsPerPeer {
		peers = append(peers, netip.AddrFrom4([4]byte{10, 96, 1, byte(i)}))
	}
	f.SetRules([]api.InboundRule{{Sources: hosts(peers...), Ports: []model.PortRange{{Proto: "udp", From: 53, To: 53}}}})
	for _, a := range peers {
		for i := range maxFlowsPerPeer {
			f.Inbound(udp(a, self, uint16(10000+i), 53))
		}
	}
	f.SetRules(rules)
	if f.Inbound(tcp(core, self, 9000, 22, syn)) || f.nIn != maxFlows {
		t.Fatalf("a cut flow gave way (%d flows)", f.nIn)
	}
	consistent(t, f)
	c.advance(udpTimeout)
	if !f.Inbound(tcp(core, self, 9000, 22, syn)) || f.nIn != 1 {
		t.Fatalf("%d flows are left once the cut ones have expired", f.nIn)
	}
	consistent(t, f)
}

// In a full table, a peer whose flows have all been cut makes no room; the next
// biggest does, and a newcomer gets in as if the cut ones were not there.
func TestTableFullAndTheBiggestCut(t *testing.T) {
	f, _ := idleFilter()
	var peers []netip.Addr
	for i := range maxFlows/maxFlowsPerPeer + 1 {
		peers = append(peers, netip.AddrFrom4([4]byte{10, 96, 1, byte(i)}))
	}
	cut, late, dns := peers[0], peers[len(peers)-1], model.PortRange{Proto: "udp", From: 53, To: 53}
	ssh := api.InboundRule{Sources: hosts(peers...), Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}}
	f.SetRules([]api.InboundRule{ssh, {Sources: hosts(peers...), Ports: []model.PortRange{dns}}})
	for _, a := range peers {
		n := maxFlowsPerPeer
		switch a {
		case cut:
		case late:
			n = len(peers) - 2
		default:
			n--
		}
		for i := range n {
			f.Inbound(udp(a, self, uint16(10000+i), 53))
		}
	}
	f.SetRules([]api.InboundRule{ssh, {Sources: hosts(peers[1:]...), Ports: []model.PortRange{dns}}})
	if f.nIn != maxFlows || f.peers[cut].cut.Len() != maxFlowsPerPeer {
		t.Fatalf("setup: %d flows, %d of them cut", f.nIn, f.peers[cut].cut.Len())
	}
	for i := range uint16(100) {
		if !f.Inbound(tcp(late, self, 20000+i, 22, syn)) {
			t.Fatalf("no room for connection %d, though only one peer's flows are cut", i)
		}
	}
	if f.nIn != maxFlows || f.peers[cut].cut.Len() != maxFlowsPerPeer {
		t.Fatalf("%d flows, %d of them cut", f.nIn, f.peers[cut].cut.Len())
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
