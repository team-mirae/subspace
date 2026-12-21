// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// relayed puts n's peer on the relay, as Evaluate does once the datapath
// sends there, with a relay that delivered something from it a moment ago,
// and gives the relay a stream to send on.
func (n *punchNode) relayed(peer Key) {
	r := n.sock.rel.relays["r"]
	r.mu.Lock()
	if r.sendq == nil {
		r.sendq = make(chan []byte, 64)
	}
	r.heard[peer] = time.Now()
	r.mu.Unlock()
	n.paths.mu.Lock()
	pp := n.paths.peers[peer]
	pp.mode, pp.relay, pp.endpoint = ModeRelay, "r", n.paths.Virtual(peer, VirtualWGPort)
	n.paths.mu.Unlock()
}

// carry plays the relay for what n queued for it: every frame goes to the
// node it names, as n's. It returns how many it carried.
func (n *punchNode) carry(t *testing.T, to ...*punchNode) int {
	t.Helper()
	q := n.sock.rel.relays["r"].sendq
	carried := 0
	for {
		select {
		case f := <-q:
			if len(f) < 2 || int(binary.BigEndian.Uint16(f)) != len(f)-2 {
				t.Fatalf("stream frame of %d bytes", len(f))
			}
			d, err := relayproto.ParseData(f[2:], false)
			if err != nil {
				t.Fatal(err)
			}
			for _, dst := range to {
				if dst.key == d.Dst {
					dst.sock.Deliver(n.key, d.Payload)
				}
			}
			carried++
		default:
			return carried
		}
	}
}

func (n *punchNode) punchedTo(peer Key) netip.AddrPort {
	n.paths.mu.Lock()
	defer n.paths.mu.Unlock()
	return n.paths.peers[peer].punched
}

// A node behind a NAT that lets in nothing it didn't begin is reached at no
// address the map lists, and may be given none of its peer's. The peer on
// the relay calls it; its probes go out to the caller, whose answers come
// back the way they went, and the path is the callee's to move to. The
// callee calls back, and the caller's probes of what that lists do the same
// the other way.
func TestPunchCallOpensThePathFromBehind(t *testing.T) {
	a, b := newPunchNode(t), newPunchNode(t)
	dead := newRawPeer(t) // answers nothing: an address that leads nowhere
	a.paths.SetPeers(map[Key][]netip.AddrPort{b.key: {dead.addr}})
	a.paths.SetPeerInfo(map[Key]PeerInfo{b.key: {Punch2: true, Call: true}})
	b.paths.SetPeers(map[Key][]netip.AddrPort{a.key: nil}) // a peer b may only answer
	a.relayed(b.key)
	b.relayed(a.key)
	keep := func(in []netip.AddrPort) []netip.AddrPort { return in }
	a.sock.SetCallAddrs(func(bool) []netip.AddrPort { return []netip.AddrPort{dead.addr, a.addr} })
	a.sock.SetCallFilter(keep)
	b.sock.SetCallAddrs(func(bool) []netip.AddrPort { return []netip.AddrPort{b.addr} })
	b.sock.SetCallFilter(keep)
	var told atomic.Int32
	b.paths.SetNotify(func() { told.Add(1) })

	rounds := a.paths.Rounds()
	if r := rounds[b.key]; !r.Call || !slices.Equal(r.Probe, []netip.AddrPort{dead.addr}) {
		t.Fatalf("round for the relayed peer: %+v", r)
	}
	a.sock.Probe(b.key, rounds[b.key].Probe)
	a.sock.Call(b.key)
	if n := a.carry(t, b); n != 1 {
		t.Fatalf("%d frames went to the relay for a call", n)
	}
	// b probed both addresses of the call; the one that is a's answered.
	waitFor(t, "the callee's probe to be answered", func() bool { return b.punchedTo(a.key) == a.addr })
	if told.Load() == 0 {
		t.Fatal("nobody was told that a punch was confirmed")
	}
	now := time.Now()
	virt := b.paths.Virtual(a.key, VirtualWGPort)
	ch := b.paths.Evaluate(map[Key]PeerStats{a.key: {Endpoint: virt, LastHandshake: now, RxBytes: 1, TxBytes: 1}}, now)
	if ch[a.key] != a.addr {
		t.Fatalf("the callee's endpoint moves to %v, want the caller's address %v", ch[a.key], a.addr)
	}
	if got := b.paths.Info(a.key, PeerStats{Endpoint: a.addr, LastHandshake: now}, now).Mode; got != ModePunched {
		t.Fatalf("mode %q after the move", got)
	}
	// The callee answered with a call of its own, which the caller's probes
	// follow; that one is not answered again.
	if n := b.carry(t, a); n != 1 {
		t.Fatalf("%d frames from the callee, want its one call", n)
	}
	waitFor(t, "the caller's probe to be answered", func() bool { return a.punchedTo(b.key) == b.addr })
	time.Sleep(50 * time.Millisecond)
	if n := a.carry(t, b); n != 0 {
		t.Fatalf("the caller answered an answer: %d frames", n)
	}
}

// What a relay delivers as a peer's call is that peer's only if it opens
// under the key the two share for that direction; each is acted on once,
// close to its time, and no more often than the pace allows. None of it
// reaches the device.
func TestPunchCallAuthenticated(t *testing.T) {
	n := newPunchNode(t)
	peer, other := newRawPeer(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: nil, other.key: nil})
	n.relayed(peer.key)
	n.relayed(other.key)
	n.sock.SetCallFilter(func(in []netip.AddrPort) []netip.AddrPort { return in })
	call := func(from *rawPeer, sender Key, at time.Time, flags byte) []byte {
		f, err := relayproto.PunchCall(relayproto.PunchCallKey(from.punchKey(n.key), sender), uint64(at.UnixMilli()), flags, []netip.AddrPort{peer.addr})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	probed := func() bool {
		b := peer.recv()
		return b != nil && relayproto.IsFrame(b) && relayproto.Type(b) == relayproto.TypePunch2
	}
	now := time.Now()
	// The relay names another peer as the sender: that pair's key doesn't open it.
	n.sock.Deliver(other.key, call(peer, peer.key, now, 0))
	if probed() {
		t.Fatal("a call delivered under another peer's name was acted on")
	}
	// A call turned round: one this node would send, delivered as the peer's.
	n.sock.Deliver(peer.key, call(peer, n.key, now, 0))
	if probed() {
		t.Fatal("a call sealed for the other direction was acted on")
	}
	// From before the window.
	n.sock.Deliver(peer.key, call(peer, peer.key, now.Add(-relayproto.PunchWindow-time.Second), 0))
	if probed() {
		t.Fatal("an old call was acted on")
	}
	// The real one, once.
	good := call(peer, peer.key, now, relayproto.CallAnswer)
	n.sock.Deliver(peer.key, good)
	if !probed() {
		t.Fatal("a good call got no probe")
	}
	n.sock.Deliver(peer.key, good)
	if probed() {
		t.Fatal("a call delivered twice was acted on twice")
	}
	// Tampered with.
	bad := call(peer, peer.key, now.Add(time.Millisecond), 0)
	bad[len(bad)-1] ^= 1
	n.sock.Deliver(peer.key, bad)
	if probed() {
		t.Fatal("a call that doesn't authenticate was acted on")
	}
	// Paced: callBurst in a row (one is spent), then none.
	for i := 1; i < callBurst; i++ {
		n.sock.Deliver(peer.key, call(peer, peer.key, now.Add(time.Duration(1+i)*time.Millisecond), relayproto.CallAnswer))
		if !probed() {
			t.Fatalf("call %d within the burst got no probe", i+1)
		}
	}
	n.sock.Deliver(peer.key, call(peer, peer.key, now.Add(time.Second), relayproto.CallAnswer))
	if probed() {
		t.Fatal("a call beyond the pace was acted on")
	}
	// Nothing of this is the device's to read.
	select {
	case p := <-n.sock.in:
		t.Fatalf("a %d-byte frame reached the device", len(*p.b))
	default:
	}
	// A frame of a type this release doesn't know is dropped too.
	n.sock.Deliver(peer.key, []byte{relayproto.Magic[0], relayproto.Magic[1], relayproto.Magic[2], 0x7f, 1, 2, 3})
	select {
	case <-n.sock.in:
		t.Fatal("an unknown frame reached the device")
	default:
	}
	// A WireGuard datagram still does.
	n.sock.Deliver(peer.key, []byte{4, 0, 0, 0, 1})
	select {
	case p := <-n.sock.in:
		if !IsVirtual(p.from) {
			t.Fatalf("a relayed datagram came from %v", p.from)
		}
	default:
		t.Fatal("a relayed WireGuard datagram didn't reach the device")
	}
}

// A node that was given no filter, or no addresses of its own, takes no
// part: no probes on a call, no call sent.
func TestPunchCallNeedsItsParts(t *testing.T) {
	n := newPunchNode(t)
	peer := newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: nil})
	n.relayed(peer.key)
	f, _ := relayproto.PunchCall(relayproto.PunchCallKey(peer.punchKey(n.key), peer.key), uint64(time.Now().UnixMilli()), 0, []netip.AddrPort{peer.addr})
	n.sock.Deliver(peer.key, f)
	if b := peer.recv(); b != nil {
		t.Fatal("a call was acted on without a filter")
	}
	n.sock.Call(peer.key)
	if got := len(n.sock.rel.relays["r"].sendq); got != 0 {
		t.Fatalf("%d frames sent without addresses to call with", got)
	}
}

// A call goes with a round once the relay has delivered something from the
// peer, and is owed until then; a peer with no address to probe has its
// rounds for the call alone; a peer that takes no calls, or a node whose
// socket can't answer probes, has none.
func TestRoundsCarryCalls(t *testing.T) {
	m := managerWith(t, "r")
	var p *Paths
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	var caller, bare, old Key
	caller[0], bare[0], old[0] = 1, 2, 3
	cand := netip.MustParseAddrPort("203.0.113.7:41820")
	p.SetPeers(map[Key][]netip.AddrPort{caller: {cand}, bare: nil, old: nil})
	p.SetPeerInfo(map[Key]PeerInfo{caller: {Call: true}, bare: {Call: true}})
	now := time.Now()
	relayed := func() {
		p.mu.Lock()
		for _, pp := range p.peers {
			pp.mode, pp.relay = ModeRelay, "r"
		}
		p.mu.Unlock()
	}
	relayed()
	// No Sock: probes for the peer with a candidate (as before), no calls.
	if r := p.rounds(now); len(r) != 1 || r[caller].Call || len(r[caller].Probe) != 1 {
		t.Fatalf("without a socket: %+v", r)
	}
	p.punches = true
	p.Kick()
	// Nothing heard through the relay yet: the probes go, the calls are owed.
	r := p.rounds(now)
	if len(r) != 1 || r[caller].Call || !slices.Equal(r[caller].Probe, []netip.AddrPort{cand}) {
		t.Fatalf("before the peers were heard: %+v", r)
	}
	if got := p.probeTargets(now.Add(time.Second)); len(got) != 0 {
		t.Fatalf("probes again a second later: %v", got)
	}
	// Heard: the owed calls go at the next look, without waiting for a round.
	rl := m.relays["r"]
	rl.heard[caller], rl.heard[bare], rl.heard[old] = now.Add(time.Second), now.Add(time.Second), now.Add(time.Second)
	r = p.rounds(now.Add(2 * time.Second))
	if len(r) != 2 || !r[caller].Call || len(r[caller].Probe) != 0 || !r[bare].Call {
		t.Fatalf("once heard: %+v", r)
	}
	if r = p.rounds(now.Add(3 * time.Second)); len(r) != 0 {
		t.Fatalf("a call a second after the last: %+v", r)
	}
	// The next round carries both.
	r = p.rounds(now.Add(31 * time.Second))
	if len(r) != 2 || !r[caller].Call || len(r[caller].Probe) != 1 || !r[bare].Call || len(r[bare].Probe) != 0 {
		t.Fatalf("the next round: %+v", r)
	}
	// A peer not heard for long is called no more.
	r = p.rounds(now.Add(31*time.Second + time.Minute + handshakeLive))
	if len(r) != 1 || r[caller].Call || len(r[caller].Probe) != 1 {
		t.Fatalf("long after the peers were heard: %+v", r)
	}
}

// Of the addresses probed together the one listed first is the one to use,
// in whatever order the answers come.
func TestConfirmedTakesTheBestAddress(t *testing.T) {
	m := managerWith(t, "r")
	var p *Paths
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	var peer Key
	peer[0] = 1
	cable, lan, far := netip.MustParseAddrPort("10.255.0.1:41820"), netip.MustParseAddrPort("10.0.0.10:41820"), netip.MustParseAddrPort("203.0.113.9:41820")
	p.SetPeers(map[Key][]netip.AddrPort{peer: nil})
	virt := p.Virtual(peer, VirtualWGPort)
	now := time.Now()
	stats := func(ep netip.AddrPort) map[Key]PeerStats {
		return map[Key]PeerStats{peer: {Endpoint: ep, LastHandshake: now, RxBytes: 1, TxBytes: 1}}
	}
	p.Evaluate(stats(virt), now)
	// Both answered before the look: the better one, though it came second.
	p.confirmed(peer, lan, 1)
	p.confirmed(peer, cable, 0)
	p.confirmed(peer, far, 2)
	if ch := p.Evaluate(stats(virt), now.Add(time.Second)); ch[peer] != cable {
		t.Fatalf("moved to %v, want the first listed", ch[peer])
	}
	// It is where the endpoint rests while nothing is said: the probe was
	// answered from there. (It went back to the relay at the next look.)
	if ch := p.Evaluate(stats(cable), now.Add(1500*time.Millisecond)); len(ch) != 0 {
		t.Fatalf("an idle peer left its punched address: %v", ch)
	}
	// A worse one that answers after the move changes nothing.
	p.confirmed(peer, lan, 1)
	if ch := p.Evaluate(stats(cable), now.Add(2*time.Second)); len(ch) != 0 {
		t.Fatalf("moved again: %v", ch)
	}
	// The look came between the two answers: the better one is moved to.
	p.mu.Lock()
	pp := p.peers[peer]
	pp.mode, pp.endpoint, pp.punched = ModeRelay, virt, netip.AddrPort{}
	p.mu.Unlock()
	p.confirmed(peer, lan, 1)
	if ch := p.Evaluate(stats(virt), now.Add(3*time.Second)); ch[peer] != lan {
		t.Fatalf("moved to %v, want the one that answered", ch[peer])
	}
	p.confirmed(peer, cable, 0)
	if ch := p.Evaluate(stats(lan), now.Add(4*time.Second)); ch[peer] != cable {
		t.Fatalf("stayed on the worse address: %v", ch)
	}
	// The peer is on a relay again and calls, before this node's next look
	// saw it there: the address it is still held at answers, and is where
	// the endpoint goes back to. Without the call that answer says nothing.
	p.confirmed(peer, cable, 0)
	if p.peers[peer].punched.IsValid() {
		t.Fatal("an answer from the address the peer is at was taken for news")
	}
	p.called(peer, time.Now())
	p.confirmed(peer, lan, 1)
	p.confirmed(peer, cable, 0)
	if ch := p.Evaluate(stats(virt), now.Add(4500*time.Millisecond)); ch[peer] != cable {
		t.Fatalf("after a call from a peer held at a punched address: %v", ch)
	}
	p.mu.Lock()
	pp.calledAt = time.Time{}
	p.mu.Unlock()
	// A peer reached directly without a punch is not moved by a late answer.
	p.mu.Lock()
	pp.mode, pp.endpoint, pp.good, pp.goodRelay = ModeDirect, far, far, false
	p.mu.Unlock()
	p.confirmed(peer, lan, 0)
	if ch := p.Evaluate(stats(far), now.Add(5*time.Second)); len(ch) != 0 {
		t.Fatalf("a direct peer was moved: %v", ch)
	}
	// ... unless it just called: it is on a relay then, whatever this node's
	// last look saw, and the datapath says so by the time of the next one.
	p.called(peer, time.Now())
	p.confirmed(peer, lan, 0)
	if ch := p.Evaluate(stats(virt), now.Add(6*time.Second)); ch[peer] != lan {
		t.Fatalf("after a call: moved to %v, want %v", ch[peer], lan)
	}
	// If the datapath is not on a relay after all, what was confirmed is dropped.
	p.mu.Lock()
	pp.mode, pp.endpoint, pp.good, pp.goodRelay = ModeDirect, far, far, false
	p.mu.Unlock()
	p.confirmed(peer, lan, 0)
	if ch := p.Evaluate(stats(far), now.Add(7*time.Second)); len(ch) != 0 {
		t.Fatalf("a direct peer was moved after a call: %v", ch)
	}
	if p.peers[peer].punched.IsValid() {
		t.Fatal("a confirmed address was kept for a path that is not the peer's")
	}
}

// A peer on a cable to this node is tried there before the LAN both are on,
// though it lists the LAN's address first.
func TestArrangePutsPointToPointFirst(t *testing.T) {
	pub := netip.MustParseAddr("203.0.113.64")
	l := Local{Public: []netip.Addr{pub}, Subnets: []netip.Prefix{
		netip.MustParsePrefix("10.0.0.10/24"), netip.MustParsePrefix("10.255.0.1/30")}}
	ap := netip.MustParseAddrPort
	in := []netip.AddrPort{ap("10.0.0.40:41820"), ap("10.255.0.2:41820"), ap("10.88.0.1:41820"), ap("203.0.113.64:41820")}
	want := []netip.AddrPort{ap("10.255.0.2:41820"), ap("10.0.0.40:41820"), ap("10.88.0.1:41820"), ap("203.0.113.64:41820")}
	if got := l.arrange(in); !slices.Equal(got, want) {
		t.Fatalf("arranged %v, want %v", got, want)
	}
	for s, want := range map[string]bool{"10.255.0.1/30": true, "10.0.0.0/31": true, "fd00::1/127": true, "fd00::1/126": true,
		"10.0.0.1/32": false, "10.0.0.10/24": false, "10.0.0.1/29": false, "fd00::1/64": false, "fd00::1/128": false} {
		if got := PointToPoint(netip.MustParsePrefix(s)); got != want {
			t.Errorf("PointToPoint(%s) = %v", s, got)
		}
	}
}

// A relayed peer's probe that comes from an address no map lists (its NAT
// made it for this path) is answered and that address probed in turn: the
// node moves to the path the peer found, without waiting for the peer to
// send something over it. Once that is confirmed, further probes from
// there start nothing, so the two can't keep each other probing.
func TestProbeFromAnUnlistedAddressIsProbedBack(t *testing.T) {
	n := newPunchNode(t)
	peer := newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: {netip.MustParseAddrPort("203.0.113.5:41820")}})
	n.paths.SetPeerInfo(map[Key]PeerInfo{peer.key: {Punch2: true}})
	n.relayed(peer.key)
	key := peer.punchKey(n.key)
	at := time.Now()
	var got [][]byte
	peer.udp.WriteToUDPAddrPort(peer.probe(n.key, at, 1), n.addr)
	for b := peer.recv(); b != nil; b = peer.recv() {
		got = append(got, b)
	}
	if len(got) != 2 || relayproto.Type(got[0]) != relayproto.TypePunchAck || relayproto.Type(got[1]) != relayproto.TypePunch2 {
		t.Fatalf("a probe from an unlisted address got %d frames back, want its answer and a probe", len(got))
	}
	// The peer answers that probe: the address is the node's to move to.
	_, _, tx, err := relayproto.ParsePunch2(got[1])
	if err != nil || !relayproto.CheckMAC(key, got[1]) {
		t.Fatalf("the probe back: %v", err)
	}
	peer.udp.WriteToUDPAddrPort(relayproto.PunchAck(key, tx, n.addr), n.addr)
	waitFor(t, "the probe back to be confirmed", func() bool { return n.punchedTo(peer.key) == peer.addr })
	// Another probe from there: answered, and nothing more.
	if b := peer.answer(n, peer.probe(n.key, at.Add(time.Millisecond), 2)); b == nil || relayproto.Type(b) != relayproto.TypePunchAck {
		t.Fatal("the second probe wasn't answered")
	}
	if b := peer.recv(); b != nil {
		t.Fatalf("a confirmed address was probed again (frame type %#x)", relayproto.Type(b))
	}
	// A peer reached directly: its probes are answered, never probed back.
	n.paths.mu.Lock()
	pp := n.paths.peers[peer.key]
	pp.mode, pp.endpoint, pp.punched = ModeDirect, peer.addr, netip.AddrPort{}
	n.paths.mu.Unlock()
	if b := peer.answer(n, peer.probe(n.key, at.Add(2*time.Millisecond), 3)); b == nil || relayproto.Type(b) != relayproto.TypePunchAck {
		t.Fatal("a direct peer's probe wasn't answered")
	}
	if b := peer.recv(); b != nil {
		t.Fatal("a direct peer's probe was probed back")
	}
}

// calls returns the address lists of the calls n queued for the relay,
// opened with the key of n's calls to the peer.
func (n *punchNode) calls(t *testing.T, callKey []byte) [][]netip.AddrPort {
	t.Helper()
	q := n.sock.rel.relays["r"].sendq
	var out [][]netip.AddrPort
	for {
		select {
		case f := <-q:
			d, err := relayproto.ParseData(f[2:], false)
			if err != nil {
				t.Fatal(err)
			}
			if relayproto.IsFrame(d.Payload) && relayproto.Type(d.Payload) == relayproto.TypePunchCall {
				_, _, addrs, err := relayproto.ParsePunchCall(d.Payload, callKey)
				if err != nil {
					t.Fatalf("a call the peer can't open: %v", err)
				}
				out = append(out, addrs)
			}
		default:
			return out
		}
	}
}

// Round 10: the map gives a gate host that may only answer this node none
// of its addresses, and a punch call handed them over all the same: the
// node's own call each round while the peer is on a relay, and its answer
// to any call the peer sent, listed the addresses of its LAN, bridges and
// other tunnels. A peer the map marks for it is told the mappings relays
// showed the node and nothing else; every other peer gets them as before
// (one behind a NAT on this node's own network is reached by them alone).
func TestPunchCallKeepsInterfaceAddressesFromAGateHost(t *testing.T) {
	home := newPunchNode(t)
	gate := newRawPeer(t) // a gate host that may only answer home
	mapping := netip.MustParseAddrPort("198.51.100.77:41820")
	all := []netip.AddrPort{
		netip.MustParseAddrPort("192.168.10.23:41820"), // LAN
		netip.MustParseAddrPort("172.17.0.1:41820"),    // a bridge
		netip.MustParseAddrPort("10.8.0.6:41820"),      // another tunnel
		mapping,
	}
	home.paths.SetPeers(map[Key][]netip.AddrPort{gate.key: {netip.MustParseAddrPort("203.0.113.10:41820")}})
	home.relayed(gate.key)
	home.sock.SetCallAddrs(func(mappedOnly bool) []netip.AddrPort {
		if mappedOnly {
			return []netip.AddrPort{mapping}
		}
		return all
	})
	home.sock.SetCallFilter(func(in []netip.AddrPort) []netip.AddrPort { return in })
	pair := gate.punchKey(home.key)
	mine := relayproto.PunchCallKey(pair, home.key)
	calls := 0
	pull := func() [][]netip.AddrPort { // a call of the gate's own, which home answers with one
		calls++ // each call carries a later time than the one before
		call, err := relayproto.PunchCall(relayproto.PunchCallKey(pair, gate.key), uint64(time.Now().UnixMilli())+uint64(calls), 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		home.sock.Deliver(gate.key, call)
		return home.calls(t, mine)
	}

	for _, tc := range []struct {
		what string
		info PeerInfo
		want []netip.AddrPort
	}{
		{"a gate host that may only answer", PeerInfo{Punch2: true, Call: true, MappedOnly: true}, []netip.AddrPort{mapping}},
		{"any other peer", PeerInfo{Punch2: true, Call: true}, all},
		{"a peer the map says nothing of", PeerInfo{}, all},
	} {
		home.paths.SetPeerInfo(map[Key]PeerInfo{gate.key: tc.info})
		home.sock.Call(gate.key)
		if got := home.calls(t, mine); len(got) != 1 || !slices.Equal(got[0], tc.want) {
			t.Errorf("the node's own call to %s lists %v, want %v", tc.what, got, tc.want)
		}
		if got := pull(); len(got) != 1 || !slices.Equal(got[0], tc.want) {
			t.Errorf("the answer to a call from %s lists %v, want %v", tc.what, got, tc.want)
		}
	}
}
