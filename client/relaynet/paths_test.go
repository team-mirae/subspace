// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net/netip"
	"testing"
	"time"
)

// fakeUsable makes a Manager whose relays are all registered.
func managerWith(t *testing.T, names ...string) *Manager {
	m := &Manager{relays: map[string]*relay{}, echoes: map[[12]byte]echoWait{}}
	for i, n := range names {
		m.relays[n] = &relay{m: m, name: n, prio: uint32(i * 10), unreachable: map[Key]time.Time{}, sentTo: map[Key]time.Time{},
			heard: map[Key]time.Time{}, registered: time.Now()}
	}
	return m
}

func TestPathsFallBackToRelayAndBack(t *testing.T) {
	m := managerWith(t, "aws", "cafe24")
	var p *Paths
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	var peer Key
	peer[0] = 1
	lan := netip.MustParseAddrPort("172.30.1.32:41830")
	pub := netip.MustParseAddrPort("121.157.62.64:41830")
	p.SetPeers(map[Key][]netip.AddrPort{peer: {lan, pub, lan}})
	if got := p.Initial(peer); got != lan {
		t.Fatalf("initial %v", got)
	}
	now := time.Now()
	stats := map[Key]PeerStats{peer: {Endpoint: lan}}
	if ch := p.Evaluate(stats, now); len(ch) != 0 {
		t.Fatalf("changed before the timeout: %v", ch)
	}
	ch := p.Evaluate(stats, now.Add(tryDirectFor+time.Second))
	if ch[peer] != pub {
		t.Fatalf("second candidate: %v", ch)
	}
	ch = p.Evaluate(map[Key]PeerStats{peer: {Endpoint: pub}}, now.Add(2*tryDirectFor+2*time.Second))
	virt := p.Virtual(peer, VirtualWGPort)
	if ch[peer] != virt {
		t.Fatalf("relay fallback: %v", ch)
	}
	if name, ok := p.RelayFor(peer); !ok || name != "aws" {
		t.Fatalf("relay for peer: %q", name)
	}
	// Live over the relay: stays, reports relay:aws.
	t0 := now.Add(20 * time.Second)
	live := map[Key]PeerStats{peer: {Endpoint: virt, LastHandshake: t0}}
	if ch := p.Evaluate(live, t0.Add(time.Minute)); len(ch) != 0 {
		t.Fatalf("live relayed peer changed: %v", ch)
	}
	if info := p.Info(peer, live[peer], t0.Add(time.Minute)); info.Mode != ModeRelay || info.Relay != "aws" {
		t.Fatalf("info %+v", info)
	}
	if got := p.DeliverFrom(peer); got != virt {
		t.Fatalf("relayed packets come from %v, want the virtual address", got)
	}
	// A confirmed punch moves it back to direct.
	p.Confirmed(peer, pub)
	if ch := p.Evaluate(live, time.Now()); ch[peer] != pub {
		t.Fatalf("punch upgrade: %v", ch)
	}
	// Until the peer moves too, its packets still arrive through the relay;
	// they must not make WireGuard roam back there.
	if got := p.DeliverFrom(peer); got != pub {
		t.Fatalf("relayed packets after the switch come from %v, want %v", got, pub)
	}
	direct := map[Key]PeerStats{peer: {Endpoint: pub, LastHandshake: time.Now()}}
	if ch := p.Evaluate(direct, time.Now()); len(ch) != 0 {
		t.Fatalf("punched peer changed: %v", ch)
	}
	if info := p.Info(peer, direct[peer], time.Now()); info.Mode != ModePunched {
		t.Fatalf("info %+v", info)
	}
	// Later the hold ends: a relayed packet may move it back (direct broke).
	p.mu.Lock()
	p.peers[peer].since = time.Now().Add(-punchHold - time.Second)
	p.mu.Unlock()
	if got := p.DeliverFrom(peer); got != virt {
		t.Fatalf("after the hold relayed packets come from %v", got)
	}
}

func TestPathsPriorityAndCap(t *testing.T) {
	m := managerWith(t, "aws", "cafe24")
	var peer Key
	if got := m.Usable(peer); len(got) != 2 || got[0] != "aws" {
		t.Fatalf("usable %v", got)
	}
	m.relays["aws"].exhaustedUntil = time.Now().Add(time.Hour)
	if got := m.Usable(peer); len(got) != 1 || got[0] != "cafe24" {
		t.Fatalf("aws at cap: %v", got)
	}
	m.relays["cafe24"].unreachable[peer] = time.Now().Add(time.Minute)
	if got := m.Usable(peer); len(got) != 0 {
		t.Fatalf("no relay should be usable: %v", got)
	}
	m.relays["aws"].exhaustedUntil = time.Now().Add(-time.Second)
	if got := m.Usable(peer); len(got) != 1 || got[0] != "aws" {
		t.Fatalf("aws back after the reset: %v", got)
	}
	// A relay that just stopped reading its stream goes last, not away (#35).
	delete(m.relays["cafe24"].unreachable, peer)
	m.relays["aws"].stalledUntil = time.Now().Add(time.Minute)
	if got := m.Usable(peer); len(got) != 2 || got[0] != "cafe24" || got[1] != "aws" {
		t.Fatalf("stalled aws should come last: %v", got)
	}
	m.relays["cafe24"].unreachable[peer] = time.Now().Add(time.Minute)
	if got := m.Usable(peer); len(got) != 1 || got[0] != "aws" {
		t.Fatalf("stalled aws is still the only way: %v", got)
	}
}

// A relay that gives a peer no handshake although packets go to it is
// passed over for that peer, and the next relay gets its turn (#35).
func TestPathsNextRelayWhenNoHandshake(t *testing.T) {
	m := managerWith(t, "aws", "cafe24")
	var p *Paths
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	var peer, other, idle Key
	peer[0], other[0], idle[0] = 1, 2, 3
	p.SetPeers(map[Key][]netip.AddrPort{peer: nil, other: nil, idle: nil}) // relay only
	stats := map[Key]PeerStats{}
	for _, k := range []Key{peer, other, idle} {
		stats[k] = PeerStats{Endpoint: p.Virtual(k, VirtualWGPort)}
	}
	// asked pretends a packet for k went out at t (RelayFor stamps real time).
	asked := func(k Key, t time.Time) {
		p.mu.Lock()
		p.peers[k].lastAsk = t
		p.mu.Unlock()
	}
	relayFor := func(k Key) string {
		name, _ := p.RelayFor(k)
		return name
	}
	now := time.Now()
	p.Evaluate(stats, now)
	p.Evaluate(stats, now.Add(tryDirectFor+time.Second)) // nothing direct: relayed
	for _, k := range []Key{peer, other, idle} {
		if got := relayFor(k); got != "aws" {
			t.Fatalf("first relay %q", got)
		}
	}
	// No handshake for peer through aws while its packets kept going there;
	// other got one; idle sent nothing in that time.
	t1 := now.Add(tryDirectFor + tryRelayFor + 2*time.Second)
	asked(peer, t1.Add(-time.Second))
	asked(idle, t1.Add(-time.Hour))
	stats[other] = PeerStats{Endpoint: stats[other].Endpoint, LastHandshake: t1}
	if ch := p.Evaluate(stats, t1); len(ch) != 0 {
		t.Fatalf("still relayed, no endpoint change expected: %v", ch)
	}
	if got := relayFor(peer); got != "cafe24" {
		t.Fatalf("peer should move to the next relay, got %q", got)
	}
	if a, b := relayFor(other), relayFor(idle); a != "aws" || b != "aws" {
		t.Fatalf("only the peer without a handshake moves: other %q, idle %q", a, b)
	}
	// The mark runs out: back to the best relay. Failing again doubles it.
	p.mu.Lock()
	mk := p.peers[peer].avoid["aws"]
	if mk.hold != relayAvoidFor {
		t.Fatalf("first hold %v", mk.hold)
	}
	p.peers[peer].avoid["aws"] = relayMark{until: time.Now().Add(-time.Second), hold: mk.hold}
	p.mu.Unlock()
	if got := relayFor(peer); got != "aws" {
		t.Fatalf("after the hold: %q", got)
	}
	t2 := t1.Add(tryRelayFor + time.Second)
	asked(peer, t2.Add(-time.Second))
	p.Evaluate(stats, t2)
	p.mu.Lock()
	mk = p.peers[peer].avoid["aws"]
	p.mu.Unlock()
	if mk.hold != 2*relayAvoidFor || relayFor(peer) != "cafe24" {
		t.Fatalf("second failure: hold %v", mk.hold)
	}
	// cafe24 gives nothing either: every relay had its turn, so the peer is
	// probably offline and no relay stays marked.
	p.mu.Lock()
	since := p.peers[peer].since
	p.mu.Unlock()
	t3 := since.Add(tryRelayFor + time.Second)
	asked(peer, t3.Add(-time.Second))
	p.Evaluate(stats, t3)
	p.mu.Lock()
	n := len(p.peers[peer].avoid)
	p.mu.Unlock()
	if n != 0 || relayFor(peer) != "aws" {
		t.Fatalf("%d marks left, relay %q", n, relayFor(peer))
	}
}

func TestVirtualAddresses(t *testing.T) {
	p := NewPaths(managerWith(t), func(Key) netip.AddrPort { return netip.AddrPort{} })
	var a, b Key
	a[0], b[0] = 1, 2
	va, vb := p.Virtual(a, VirtualWGPort), p.Virtual(b, VirtualPQPort)
	if va.Addr() == vb.Addr() || !IsVirtual(va) || IsVirtual(netip.MustParseAddrPort("10.96.0.1:1")) {
		t.Fatal("virtual addresses")
	}
	if k, ok := p.PeerOf(vb); !ok || k != b {
		t.Fatal("PeerOf")
	}
	if p.Virtual(a, VirtualPQPort).Addr() != va.Addr() {
		t.Fatal("not stable per peer")
	}
}
