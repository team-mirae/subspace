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
