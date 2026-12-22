// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

// answers makes n's datapath one that sends to peer at ep and was answered
// there just now.
func (n *punchNode) answers(at map[Key]netip.AddrPort) {
	now := time.Now()
	st := map[Key]PeerStats{}
	for k, ep := range at {
		st[k] = PeerStats{Endpoint: ep, LastHandshake: now, LastRx: now, LastTx: now}
	}
	n.paths.Evaluate(st, now)
}

func (n *punchNode) wantDirect(t *testing.T, peer Key, want netip.AddrPort) {
	t.Helper()
	if got, ok := n.paths.Direct(peer); got != want || ok != want.IsValid() {
		t.Fatalf("direct path to the peer: %v, %v; want %v", got, ok, want)
	}
}

// The direct path WireGuard has is where it was last answered, and only as
// long as it sends there: a candidate nobody answered at is none, nor is the
// relay, and it ends with the peer.
func TestDirectPathIsWhereWireGuardWasAnswered(t *testing.T) {
	n := newPunchNode(t)
	peer := Key{1}
	lan, pub := netip.MustParseAddrPort("192.0.2.7:41820"), netip.MustParseAddrPort("203.0.113.7:41820")
	n.paths.SetPeers(map[Key][]netip.AddrPort{peer: {lan, pub}})
	n.wantDirect(t, peer, netip.AddrPort{})
	now := time.Now()
	n.paths.Evaluate(map[Key]PeerStats{peer: {Endpoint: lan}}, now)
	n.wantDirect(t, peer, netip.AddrPort{}) // only tried
	n.answers(map[Key]netip.AddrPort{peer: pub})
	n.wantDirect(t, peer, pub)
	n.answers(map[Key]netip.AddrPort{peer: lan}) // the peer moved
	n.wantDirect(t, peer, lan)
	n.answers(map[Key]netip.AddrPort{peer: n.paths.Virtual(peer, VirtualWGPort)})
	n.wantDirect(t, peer, netip.AddrPort{})
	n.answers(map[Key]netip.AddrPort{peer: pub})
	n.wantDirect(t, peer, pub)
	n.paths.SetPeers(nil)
	n.wantDirect(t, peer, netip.AddrPort{})
}

// A punch the peer confirmed is a direct path from the look that moves
// WireGuard there.
func TestDirectPathAfterAPunch(t *testing.T) {
	n := newPunchNode(t)
	peer, hole := Key{1}, netip.MustParseAddrPort("203.0.113.7:50001")
	n.paths.SetPeers(map[Key][]netip.AddrPort{peer: nil})
	virt := n.paths.Virtual(peer, VirtualWGPort)
	n.answers(map[Key]netip.AddrPort{peer: virt})
	n.paths.Confirmed(peer, hole)
	n.wantDirect(t, peer, netip.AddrPort{})
	n.answers(map[Key]netip.AddrPort{peer: virt})
	n.wantDirect(t, peer, hole)
}

// The virtual address of WireGuard's path is the peer's, and is not taken
// for one that stands for a relay.
func TestWGPathAddress(t *testing.T) {
	n := newPunchNode(t)
	a := n.paths.Virtual(Key{1}, VirtualPQWGPort)
	if k, ok := n.paths.PeerOf(a); !ok || k != (Key{1}) || !IsVirtual(a) || !IsWGPath(a) || IsRelayPath(a) {
		t.Fatalf("%v: peer %v %v, virtual %v, path %v, relay %v", a, k, ok, IsVirtual(a), IsWGPath(a), IsRelayPath(a))
	}
	for _, port := range []uint16{VirtualWGPort, VirtualPQPort} {
		if r := n.paths.Virtual(Key{1}, port); IsWGPath(r) || !IsRelayPath(r) {
			t.Fatalf("%v stands for a relay", r)
		}
	}
	if real := netip.MustParseAddrPort("203.0.113.7:3"); IsWGPath(real) || IsRelayPath(real) {
		t.Fatal("a real address is no virtual one")
	}
}

// Frames of the key exchange go out of WireGuard's socket on the direct path
// and are handed over, with the peer they came from, where they arrive. The
// device sees none, and path selection takes none for a message of
// WireGuard's: one that nobody answers is no sign of a dead path.
func TestExchangeOnWireGuardsSocket(t *testing.T) {
	a, b := newPunchNode(t), newPunchNode(t)
	a.paths.SetPeers(map[Key][]netip.AddrPort{b.key: {b.addr}})
	b.paths.SetPeers(map[Key][]netip.AddrPort{a.key: {a.addr}})
	type got struct {
		peer  Key
		frame []byte
	}
	in := make(chan got, 8)
	b.sock.SetOnExchange(func(peer Key, frame []byte) { in <- got{peer, bytes.Clone(frame)} })
	frame := append([]byte("SQ\x01"), bytes.Repeat([]byte{7}, 1206)...)

	if a.sock.SendExchange(b.key, frame) {
		t.Fatal("sent without a direct path")
	}
	a.answers(map[Key]netip.AddrPort{b.key: b.addr})
	b.answers(map[Key]netip.AddrPort{a.key: a.addr})
	if !a.sock.SendExchange(b.key, frame) {
		t.Fatal("not sent on the direct path")
	}
	select {
	case g := <-in:
		if g.peer != a.key || !bytes.Equal(g.frame, frame) {
			t.Fatalf("handed over as %x with %d bytes", g.peer[:4], len(g.frame))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing arrived")
	}
	a.paths.mu.Lock()
	sent := a.paths.sentTo(b.key, b.addr, false)
	a.paths.mu.Unlock()
	if !sent.IsZero() {
		t.Fatal("the frame counts as a send of WireGuard's")
	}

	// From an address no peer's WireGuard is at, or that two are at, or
	// one that stands for a path, it is dropped: it reaches neither the
	// exchange nor the device. (A dual-stack socket shows IPv4 senders as
	// ::ffff:a.b.c.d.)
	other := netip.MustParseAddrPort("203.0.113.7:9")
	mapped := netip.AddrPortFrom(netip.AddrFrom16(a.addr.Addr().As16()), a.addr.Port())
	b.paths.SetPeers(map[Key][]netip.AddrPort{a.key: {a.addr}, {9}: {a.addr, other}})
	for _, tc := range []struct {
		what  string
		ninth netip.AddrPort // where another peer's WireGuard is
		from  netip.AddrPort
		want  bool
	}{
		{"the peer's address", other, a.addr, true},
		{"the peer's address in the socket's form", other, mapped, true},
		{"another port of it", other, netip.AddrPortFrom(a.addr.Addr(), a.addr.Port()^1), false},
		{"a stranger's address", other, netip.MustParseAddrPort("198.51.100.1:41820"), false},
		{"the address that stands for the path", other, b.paths.Virtual(a.key, VirtualPQWGPort), false},
		{"an address of two peers", a.addr, a.addr, false},
	} {
		b.answers(map[Key]netip.AddrPort{a.key: a.addr, {9}: tc.ninth})
		b.sock.received(frame, tc.from)
		if handed := len(in) == 1; handed != tc.want {
			t.Fatalf("from %s: handed over %v, want %v", tc.what, handed, tc.want)
		}
		if tc.want {
			<-in
		}
	}
	if n := len(b.sock.in); n != 0 {
		t.Fatalf("%d of the exchange's frames were queued for the device", n)
	}
}
