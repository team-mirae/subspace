// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// withoutTen is IPv4 without 10.0.0.0/8: what a node gives the exit node
// it uses when the mesh is in 10.0.0.0/8 (the daemon's list leaves out
// more; the device's part is the same).
var withoutTen = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/5"), netip.MustParsePrefix("8.0.0.0/7"), netip.MustParsePrefix("11.0.0.0/8"),
	netip.MustParsePrefix("12.0.0.0/6"), netip.MustParsePrefix("16.0.0.0/4"), netip.MustParsePrefix("32.0.0.0/3"),
	netip.MustParsePrefix("64.0.0.0/2"), netip.MustParsePrefix("128.0.0.0/1"),
}

// ownership is a node C with two peers that have sessions with it: B, which
// holds one mesh address, and E, which holds its own and whatever wide
// lists the test gives it. tb and te are B's and E's ends: what is put in
// there goes to C under the sender's session, whatever its inner source.
type ownership struct {
	tc, tb, te       *pipeTUN
	ipC, ipB, ipE    netip.Addr
	c                *Device
	keyB, keyE, keyC wireguard.PublicKey
}

func newOwnership(t *testing.T, wide ...netip.Prefix) *ownership {
	t.Helper()
	o := &ownership{tc: newPipe(), tb: newPipe(), te: newPipe(),
		ipC: netip.MustParseAddr("10.96.0.2"), ipB: netip.MustParseAddr("10.96.0.4"), ipE: netip.MustParseAddr("10.96.0.3")}
	kc, _ := wireguard.GeneratePrivateKey(nil)
	kb, _ := wireguard.GeneratePrivateKey(nil)
	ke, _ := wireguard.GeneratePrivateKey(nil)
	o.keyB, o.keyE, o.keyC = kb.Public(), ke.Public(), kc.Public()
	lo := netip.MustParseAddrPort("127.0.0.1:0")
	c, err := New(kc, lo, o.tc, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(kb, lo, o.tb, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(ke, lo, o.te, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	o.c = c
	t.Cleanup(func() { c.Close(); b.Close(); e.Close() })
	host := func(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, 32) }
	c.SetPeers([]PeerConfig{
		{PublicKey: o.keyB, AllowedIPs: []netip.Prefix{host(o.ipB)}},
		{PublicKey: o.keyE, AllowedIPs: append([]netip.Prefix{host(o.ipE)}, wide...)},
	})
	at := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), c.Port())
	// To B and E everything is C's: they encrypt to it whatever they are
	// given, as a peer that means harm would.
	all := []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0)}
	b.SetPeers([]PeerConfig{{PublicKey: o.keyC, Endpoint: at, AllowedIPs: all}})
	e.SetPeers([]PeerConfig{{PublicKey: o.keyC, Endpoint: at, AllowedIPs: all}})
	// Both sessions are up before the test begins.
	own := udpPacket(o.ipB, o.ipC, []byte("B, as itself"))
	o.tb.in <- own
	expect(t, o.tc.out, own, 3*time.Second)
	own = udpPacket(o.ipE, o.ipC, []byte("E, as itself"))
	o.te.in <- own
	expect(t, o.tc.out, own, 3*time.Second)
	return o
}

// A peer that holds a wide range of addresses (an exit node) is heard only
// under addresses that no other peer holds more exactly: a packet it sends
// with another peer's address as its source is dropped, as kernel WireGuard
// drops it. The same holds when the wide range is all of IPv4.
func TestSourceBelongsToItsLongestPrefixPeer(t *testing.T) {
	for name, wide := range map[string][]netip.Prefix{
		"all of IPv4":          {netip.PrefixFrom(netip.IPv4Unspecified(), 0)},
		"the mesh's own range": {netip.MustParsePrefix("10.96.0.0/12")},
	} {
		t.Run(name, func(t *testing.T) {
			o := newOwnership(t, wide...)
			o.te.in <- udpPacket(o.ipB, o.ipC, []byte("E, as B"))
			expectNone(t, o.tc.out, 500*time.Millisecond)
			// B itself is still heard, and E under what is its own.
			real := udpPacket(o.ipB, o.ipC, []byte("B again"))
			o.tb.in <- real
			expect(t, o.tc.out, real, 3*time.Second)
			if name == "all of IPv4" {
				inet := udpPacket(netip.MustParseAddr("203.0.113.7"), o.ipC, []byte("from the internet"))
				o.te.in <- inet
				expect(t, o.tc.out, inet, 3*time.Second)
			}
		})
	}
}

// With IPv4 less the mesh's range as the exit's share, a mesh address that
// no peer holds leads nowhere, in both directions: nothing sent to it goes
// to the exit, and nothing the exit sends as it is taken. Nor is the node's
// own address taken as a source. Addresses outside the range pass.
func TestMeshAddressWithoutPeerIsNotTheExits(t *testing.T) {
	o := newOwnership(t, withoutTen...)
	gone := netip.MustParseAddr("10.96.0.9") // in the mesh, and nobody's

	// Outbound: what C sends there is answered "unreachable" by the device
	// itself, and E never sees it.
	o.tc.in <- udpPacket(o.ipC, gone, []byte("to a node that left"))
	select {
	case got := <-o.tc.out:
		if len(got) < 28 || got[9] != 1 || got[20] != 3 || !bytes.Equal(got[16:20], o.ipC.AsSlice()) {
			t.Fatalf("not an ICMP destination unreachable to the sender: %x", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no answer for a mesh address without a peer")
	}
	expectNone(t, o.te.out, 300*time.Millisecond)

	// Inbound: E can't speak as that address, as C itself, or as B.
	for _, src := range []netip.Addr{gone, o.ipC, o.ipB} {
		o.te.in <- udpPacket(src, o.ipC, []byte("E, as "+src.String()))
	}
	expectNone(t, o.tc.out, 500*time.Millisecond)

	// The internet both ways.
	inet := netip.MustParseAddr("198.51.100.80")
	out := udpPacket(o.ipC, inet, []byte("out"))
	o.tc.in <- out
	expect(t, o.te.out, out, 3*time.Second)
	back := udpPacket(inet, o.ipC, []byte("back"))
	o.te.in <- back
	expect(t, o.tc.out, back, 3*time.Second)
}
