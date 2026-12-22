// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/team-mirae/subspace/core/relayproto"
)

// A punch call lists the cable before the LAN, the default route's address
// first among the rest, and always the mappings relays showed.
func TestCallAddrs(t *testing.T) {
	pfx, ap := netip.MustParsePrefix, netip.MustParseAddrPort
	subnets := []netip.Prefix{pfx("10.88.0.1/16"), pfx("10.0.0.10/24"), pfx("10.255.0.1/30"), pfx("10.89.0.1/16")}
	mapped := []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("::ffff:203.0.113.64"), 29277), ap("203.0.113.64:29277")}
	got := callAddrs(subnets, netip.MustParseAddr("10.0.0.10"), mapped, 41820)
	want := []netip.AddrPort{ap("10.255.0.1:41820"), ap("10.0.0.10:41820"), ap("10.88.0.1:41820"), ap("10.89.0.1:41820"), ap("203.0.113.64:29277")}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	// A host with more interfaces than a call holds still lists its mapping.
	var many []netip.Prefix
	for i := range 12 {
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{172, byte(16 + i), 0, 1}), 16))
	}
	got = callAddrs(many, netip.Addr{}, mapped, 41820)
	if len(got) != relayproto.MaxCallAddrs || got[len(got)-1] != ap("203.0.113.64:29277") {
		t.Fatalf("a long list: %v", got)
	}
	if got := callAddrs(nil, netip.Addr{}, nil, 41820); len(got) != 0 {
		t.Fatalf("no interfaces, no mapping: %v", got)
	}
}

// A caller's addresses are probed only where a map's candidates would be
// sent to: nothing inside the mesh, nothing before the mesh is known.
func TestCallFilter(t *testing.T) {
	ap := netip.MustParseAddrPort
	l := newLinks()
	in := []netip.AddrPort{ap("10.255.0.1:41820"), ap("10.192.0.1:41820"), ap("127.0.0.1:41820"), ap("203.0.113.64:29277"), ap("[fd73:7562:7370::1]:1"), ap("10.255.0.1:0"),
		// IPv4 addresses written as IPv6 are judged as what they are.
		ap("[::ffff:127.0.0.1]:41820"), ap("[::ffff:0.0.0.0]:41820"), ap("[::ffff:169.254.169.254]:80"), ap("[::ffff:10.192.0.1]:41820"),
		ap("[::1]:41820"), ap("[::]:41820")}
	if got := l.callFilter(in); len(got) != 0 {
		t.Fatalf("before a map: %v", got)
	}
	mesh := []netip.Prefix{netip.MustParsePrefix("10.192.0.0/12")}
	l.mesh.Store(&mesh)
	want := []netip.AddrPort{ap("10.255.0.1:41820"), ap("203.0.113.64:29277")}
	if got := l.callFilter(in); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
