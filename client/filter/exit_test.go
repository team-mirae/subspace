// SPDX-License-Identifier: BSD-2-Clause

package filter

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
)

// An exit node passes its clients' packets to public IPv4 addresses on to
// the OS, and nothing else that isn't addressed to it: not from other
// peers, not to private, link-local (the cloud's metadata service), mesh
// or IPv6 addresses.
func TestExitForwarding(t *testing.T) {
	a := netip.MustParseAddr
	self, client, other := a("10.99.0.1"), a("10.96.0.1"), a("10.97.0.1")
	mesh := []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}
	f := New()
	f.SetLocal(self)
	pub := a("93.184.215.14")
	if f.Inbound(tcp(client, pub, 40000, 443, syn)) {
		t.Fatal("forwarded before SetExit")
	}
	f.SetExit(Exit{Clients: []netip.Addr{client}, Mesh: mesh})
	f.SetExitOpen(true)
	if !f.Inbound(tcp(client, pub, 40000, 443, syn)) || !f.Inbound(udp(client, pub, 40000, 53)) {
		t.Fatal("the exit client's packets to a public address were dropped")
	}
	if f.Inbound(tcp(other, pub, 40000, 443, syn)) {
		t.Error("a peer that is no exit client was forwarded")
	}
	for _, dst := range []string{"169.254.169.254", "172.31.0.2", "10.97.0.1", "127.0.0.1", "192.168.1.1", "100.100.1.1", "224.0.0.1", "0.1.2.3", "168.63.129.16", "255.255.255.255"} {
		if f.Inbound(tcp(client, a(dst), 40000, 80, syn)) {
			t.Errorf("forwarded to %s", dst)
		}
	}
	if f.Exited() != 2 {
		t.Errorf("exited %d, want 2", f.Exited())
	}
	// A fragment, the first or a later one, isn't forwarded.
	for _, flags := range []uint16{0x2000, 0x2010, 0x0010} {
		p := udp(client, pub, 40000, 53)
		binary.BigEndian.PutUint16(p[6:], flags)
		if f.Inbound(p) || f.Exited() != 2 {
			t.Errorf("a fragment (%#x) was forwarded", flags)
		}
	}
	// Its own address still follows the rules (none here).
	if f.Inbound(tcp(client, self, 40000, 22, syn)) {
		t.Error("being an exit opened the node's own address")
	}
	f.SetExit(Exit{})
	if f.Inbound(tcp(client, pub, 40001, 443, syn)) {
		t.Error("forwarded after the exit was turned off")
	}
}

// An address the exit host itself holds is no exit destination, whatever
// range it is in: what comes through the tunnel for the host is for its
// mesh address, under the inbound rules, and for nothing else of it.
func TestExitNeverToTheHostsOwnAddresses(t *testing.T) {
	a := netip.MustParseAddr
	self, client := a("10.99.0.1"), a("10.96.0.1")
	uplink, second := a("203.0.113.10"), a("198.51.100.6")
	elsewhere := a("203.0.113.11") // on the same network, another machine
	f := New()
	f.SetLocal(self)
	f.SetRules(nil)
	f.SetExit(Exit{Clients: []netip.Addr{client}, Mesh: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}, Host: []netip.Addr{uplink, second, self}})
	f.SetExitOpen(true)
	for _, dst := range []netip.Addr{uplink, second} {
		for _, pkt := range [][]byte{tcp(client, dst, 40000, 22, syn), udp(client, dst, 40000, 53), icmpEcho(client, dst, 8, 7)} {
			if f.Inbound(pkt) {
				t.Errorf("a packet for the host's own address %v was passed to the OS", dst)
			}
		}
	}
	if !f.Inbound(tcp(client, elsewhere, 40000, 22, syn)) {
		t.Error("another machine's public address was refused")
	}
	if f.Exited() != 1 {
		t.Errorf("exited %d, want 1", f.Exited())
	}
	// The list follows the host: an address it no longer holds is the
	// internet's again, one it gained is not.
	f.SetExit(Exit{Clients: []netip.Addr{client}, Host: []netip.Addr{elsewhere}})
	if !f.Inbound(tcp(client, uplink, 40001, 22, syn)) || f.Inbound(tcp(client, elsewhere, 40001, 22, syn)) {
		t.Error("the filter kept the host's earlier addresses")
	}
	if ExitDestination(uplink, nil, []netip.Addr{uplink}) || !ExitDestination(uplink, nil, nil) {
		t.Error("ExitDestination and the host's addresses")
	}
}

// Nothing is passed for exit clients until the OS side is said to be in
// place, and nothing once it is said not to be.
func TestExitClosedUntilOpen(t *testing.T) {
	a := netip.MustParseAddr
	client, pub := a("10.96.0.1"), a("93.184.215.14")
	f := New()
	f.SetLocal(a("10.99.0.1"))
	f.SetExit(Exit{Clients: []netip.Addr{client}})
	if f.Inbound(tcp(client, pub, 40000, 443, syn)) {
		t.Fatal("passed before the exit was open")
	}
	f.SetExitOpen(true)
	if !f.Inbound(tcp(client, pub, 40000, 443, syn)) {
		t.Fatal("dropped while open")
	}
	f.SetExitOpen(false)
	if f.Inbound(tcp(client, pub, 40000, 443, syn)) || f.Inbound(tcp(client, pub, 40000, 443, 0x10)) {
		t.Fatal("passed after the exit was closed")
	}
	if f.Exited() != 1 {
		t.Errorf("exited %d, want 1", f.Exited())
	}
}

// A packet with IP options is not forwarded for an exit client.
func TestExitNoIPOptions(t *testing.T) {
	a := netip.MustParseAddr
	client, pub := a("10.96.0.1"), a("93.184.215.14")
	f := New()
	f.SetLocal(a("10.99.0.1"))
	f.SetExit(Exit{Clients: []netip.Addr{client}})
	f.SetExitOpen(true)
	plain := udp(client, pub, 40000, 53)
	// The same datagram with four bytes of options (a no-op run).
	opt := append(append(slices.Clone(plain[:20]), 1, 1, 1, 1), plain[20:]...)
	opt[0] = 0x46
	opt[2], opt[3] = byte(len(opt)>>8), byte(len(opt))
	if !f.Inbound(plain) {
		t.Fatal("the plain datagram was dropped")
	}
	if f.Inbound(opt) {
		t.Fatal("a packet with IP options was forwarded")
	}
}

// An ICMP error of a client's goes out if it is about a packet that client was
// sent. The host's connection tracking looks at the packet it quotes and not at
// who sends it, so one about another client's connection, or one of the host's
// own, would end that connection at the far end.
func TestExitErrorsAreAboutTheClientsOwnPackets(t *testing.T) {
	a := netip.MustParseAddr
	client, other, uplink, far := a("10.96.0.1"), a("10.96.0.2"), a("203.0.113.10"), a("198.51.100.7")
	f := New()
	f.SetLocal(a("10.99.0.1"))
	f.SetExit(Exit{Clients: []netip.Addr{client, other}, Mesh: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}, Host: []netip.Addr{uplink}})
	f.SetExitOpen(true)
	for _, tc := range []struct {
		what   string
		quoted []byte
		want   bool
	}{
		{"a datagram it was sent", udp(far, client, 443, 5000), true},
		{"a TCP packet it was sent", tcp(far, client, 443, 5000, 0x10), true},
		{"an echo reply it was sent", icmpEcho(far, client, 0, 7), true},
		{"a datagram another client was sent", udp(far, other, 443, 5000), false},
		{"a TCP packet another client was sent", tcp(far, other, 443, 5000, 0x10), false},
		{"a datagram the host itself was sent", udp(far, uplink, 443, 5000), false},
		{"a datagram another client sent", udp(other, far, 5000, 443), false},
		{"nothing that can be read", []byte{0x45}, false},
	} {
		before := f.Exited()
		if got := f.Inbound(icmpError(client, far, tc.quoted)); got != tc.want {
			t.Errorf("an error about %s: passed on %v, want %v", tc.what, got, tc.want)
		}
		if passed := f.Exited() - before; (passed == 1) != tc.want {
			t.Errorf("an error about %s: %d packets counted as forwarded", tc.what, passed)
		}
	}
}

// ExitRoutes is IPv4 without the ranges an exit never forwards to: every
// address is in exactly one of the two, no route covers a mesh address,
// and the routes don't overlap.
func TestExitRoutesAreIPv4WithoutBlocked(t *testing.T) {
	mesh := []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12"), netip.MustParsePrefix("172.20.0.0/14"), netip.MustParsePrefix("fd7a:5ab::/48")}
	routes, blocked := ExitRoutes(mesh), ExitBlocked(mesh)
	in := func(ps []netip.Prefix, a netip.Addr) int {
		n := 0
		for _, p := range ps {
			if p.Contains(a) {
				n++
			}
		}
		return n
	}
	for _, p := range routes {
		if !p.Addr().Is4() || p != p.Masked() || p.Bits() == 0 {
			t.Fatalf("route %v", p)
		}
		for _, b := range blocked {
			if p.Overlaps(b) {
				t.Fatalf("route %v overlaps %v, which an exit never forwards to", p, b)
			}
		}
	}
	// The edges of every prefix on either side, and addresses at random.
	var probes []netip.Addr
	for _, p := range slices.Concat(routes, blocked) {
		if !p.Addr().Is4() {
			continue
		}
		first := p.Masked().Addr()
		last := first.As4()
		for i := p.Bits(); i < 32; i++ {
			last[i/8] |= 0x80 >> (i % 8)
		}
		probes = append(probes, first, netip.AddrFrom4(last), first.Prev(), netip.AddrFrom4(last).Next())
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		v := rng.Uint32()
		probes = append(probes, netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}))
	}
	for _, a := range probes {
		if !a.IsValid() {
			continue // before 0.0.0.0, after 255.255.255.255
		}
		r, b := in(routes, a), in(blocked, a)
		if r > 1 || (r == 1) == (b > 0) {
			t.Fatalf("%v: in %d routes and %d blocked ranges", a, r, b)
		}
		if (r == 1) != ExitDestination(a, mesh, nil) {
			t.Fatalf("%v: routed to the exit %v, an exit destination %v", a, r == 1, ExitDestination(a, mesh, nil))
		}
	}
	for _, s := range []string{"10.96.0.7", "10.111.255.255", "10.95.255.255", "172.21.3.4", "192.168.1.1", "127.0.0.1", "169.254.169.254"} {
		if in(routes, netip.MustParseAddr(s)) != 0 {
			t.Errorf("%s is routed to the exit", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "9.255.255.255", "11.0.0.0", "168.63.129.17", "203.0.113.9", "223.255.255.255"} {
		if in(routes, netip.MustParseAddr(s)) != 1 {
			t.Errorf("%s is not routed to the exit", s)
		}
	}
	if n := len(routes); n > 128 {
		t.Errorf("%d routes", n)
	}
}
