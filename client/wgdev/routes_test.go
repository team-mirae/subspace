// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/team-mirae/subspace/client/filter"
	"github.com/team-mirae/subspace/core/wireguard"
)

// slowRoutes is the longest-prefix match as the device made it before it
// had a routeTable, and as the definition has it: single addresses first,
// of which the last one listed counts, then every other prefix in turn,
// longest first, and of the same prefix the first one listed.
type slowRoutes struct {
	hosts map[netip.Addr]*peer
	nets  []route
}

func newSlowRoutes(hosts map[netip.Addr]*peer, nets []route) slowRoutes {
	nets = slices.Clone(nets)
	slices.SortStableFunc(nets, func(a, b route) int { return b.prefix.Bits() - a.prefix.Bits() })
	return slowRoutes{hosts, nets}
}

func (s slowRoutes) find(dst netip.Addr) *peer {
	if p := s.hosts[dst]; p != nil {
		return p
	}
	for _, r := range s.nets {
		if r.prefix.Contains(dst) {
			return r.p
		}
	}
	return nil
}

// split sorts allowed IPs into the two kinds, as SetPeers does.
func split(rs []route) (map[netip.Addr]*peer, []route) {
	hosts := map[netip.Addr]*peer{}
	var nets []route
	for _, r := range rs {
		if r.prefix.IsSingleIP() {
			hosts[r.prefix.Addr()] = r.p
		} else if r.prefix.IsValid() {
			nets = append(nets, route{r.prefix.Masked(), r.p})
		}
	}
	return hosts, nets
}

// around are the addresses where an answer can change: a prefix's first and
// last one, and their neighbours outside it.
func around(p netip.Prefix) []netip.Addr {
	first := p.Masked().Addr()
	b := first.AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	last, _ := netip.AddrFromSlice(b)
	out := []netip.Addr{first, last}
	for _, a := range []netip.Addr{first.Prev(), last.Next()} {
		if a.IsValid() { // not past either end of the family
			out = append(out, a)
		}
	}
	return out
}

// The table's answer is the longest-prefix match, for random sets of
// prefixes of both families that nest, touch, repeat and reach the ends of
// the address space, at every address where the answer can change and at
// random ones.
func TestRouteTableIsLongestPrefixMatch(t *testing.T) {
	r := rand.New(rand.NewPCG(8, 6))
	peers := make([]*peer, 5)
	for i := range peers {
		peers[i] = &peer{key: wireguard.PublicKey{byte(i + 1)}}
	}
	randAddr := func() netip.Addr {
		// From a small part of the space, so that prefixes nest and touch,
		// and now and then from its ends.
		ends := r.IntN(4)
		if r.IntN(2) == 0 {
			b := [4]byte{10, byte(r.IntN(3)), byte(r.IntN(4)), byte(r.IntN(256))}
			switch ends {
			case 0:
				b = [4]byte{}
			case 1:
				b = [4]byte{255, 255, 255, byte(255 - r.IntN(4))}
			}
			return netip.AddrFrom4(b)
		}
		b := [16]byte{0xfd, 0x7a, 7: byte(r.IntN(3)), 8: byte(r.IntN(3)), 15: byte(r.IntN(256))}
		switch ends {
		case 0:
			b = [16]byte{15: byte(r.IntN(3))}
		case 1:
			for i := range b {
				b[i] = 0xff
			}
		case 2:
			b = [16]byte{10: 0xff, 11: 0xff, 12: 10, 15: byte(r.IntN(3))} // IPv4-mapped: an IPv6 address like any other
		}
		return netip.AddrFrom16(b)
	}
	owned, nobody := 0, 0
	for round := range 3000 {
		var rs []route
		for range r.IntN(24) {
			a := randAddr()
			bits := r.IntN(a.BitLen() + 1)
			if r.IntN(3) > 0 {
				bits = a.BitLen() - r.IntN(12)
			}
			rs = append(rs, route{netip.PrefixFrom(a, bits), peers[r.IntN(len(peers))]})
			if r.IntN(6) == 0 { // the same prefix for another peer too
				rs = append(rs, route{netip.PrefixFrom(a, bits), peers[r.IntN(len(peers))]})
			}
		}
		hosts, nets := split(rs)
		table, slow := newRouteTable(hosts, nets), newSlowRoutes(hosts, nets)
		for _, g := range []ranges{table.v4, table.v6} {
			for i := 1; i < len(g.from); i++ {
				if !g.from[i-1].less(g.from[i]) || g.owner[i-1] == g.owner[i] {
					t.Fatalf("round %d: range %d is out of order or has its neighbour's owner", round, i)
				}
			}
			if n := len(g.from); n > 2*len(nets)+1 {
				t.Fatalf("round %d: %d ranges for %d prefixes", round, n, len(nets))
			}
		}
		var try []netip.Addr
		for _, x := range rs {
			try = append(try, around(x.prefix)...)
		}
		for range 20 {
			try = append(try, randAddr())
		}
		for _, a := range append(try, netip.Addr{}) {
			got, want := table.find(a), slow.find(a)
			if got != want {
				t.Fatalf("round %d: %v belongs to %v, want %v; allowed IPs %v", round, a, got, want, rs)
			}
			if want == nil {
				nobody++
			} else {
				owned++
			}
		}
	}
	if owned < 10000 || nobody < 10000 {
		t.Fatalf("%d addresses with an owner and %d without: the rounds don't cover both", owned, nobody)
	}
}

// The table of a node that uses an exit: every address the exit carries is
// the exit's, every mesh host its own, every other mesh address and what no
// exit forwards to nobody's; and the exit's prefixes are few ranges.
func TestRouteTableWithExit(t *testing.T) {
	mesh := []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}
	exit, host := &peer{key: wireguard.PublicKey{1}}, &peer{key: wireguard.PublicKey{2}}
	var rs []route
	for _, p := range filter.ExitRoutes(mesh) {
		rs = append(rs, route{p, exit})
	}
	rs = append(rs, route{netip.MustParsePrefix("10.96.0.2/32"), exit}, route{netip.MustParsePrefix("10.96.0.3/32"), host})
	hosts, nets := split(rs)
	table, slow := newRouteTable(hosts, nets), newSlowRoutes(hosts, nets)
	if n := len(table.v4.from); n >= len(nets) {
		t.Errorf("%d ranges for the exit's %d prefixes", n, len(nets))
	}
	for a, want := range map[string]*peer{"8.8.8.8": exit, "203.0.113.5": exit, "1.1.1.1": exit, "10.96.0.2": exit, "10.96.0.3": host,
		"10.96.0.4": nil, "192.168.1.1": nil, "127.0.0.1": nil, "224.0.0.1": nil, "2001:db8::1": nil} {
		if got := table.find(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s belongs to %v, want %v", a, got, want)
		}
	}
	for _, r := range nets {
		for _, a := range around(r.prefix) {
			if got, want := table.find(a), slow.find(a); got != want {
				t.Fatalf("%v belongs to %v, want %v", a, got, want)
			}
		}
	}
}

// Packets are routed while the peers change: every look-up gives one of the
// owners the address had, never a mixture, and once SetPeers has returned
// the new one.
func TestRouteWhileSetPeers(t *testing.T) {
	d, _, _ := benchDevices(t, 3)
	ka, _ := wireguard.GeneratePrivateKey(nil)
	kb, _ := wireguard.GeneratePrivateKey(nil)
	pfx := []netip.Prefix{netip.MustParsePrefix("10.200.0.0/16"), netip.MustParsePrefix("10.200.1.1/32")}
	sets := [][]PeerConfig{
		{{PublicKey: ka.Public(), AllowedIPs: pfx}, {PublicKey: kb.Public()}},
		{{PublicKey: ka.Public()}, {PublicKey: kb.Public(), AllowedIPs: pfx}},
	}
	d.SetPeers(sets[0])
	pa, pb := d.peer(ka.Public()), d.peer(kb.Public())
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				for _, a := range []string{"10.200.7.7", "10.200.1.1"} {
					if p := d.route(netip.MustParseAddr(a)); p != pa && p != pb {
						t.Errorf("%s belongs to %v", a, p)
						return
					}
				}
			}
		})
	}
	for i := range 2000 {
		d.SetPeers(sets[i%2])
		want := []*peer{pa, pb}[i%2]
		if got := d.route(netip.MustParseAddr("10.200.7.7")); got != want {
			t.Fatalf("after SetPeers %d the address is still another peer's", i)
		}
	}
	close(stop)
	wg.Wait()
	// A peer that is removed: nothing is routed to it, and what a packet
	// that had found it just before does with it sends nothing.
	d.SetPeers(nil)
	if p := d.route(netip.MustParseAddr("10.200.7.7")); p != nil {
		t.Fatalf("an address of a removed peer belongs to %v", p)
	}
	tx := pa.tx
	pa.send(make([]byte, 100), &work{}, false)
	if pa.tx != tx {
		t.Fatal("a packet was sent to a removed peer")
	}
}
