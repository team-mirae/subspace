// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// Finding #36: which of a node's reports become candidates on its word,
// and which addresses a peer's observation may confirm.
func TestCandidateRules(t *testing.T) {
	ap := netip.MustParseAddrPort
	base := nodeState{Public: netip.MustParseAddr("203.0.113.9"), WGPort: 51820, NAT: "endpoint-independent",
		Endpoints: []netip.AddrPort{ap("192.168.1.10:51820"), ap("[2001:db8::10]:51820")}}
	with := func(nat string, mapped ...string) nodeState {
		s := base
		s.NAT = nat
		for _, m := range mapped {
			s.Mapped = append(s.Mapped, ap(m))
		}
		return s
	}
	for _, c := range []struct {
		what string
		s    nodeState
		want []string
	}{
		{"an IPv4 mapping on the address the syncs come from", with("endpoint-independent", "203.0.113.9:41000"), []string{"203.0.113.9:41000"}},
		{"an IPv4 mapping on another address (a relay's echo is not authenticated)", with("endpoint-independent", "198.51.100.66:41000"), nil},
		// A public IPv6 address the node only says is its own is no more
		// its mapping's than its endpoint's (round 11).
		{"an IPv6 mapping beside a public address the node only reports", with("endpoint-independent", "[2001:db8::10]:41000"), nil},
		{"an IPv6 mapping in the /64 its syncs come from", func() nodeState {
			s := with("endpoint-independent", "[2001:db8::10]:41000")
			s.Public = netip.MustParseAddr("2001:db8::77")
			return s
		}(), []string{"[2001:db8::10]:41000"}},
		{"a symmetric NAT", with("symmetric", "203.0.113.9:41000"), nil},
		{"a NAT of unknown kind", with("unknown", "203.0.113.9:41000"), nil},
		{"no NAT report", with("", "203.0.113.9:41000"), nil},
	} {
		var want []netip.AddrPort
		for _, w := range c.want {
			want = append(want, ap(w))
		}
		if got := c.s.mappedCandidates(); !slices.Equal(got, want) {
			t.Errorf("%s: offered %v, want %v", c.what, got, want)
		}
	}
	s := with("symmetric", "203.0.113.9:41000", "198.51.100.66:41000", "[2001:db8::99]:41000")
	for addr, want := range map[string]bool{
		"192.168.1.10:51820":         true,  // an interface address it reported
		"192.168.1.10:40000":         false, // the same host, another port
		"203.0.113.9:51820":          true,  // its public address with its WireGuard port
		"203.0.113.9:40000":          false, // its public address, a port it never reported: a neighbour's mapping behind a shared address
		"203.0.113.9:41000":          true,  // a mapping it reported, on its public address
		"198.51.100.66:41000":        false, // a mapping it reported, elsewhere: what a relay made it believe
		"[2001:db8::99]:41000":       false, // the same over IPv6
		"[2001:db8::10]:51820":       true,
		"198.51.100.1:51820":         false,
		"[::ffff:203.0.113.9]:41000": true, // the same address, IPv4-mapped
	} {
		if got := s.confirms(ap(addr)); got != want {
			t.Errorf("an observation at %s confirms: %v, want %v", addr, got, want)
		}
	}
	// Order: the node's own reports, its mappings, its public address,
	// then what peers confirmed.
	// A public address the node reports is passed on only where the node
	// is seen (round 11: on its word alone its peers sent handshakes to
	// any host it named); a private one is its to say.
	es := with("endpoint-independent", "203.0.113.9:41000")
	got := candidates(es, []netip.AddrPort{ap("203.0.113.9:42000"), ap("192.168.1.10:51820")})
	want := []netip.AddrPort{ap("192.168.1.10:51820"), ap("203.0.113.9:41000"), ap("203.0.113.9:51820"), ap("203.0.113.9:42000")}
	if !slices.Equal(got, want) {
		t.Fatalf("candidate order %v, want %v", got, want)
	}
	// Confirmed by a peer, it comes back, after the rest.
	got = candidates(es, []netip.AddrPort{ap("[2001:db8::10]:51820")})
	want = []netip.AddrPort{ap("192.168.1.10:51820"), ap("203.0.113.9:41000"), ap("203.0.113.9:51820"), ap("[2001:db8::10]:51820")}
	if !slices.Equal(got, want) {
		t.Fatalf("with a peer's confirmation %v, want %v", got, want)
	}
	// Syncs from that /64, or from that IPv4 address: passed on at once.
	v6 := es
	v6.Public = netip.MustParseAddr("2001:db8::1")
	if got := candidates(v6, nil); !slices.Contains(got, ap("[2001:db8::10]:51820")) {
		t.Fatalf("an address in the /64 the syncs come from was left out: %v", got)
	}
	v4 := es
	v4.Endpoints = []netip.AddrPort{ap("203.0.113.9:7000"), ap("198.51.100.53:53"), ap("100.64.3.4:51820")}
	if got, want := candidates(v4, nil), []netip.AddrPort{ap("203.0.113.9:7000"), ap("100.64.3.4:51820"), ap("203.0.113.9:41000"), ap("203.0.113.9:51820")}; !slices.Equal(got, want) {
		t.Fatalf("public addresses on the node's word: %v, want %v", got, want)
	}
}

// What a peer's version says is worked out once for all maps: a map for a
// node whose peers report one takes no more allocations to build than one
// whose peers report none.
func TestMapReadsVersionsOnce(t *testing.T) {
	w := newBenchMesh(t, 30, 1)
	c := w.c
	build := func(version string) (allocs float64, told string) {
		c.dynMu.Lock()
		for i, nd := range w.nodes {
			st := benchState(i)
			st.Instance, st.Version = "aaaa1111aaaa1111", version
			c.dyn[nd.ID] = &st
		}
		c.dynGen++
		c.dynMu.Unlock()
		mv := c.mesh()
		return testing.AllocsPerRun(20, func() {
			m, _, err := c.buildNetMap(mv, w.nodes[0].ID, 1, time.Now())
			if err != nil || len(m.Peers) != len(w.nodes)-1 {
				t.Fatalf("%d peers, %v", len(m.Peers), err)
			}
			told = m.Peers[0].ClientVersion
		}), told
	}
	none, _ := build("")
	some, told := build("v0.5.7") // for a later one, a map also lists what the peer takes
	if told != "v0.5.7" {
		t.Fatalf("peers are told of version %q", told)
	}
	if some > none {
		t.Fatalf("%v allocations for a map whose peers report a version, %v where they report none", some, none)
	}
}
