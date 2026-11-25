// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// A node that fails closed keeps what sends mesh traffic and names into the
// tunnel (address, mesh ranges, mesh domain) and drops everything they
// could reach (finding #28).
func TestClosedMap(t *testing.T) {
	pfx := netip.MustParsePrefix
	now := time.Now()
	held := &api.NetMap{Version: 7, LeaseExpires: now.Add(-time.Minute), MeshDomain: "mesh.example",
		Self:          api.Self{NodeID: "n1", MeshIP4: netip.MustParseAddr("10.97.0.5")},
		Peers:         []api.Peer{{NodeID: "n2"}},
		Inbound:       []api.InboundRule{{}},
		DNS:           []api.DNSRecord{{Name: "db.core.mesh.example", Addr: netip.MustParseAddr("10.96.0.9")}},
		SearchDomains: []string{"core.mesh.example"},
		DNSUpstreams:  []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")},
		MeshRanges:    []netip.Prefix{pfx("10.96.0.0/12")},
		Relays:        []api.Relay{{Name: "aws"}},
	}
	c := closedMap(held, held.LeaseExpires)
	if len(c.Peers) != 0 || len(c.Inbound) != 0 || len(c.DNS) != 0 || len(c.Relays) != 0 || c.Tickets != nil {
		t.Fatalf("closed map still carries peers, rules, names or relays: %+v", c)
	}
	if c.Self != held.Self || c.MeshDomain != held.MeshDomain || !slices.Equal(c.MeshRanges, held.MeshRanges) ||
		!slices.Equal(c.SearchDomains, held.SearchDomains) || !slices.Equal(c.DNSUpstreams, held.DNSUpstreams) {
		t.Fatalf("closed map lost the address, ranges or DNS setup: %+v", c)
	}
	if c.Version != 0 || time.Now().Before(c.LeaseExpires) {
		t.Fatalf("closed map: version %d, lease %v; want 0 and over", c.Version, c.LeaseExpires)
	}
	if c := closedMap(nil, now); len(c.Peers) != 0 || time.Now().Before(c.LeaseExpires) {
		t.Fatalf("closed map from nothing: %+v", c)
	}
}

func TestMeshRanges(t *testing.T) {
	pfx := netip.MustParsePrefix
	in := []netip.Prefix{pfx("10.96.0.0/12"), pfx("fd7a:5ab::/48"), pfx("0.0.0.0/0"), pfx("8.8.8.0/24"), pfx("10.0.0.0/7"),
		netip.PrefixFrom(netip.MustParseAddr("10.96.0.1"), 12), {}}
	want := []netip.Prefix{pfx("10.96.0.0/12"), pfx("fd7a:5ab::/48")}
	if got := meshRanges(in); !slices.Equal(got, want) {
		t.Fatalf("mesh ranges: got %v, want %v", got, want)
	}
}

// Candidates a node can't dial never reach the datapath (finding #30): one
// with a zone made the kernel refuse every peer change.
func TestUsableEndpoints(t *testing.T) {
	ap := netip.MustParseAddrPort
	mesh := []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}
	in := []netip.AddrPort{
		ap("[2001:db8::1%eth0]:41820"), // zone
		ap("[fe80::1]:41820"),          // link-local
		ap("127.0.0.1:41820"),          // loopback
		ap("0.0.0.0:41820"),            // unspecified
		ap("224.0.0.1:41820"),          // multicast
		ap("10.97.0.3:41820"),          // inside the mesh
		ap("203.0.113.7:0"),            // no port
		ap("[::ffff:203.0.113.7]:41820"),
		ap("203.0.113.7:41820"), // the same, unmapped
		ap("192.168.1.10:41820"),
		ap("[2001:db8::2]:41820"),
		{},
	}
	want := []netip.AddrPort{ap("203.0.113.7:41820"), ap("192.168.1.10:41820"), ap("[2001:db8::2]:41820")}
	if got := usableEndpoints(in, mesh); !slices.Equal(got, want) {
		t.Fatalf("usable endpoints: got %v, want %v", got, want)
	}
}
