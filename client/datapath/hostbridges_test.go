// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/team-mirae/subspace/client/netlink"
)

// A bridge is the host's own only while it has ports, and all of them are
// the host's end of a container's or a virtual machine's link.
func TestHostBridges(t *testing.T) {
	links := []netlink.Link{
		{Index: 1, Name: "lo"},
		{Index: 2, Name: "eth0"},
		{Index: 3, Name: "docker0", Kind: "bridge"},
		{Index: 4, Name: "veth1", Kind: "veth", Master: 3},
		{Index: 5, Name: "veth2", Kind: "veth", Master: 3},
		{Index: 6, Name: "virbr0", Kind: "bridge"},
		{Index: 7, Name: "vnet0", Kind: "tun", Master: 6},
		{Index: 8, Name: "virbr0-nic", Kind: "dummy", Master: 6},
		// The LAN's bridge, with virtual machines on it as well.
		{Index: 9, Name: "br0", Kind: "bridge"},
		{Index: 10, Name: "eth1", Master: 9},
		{Index: 11, Name: "vnet1", Kind: "tun", Master: 9},
		// One that a VLAN, and one that an overlay's tunnel, leads out of.
		{Index: 12, Name: "br-vlan", Kind: "bridge"},
		{Index: 13, Name: "eth0.7", Kind: "vlan", Master: 12},
		{Index: 14, Name: "cni0", Kind: "bridge"},
		{Index: 15, Name: "veth3", Kind: "veth", Master: 14},
		{Index: 16, Name: "vxlan1", Kind: "vxlan", Master: 14},
		{Index: 17, Name: "br-empty", Kind: "bridge"},
		// Not bridges: a bond, a container's link of its own, this node's.
		{Index: 18, Name: "bond0", Kind: "bond"},
		{Index: 19, Name: "veth4", Kind: "veth", Master: 18},
		{Index: 20, Name: "ve-box", Kind: "veth"},
		{Index: 21, Name: "subspace0", Kind: "tun"},
		// A bridge that is itself a port: another's to judge.
		{Index: 22, Name: "br-in", Kind: "bridge", Master: 9},
		{Index: 23, Name: "veth5", Kind: "veth", Master: 22},
	}
	if got, want := hostBridges(links), []string{"docker0", "virbr0"}; !slices.Equal(got, want) {
		t.Errorf("the host's own bridges: %v, want %v", got, want)
	}
	slices.Reverse(links)
	if got, want := hostBridges(links), []string{"docker0", "virbr0"}; !slices.Equal(got, want) {
		t.Errorf("in another order: %v, want %v", got, want)
	}
	if got := hostBridges(nil); got != nil {
		t.Errorf("without interfaces: %v", got)
	}
}

// Both Linux datapaths give their table the host's own bridges, and
// install it again when those change: a new one's containers get through to
// a published port, and one that a network card was made a port of doesn't.
func TestGuardFollowsHostBridges(t *testing.T) {
	every := bridgeCheckEvery
	bridgeCheckEvery = 0
	defer func() { bridgeCheckEvery = every }()
	ip := netip.MustParseAddr("10.97.0.1")
	docker0 := []netlink.Link{{Index: 2, Name: "eth0"}, {Index: 3, Name: "docker0", Kind: "bridge"}, {Index: 4, Name: "veth1", Kind: "veth", Master: 3}}
	for _, tc := range []struct {
		name string
		make func(t *testing.T) (nl *fakeNL, setAddress func(netip.Addr) error, check func())
	}{
		{"userspace", func(t *testing.T) (*fakeNL, func(netip.Addr) error, func()) {
			nl := newFakeNL()
			ln := &linuxNet{nl: nl, guard: true, log: quiet()}
			return nl, func(a netip.Addr) error { return ln.setAddress("subspace0", a) }, func() { ln.checkGuard() }
		}},
		{"kernel", func(t *testing.T) (*fakeNL, func(netip.Addr) error, func()) {
			k, nl := testKernel(t)
			return nl, k.SetAddress, func() { k.checkTable() }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nl, setAddress, check := tc.make(t)
			want := func(when string, applies int, bridges ...string) {
				t.Helper()
				if got := nl.tables[TableName].HostBridges; !slices.Equal(got, bridges) || nl.applies != applies {
					t.Fatalf("%s: bridges %v after %d applies, want %v after %d", when, got, nl.applies, bridges, applies)
				}
			}
			nl.links = docker0[:1]
			if err := setAddress(ip); err != nil {
				t.Fatal(err)
			}
			n := nl.applies
			want("no bridge", n)
			check()
			want("nothing changed", n)
			nl.links = docker0
			check()
			want("a container's bridge appeared", n+1, "docker0")
			check()
			want("nothing changed", n+1, "docker0")
			// The interfaces can't be read: what was seen last stays.
			nl.fail["Links"] = errors.New("netlink: timed out")
			check()
			want("the interfaces can't be read", n+1, "docker0")
			delete(nl.fail, "Links")
			nl.links = append(slices.Clone(docker0), netlink.Link{Index: 5, Name: "eth1", Master: 3})
			check()
			want("a network card on the bridge", n+2)
		})
	}

	// Between looks nothing is read, unless the ruleset changed: a
	// container runtime that makes a network commits rules for it.
	bridgeCheckEvery = every
	nl := newFakeNL()
	ln := &linuxNet{nl: nl, guard: true, log: quiet()}
	if err := ln.setAddress("subspace0", ip); err != nil {
		t.Fatal(err)
	}
	looks := nl.called("Links")
	nl.links = docker0
	ln.checkGuard()
	if nl.called("Links") != looks || nl.tables[TableName].HostBridges != nil {
		t.Fatal("the interfaces were read again at once")
	}
	nl.gen++
	ln.checkGuard()
	if got := nl.tables[TableName].HostBridges; !slices.Equal(got, []string{"docker0"}) {
		t.Fatalf("after another program's commit: %v", got)
	}
}
