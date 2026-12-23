// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/netlink"
)

// leftoverHost is a host's interfaces, nftables tables and unreachable
// routes, as removeLeftovers sees them.
type leftoverHost struct {
	links  map[string]string // name -> kind
	tables []string
	routes []netlink.Route
	lease  time.Time // the out guard's
	fail   error     // reading the lease
}

func (h *leftoverHost) LeaseEnd(string) (time.Time, error) { return h.lease, h.fail }

func (h *leftoverHost) RenewLease(_ string, old, until time.Time) error {
	if !old.Equal(h.lease) {
		return syscall.ENOENT
	}
	h.lease = until
	return nil
}

func (h *leftoverHost) LinkByName(name string) (netlink.Link, error) {
	kind, ok := h.links[name]
	if !ok {
		return netlink.Link{}, &netlink.Error{Op: "get link " + name, Errno: syscall.ENODEV}
	}
	return netlink.Link{Name: name, Kind: kind}, nil
}

func (h *leftoverHost) DeleteLink(name string) error { delete(h.links, name); return nil }

func (h *leftoverHost) Tables() ([]string, error) { return h.tables, nil }

func (h *leftoverHost) DeleteTable(name string) error {
	h.tables = slices.DeleteFunc(h.tables, func(t string) bool { return t == name })
	return nil
}

func (h *leftoverHost) UnreachableRoutes() ([]netlink.Route, error) {
	return slices.Clone(h.routes), nil
}

func (h *leftoverHost) DeleteUnreachableRoute(r netlink.Route) error {
	h.routes = slices.DeleteFunc(h.routes, func(x netlink.Route) bool {
		return x.Dst == r.Dst && x.Metric == r.Metric && x.Table == r.Table
	})
	return nil
}

// What a killed daemon left (finding #112): its kernel interface, still
// carrying traffic with the old peers, and its table go; the unreachable
// routes beneath the mesh ranges stay for the restart unless subspace goes
// for good (uninstall), and nobody else's link, table or route is touched,
// not even an unreachable route at the same metric to another prefix.
func TestRemoveLeftovers(t *testing.T) {
	mesh := []netip.Prefix{netip.MustParsePrefix("10.251.0.0/16"), netip.MustParsePrefix("fd00:251::/48")}
	stop4 := netlink.Route{Dst: mesh[0], Metric: backstopMetric}
	stop6 := netlink.Route{Dst: mesh[1], Metric: backstopMetric}
	theirs := []netlink.Route{
		{Dst: netip.MustParsePrefix("192.0.2.0/24")},                                        // someone's own
		{Dst: netip.MustParsePrefix("198.51.100.0/24"), Metric: backstopMetric, Table: 100}, // another table
		{Dst: mesh[0], Metric: backstopMetric, Table: 100},                                  // a mesh range, another table
		{Dst: mesh[0], Metric: 1024},                                                        // a mesh range, another metric
		{Dst: netip.MustParsePrefix("203.0.113.0/24"), Metric: backstopMetric},              // our metric, not a mesh range
		{Dst: netip.MustParsePrefix("2001:db8:3::/48"), Metric: backstopMetric},             // the same in IPv6
		{Dst: netip.MustParsePrefix("10.251.7.0/24"), Metric: backstopMetric},               // inside a mesh range, not it
	}
	host := func() *leftoverHost {
		return &leftoverHost{
			links:  map[string]string{LinuxInterface: "wireguard", "wg0": "wireguard"},
			tables: []string{"filter", TableName},
			routes: append([]netlink.Route{stop4, stop6}, theirs...),
		}
	}

	h := host()
	done, err := removeLeftovers(h, LinuxInterface, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := h.links[LinuxInterface]; ok || h.links["wg0"] == "" {
		t.Errorf("links left: %v", h.links)
	}
	if !slices.Equal(h.tables, []string{"filter"}) {
		t.Errorf("tables left: %v", h.tables)
	}
	if len(h.routes) != 2+len(theirs) {
		t.Errorf("a stop took routes: %v", h.routes)
	}
	if got := strings.Join(done, ", "); got != "interface subspace0, nftables table subspace" {
		t.Errorf("reported %q", got)
	}

	h = host()
	done, err = removeLeftovers(h, LinuxInterface, mesh, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(h.routes, theirs) {
		t.Errorf("on uninstall, routes left: %v", h.routes)
	}
	if got := strings.Join(done, ", "); got != "interface subspace0, nftables table subspace, unreachable route to 10.251.0.0/16, unreachable route to fd00:251::/48" {
		t.Errorf("reported %q", got)
	}

	// Nothing left: nothing to do, no error. A TUN of the same name (a
	// userspace datapath that runs) is not ours to take.
	h = &leftoverHost{links: map[string]string{LinuxInterface: "tun"}}
	if done, err := removeLeftovers(h, LinuxInterface, mesh, false); err != nil || len(done) != 0 || h.links[LinuxInterface] != "tun" {
		t.Errorf("on a clean host: %v, %v, %v", done, err, h.links)
	}
}

// A node held to its exit stays held once its daemon is gone, for a minute at
// most: a killed daemon's table has its long lease cut, a stopped one's keeps
// what it has, and neither gets more by being looked at again. Not held, or
// where the lease can't be cut, the table goes.
func TestLeftoverExitGuard(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	for _, tc := range []struct {
		name  string
		held  bool
		lease time.Duration // what is left of it
		fail  error
		most  time.Duration // what may be left after; 0: the table is gone
	}{
		{"killed", true, outGuardLease, nil, outGuardStay},
		{"stopped a while ago", true, 20 * time.Second, nil, 20 * time.Second},
		{"over", true, -time.Second, nil, 0},
		{"not held", false, outGuardLease, nil, 0},
		{"a lease that can't be read", true, outGuardLease, errors.New("netlink: invalid argument"), 0},
	} {
		h := &leftoverHost{tables: []string{"filter", TableName, OutGuardTableName}, lease: now.Add(tc.lease), fail: tc.fail}
		for range 2 { // as when the next daemon fails before it gets to its own
			if _, err := removeLeftovers(h, LinuxInterface, nil, tc.held); err != nil && !errors.Is(err, tc.fail) {
				t.Errorf("%s: %v", tc.name, err)
			}
			if slices.Contains(h.tables, TableName) {
				t.Errorf("%s: the policy table stays", tc.name)
			}
			if there := slices.Contains(h.tables, OutGuardTableName); there != (tc.most > 0) {
				t.Fatalf("%s: the guard is there: %v", tc.name, there)
			}
			if tc.most > 0 && h.lease.After(time.Now().Add(tc.most)) {
				t.Errorf("%s: the guard holds the host for another %s", tc.name, time.Until(h.lease))
			}
			if tc.most > 0 && time.Until(h.lease) < tc.most-10*time.Second {
				t.Errorf("%s: the guard ends in %s already", tc.name, time.Until(h.lease))
			}
		}
	}
	h := &leftoverHost{tables: []string{"filter", OutGuardTableName}}
	if err := dropExitGuard(h); err != nil || !slices.Equal(h.tables, []string{"filter"}) {
		t.Errorf("dropped on purpose: %v, %v", err, h.tables)
	}
}
