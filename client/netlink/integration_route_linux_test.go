// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package netlink

import (
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// An unreachable route under the interface's own route to the same prefix
// is not used while the interface is there, and takes over when it goes:
// addresses in the prefix are then refused, not sent wherever the other
// routes (the default route) would take them.
func TestIntegrationUnreachableRoute(t *testing.T) {
	c := needRoot(t)
	freshLink(t, c, testIf)
	if err := c.SetLinkUp(testIf, true); err != nil {
		t.Fatal(err)
	}
	backstops := []Route{
		{Dst: netip.MustParsePrefix("10.251.0.0/16"), Metric: 2147483647},
		{Dst: netip.MustParsePrefix("fd00:251::/48"), Metric: 2147483647},
	}
	t.Cleanup(func() {
		for _, r := range backstops {
			c.DeleteUnreachableRoute(r)
		}
	})
	for _, r := range backstops {
		if err := c.AddRoute(testIf, Route{Dst: r.Dst}); err != nil {
			t.Fatal(err)
		}
		for range 2 { // adding it again replaces it
			if err := c.AddUnreachableRoute(r); err != nil {
				t.Fatal(err)
			}
		}
	}
	get := func(a string) (string, bool) {
		out, err := exec.Command("ip", "route", "get", a).CombinedOutput()
		return string(out), err == nil
	}
	for _, a := range []string{"10.251.3.4", "fd00:251::5"} {
		if out, ok := get(a); !ok || !strings.Contains(out, "dev "+testIf) {
			t.Errorf("with the interface up, %s is not routed to it: %s", a, out)
		}
	}
	listed, err := c.UnreachableRoutes()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range backstops {
		if !slices.Contains(listed, r) {
			t.Errorf("UnreachableRoutes %+v lacks %+v", listed, r)
		}
	}
	if out := sh(t, "ip", "route", "show", "type", "unreachable"); !strings.Contains(out, "unreachable 10.251.0.0/16") || !strings.Contains(out, "metric 2147483647") {
		t.Errorf("ip route: %s", out)
	}
	if err := c.DeleteLink(testIf); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"10.251.3.4", "fd00:251::5"} {
		if out, ok := get(a); ok {
			t.Errorf("with the interface gone, %s is still routed: %s", a, out)
		}
	}
	for _, r := range backstops {
		if err := c.DeleteUnreachableRoute(r); err != nil {
			t.Fatal(err)
		}
	}
	if out := sh(t, "ip", "route", "show", "type", "unreachable") + sh(t, "ip", "-6", "route", "show", "type", "unreachable"); strings.Contains(out, "251") {
		t.Errorf("unreachable routes left: %s", out)
	}
}
