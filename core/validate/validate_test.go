// SPDX-License-Identifier: BSD-2-Clause

package validate

import (
	"net/netip"
	"strings"
	"testing"
)

func TestLabel(t *testing.T) {
	for _, ok := range []string{"a", "core", "edge-2", "x0", strings.Repeat("a", 63)} {
		if err := Label(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-a", "a-", "A", "a_b", "a.b", "www", "relay", "_zp", strings.Repeat("a", 64), "é"} {
		if Label(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func current() Deployment {
	return Deployment{
		ControlHost: "hyperspace.teammirae.dev",
		RPID:        "hyperspace.teammirae.dev",
		MeshDomain:  "subspace.teammirae.dev",
		MeshCIDR:    []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12"), netip.MustParsePrefix("fd7a:5ab5:7ace::/48")},
		GateDomain:  "zeropoint.teammirae.dev",
	}
}

// The values in spec §0 must pass.
func TestDeploymentSpecValues(t *testing.T) {
	if err := current().Check(); err != nil {
		t.Fatal(err)
	}
}

func TestDeploymentRules(t *testing.T) {
	cases := map[string]func(*Deployment){
		"control host inside mesh":     func(d *Deployment) { d.ControlHost, d.RPID = "x.subspace.teammirae.dev", "x.subspace.teammirae.dev" },
		"control host inside gate":     func(d *Deployment) { d.ControlHost, d.RPID = "x.zeropoint.teammirae.dev", "x.zeropoint.teammirae.dev" },
		"rp id covers the gate zone":   func(d *Deployment) { d.RPID = "teammirae.dev" },
		"control host outside rp id":   func(d *Deployment) { d.RPID = "other.teammirae.dev" },
		"gate inside mesh":             func(d *Deployment) { d.GateDomain = "gate.subspace.teammirae.dev" },
		"mesh equals gate":             func(d *Deployment) { d.GateDomain = d.MeshDomain },
		"mesh cidr in tailscale range": func(d *Deployment) { d.MeshCIDR = []netip.Prefix{netip.MustParsePrefix("100.100.0.0/16")} },
		"mesh cidr public":             func(d *Deployment) { d.MeshCIDR = []netip.Prefix{netip.MustParsePrefix("8.8.0.0/16")} },
		"mesh cidr not canonical":      func(d *Deployment) { d.MeshCIDR = []netip.Prefix{netip.MustParsePrefix("10.96.0.1/12")} },
		"no ipv4 mesh":                 func(d *Deployment) { d.MeshCIDR = d.MeshCIDR[1:] },
		"two ipv4 meshes":              func(d *Deployment) { d.MeshCIDR = append(d.MeshCIDR, netip.MustParsePrefix("10.200.0.0/16")) },
		"bad domain":                   func(d *Deployment) { d.MeshDomain = "subspace" },
	}
	for name, mut := range cases {
		d := current()
		mut(&d)
		if d.Check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWithin(t *testing.T) {
	if !Within("a.b.c", "b.c") || !Within("b.c", "b.c") || Within("ab.c", "b.c") || Within("b.c", "a.b.c") {
		t.Fatal("Within is wrong")
	}
}
