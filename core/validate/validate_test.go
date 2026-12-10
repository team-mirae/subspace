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
	for _, bad := range []string{"", "-a", "a-", "A", "a_b", "a.b", "www", "relay", "_midway", strings.Repeat("a", 64), "é"} {
		if Label(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLoginName(t *testing.T) {
	for _, ok := range []string{"root", "ec2-user", "first.last", "_svc", "Administrator", "u1", "9front", strings.Repeat("a", 32)} {
		if err := LoginName(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-x", "a@b", "a b", "a\tb", "a\n", "a/b", "a:b", "a,b", "é", "a\x00", "a\x1b[2J", strings.Repeat("a", 33)} {
		if LoginName(bad) == nil {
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
		GateDomain:  "midway.teammirae.dev",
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
		"control host inside gate":     func(d *Deployment) { d.ControlHost, d.RPID = "x.midway.teammirae.dev", "x.midway.teammirae.dev" },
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

func TestRelayDomainAndHosts(t *testing.T) {
	base := Deployment{ControlHost: "hyperspace.teammirae.dev", RPID: "hyperspace.teammirae.dev", MeshDomain: "subspace.teammirae.dev",
		GateDomain: "midway.teammirae.dev", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	ok := base
	ok.RelayDomain = "relay.teammirae.dev"
	if err := ok.Check(); err != nil {
		t.Fatalf("relay.teammirae.dev: %v", err)
	}
	for _, bad := range []string{"relay.subspace.teammirae.dev", "teammirae.dev", "midway.teammirae.dev", "x.midway.teammirae.dev"} {
		d := base
		d.RelayDomain = bad
		if d.Check() == nil {
			t.Errorf("relay_domain %q accepted", bad)
		}
	}
	for _, h := range []string{"aws.relay.teammirae.dev", "cafe24.relay.teammirae.dev", "203.0.113.171", "2001:db8::1"} {
		if err := RelayHost(h, "relay.teammirae.dev"); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
	for _, h := range []string{"relay.sjun.me", "public.sjun.me", "relay.teammirae.dev", "aws.relay.teammirae.dev.evil.com", "hyperspace.teammirae.dev", ""} {
		if RelayHost(h, "relay.teammirae.dev") == nil {
			t.Errorf("%q accepted as a relay host", h)
		}
	}
	if RelayHost("aws.relay.teammirae.dev", "") == nil {
		t.Error("a relay name accepted without relay_domain")
	}
}

// A new node can't be named like a top-level domain, except in the relay
// tranche, whose nodes have no name in the mesh's DNS.
func TestNodeName(t *testing.T) {
	for _, s := range []string{"web1", "laptop", "db", "exit-1", "com-1"} {
		if err := NodeName(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"com", "dev", "web", "app", "io", "lan", "internal", "wpad", "relay", "Web", ""} {
		if NodeName(s) == nil {
			t.Errorf("%q accepted as a node name", s)
		}
	}
	if err := NodeName("dev"); err == nil || !strings.Contains(err.Error(), "top-level domain") || !strings.Contains(err.Error(), "dev-1") {
		t.Errorf("a top-level domain's name is refused with %v", err)
	}
	for _, s := range []string{"aws", "com", "relay1"} {
		if err := RelayNodeName(s); err != nil {
			t.Errorf("relay %q: %v", s, err)
		}
	}
	for _, s := range []string{"wpad", "relay", "localhost", "a.b", ""} {
		if RelayNodeName(s) == nil {
			t.Errorf("%q accepted as a relay's name", s)
		}
	}
}

func TestIsTLD(t *testing.T) {
	for _, l := range []string{"com", "net", "org", "io", "dev", "uk", "COM", "xn--p1ai", "internal", "lan", "home", "corp", "test", "local"} {
		if !IsTLD(l) {
			t.Errorf("%q is not taken for a top-level domain", l)
		}
	}
	for _, l := range []string{"", "db", "laptop", "exit1", "com.", "co.uk", "#", "source"} {
		if IsTLD(l) {
			t.Errorf("%q is taken for a top-level domain", l)
		}
	}
	if n := len(tlds()); n < 1400 || n > 3000 {
		t.Errorf("%d top-level domains: is tlds.txt whole?", n)
	}
	for l := range tlds() {
		if l != strings.ToLower(l) || strings.ContainsAny(l, " .#\t\r") {
			t.Errorf("an odd entry %q", l)
		}
	}
}
