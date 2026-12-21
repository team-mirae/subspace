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
		ControlHost: "master.example.com",
		RPID:        "master.example.com",
		MeshDomain:  "subspace.example.com",
		MeshCIDR:    []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12"), netip.MustParsePrefix("fd7a:5ab5:7ace::/48")},
		GateDomain:  "midway.example.com",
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
		"control host inside mesh":     func(d *Deployment) { d.ControlHost, d.RPID = "x.subspace.example.com", "x.subspace.example.com" },
		"control host inside gate":     func(d *Deployment) { d.ControlHost, d.RPID = "x.midway.example.com", "x.midway.example.com" },
		"rp id covers the gate zone":   func(d *Deployment) { d.RPID = "example.com" },
		"control host outside rp id":   func(d *Deployment) { d.RPID = "other.example.com" },
		"gate inside mesh":             func(d *Deployment) { d.GateDomain = "gate.subspace.example.com" },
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
	base := Deployment{ControlHost: "master.example.com", RPID: "master.example.com", MeshDomain: "subspace.example.com",
		GateDomain: "midway.example.com", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	ok := base
	ok.RelayDomain = "relay.example.com"
	if err := ok.Check(); err != nil {
		t.Fatalf("relay.example.com: %v", err)
	}
	for _, bad := range []string{"relay.subspace.example.com", "example.com", "midway.example.com", "x.midway.example.com"} {
		d := base
		d.RelayDomain = bad
		if d.Check() == nil {
			t.Errorf("relay_domain %q accepted", bad)
		}
	}
	// The RP ID covers the relays' names no more than the mesh's or the
	// gate's (round 11): a relay host could ask for assertions under it.
	wide := Deployment{ControlHost: "master.example.com", RPID: "example.com", MeshDomain: "subspace.example.net",
		GateDomain: "midway.example.org", MeshCIDR: base.MeshCIDR}
	if err := wide.Check(); err != nil {
		t.Fatalf("an RP ID above the control host, without relays: %v", err)
	}
	wide.RelayDomain = "relay.example.net"
	if err := wide.Check(); err != nil {
		t.Fatalf("relays outside the RP ID: %v", err)
	}
	if err := wide.CheckNewRelayDomain(); err != nil {
		t.Fatalf("relays outside the RP ID, as a new relay_domain: %v", err)
	}
	wide.RelayDomain = "relay.example.com"
	if wide.CheckNewRelayDomain() == nil {
		t.Error("webauthn_rp_id example.com accepted with a new relay_domain relay.example.com")
	}
	// One that is there already stays through every other write.
	if err := wide.Check(); err != nil {
		t.Errorf("a relay_domain set before the rule stops the deployment's other writes: %v", err)
	}
	for _, h := range []string{"aws.relay.example.com", "cafe24.relay.example.com", "203.0.113.171", "2001:db8::1"} {
		if err := RelayHost(h, "relay.example.com"); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
	for _, h := range []string{"relay.example.net", "public.example.net", "relay.example.com", "aws.relay.example.com.evil.com", "master.example.com", ""} {
		if RelayHost(h, "relay.example.com") == nil {
			t.Errorf("%q accepted as a relay host", h)
		}
	}
	if RelayHost("aws.relay.example.com", "") == nil {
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
