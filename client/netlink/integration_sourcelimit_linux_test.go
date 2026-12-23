// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package netlink

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// One source holds PerSourceLimit connections and no more, also while they are
// unanswered, and what it has goes on while it tries more. The table made again,
// as it is whenever another program changed the ruleset, forgets none of them.
func TestIntegrationNFTablesSourceLimit(t *testing.T) {
	c := needRoot(t)
	const limit = 10
	clean := func() {
		shQuiet("nft", "delete", "table", "inet", testTable)
		shQuiet("ip", "link", "del", "nlveth0")
		shQuiet("ip", "netns", "del", "nlcli")
	}
	clean()
	t.Cleanup(clean)
	sh(t, "ip", "netns", "add", "nlcli")
	sh(t, "ip", "link", "add", "nlveth0", "type", "veth", "peer", "name", "nlveth1", "netns", "nlcli")
	sh(t, "ip", "addr", "add", "10.253.0.1/24", "dev", "nlveth0")
	sh(t, "ip", "link", "set", "nlveth0", "up")
	for _, a := range []string{"10.253.0.2/24", "10.253.0.3/24"} {
		sh(t, "ip", "-n", "nlcli", "addr", "add", a, "dev", "nlveth1")
	}
	sh(t, "ip", "-n", "nlcli", "link", "set", "nlveth1", "up")

	spec := testSpec("nlveth0")
	spec.PerSourceLimit = limit
	spec.Expires = time.Now().Add(10 * time.Minute)
	spec.Sets[0].Prefixes = append(spec.Sets[0].Prefixes, netip.MustParsePrefix("10.253.0.3/32"))
	if err := c.ApplyTable(testTable, spec); err != nil {
		t.Fatal(err)
	}
	server := udpIn(t, "", "10.253.0.1:5353") // never answers
	passes := func(cl *net.UDPConn) bool {
		t.Helper()
		if _, err := cl.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("10.253.0.1:5353")); err != nil {
			t.Fatal(err)
		}
		// (Short: the kernel forgets an unanswered connection after 30 s.)
		server.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, _, err := server.ReadFromUDPAddrPort(make([]byte, 10))
		return err == nil
	}
	greedy := make([]*net.UDPConn, limit+5)
	for i := range greedy {
		greedy[i] = udpIn(t, "nlcli", "10.253.0.2:0")
		if got := passes(greedy[i]); got != (i < limit) {
			t.Fatalf("connection %d of a source that may have %d: passed %v", i+1, limit, got)
		}
	}
	within := func(when string) {
		t.Helper()
		for i := range 5 {
			if passes(udpIn(t, "nlcli", "10.253.0.2:0")) {
				t.Fatalf("%s: a connection beyond the limit passed", when)
			}
			if !passes(greedy[i]) || !passes(greedy[limit-1-i]) {
				t.Fatalf("%s: a connection within the limit was cut", when)
			}
		}
	}
	within("at the limit")
	if !passes(udpIn(t, "nlcli", "10.253.0.3:0")) {
		t.Error("another source's first connection was refused")
	}
	for _, change := range []struct {
		what string
		do   func()
	}{
		{"nothing", func() {}},
		{"another bridge", func() { spec.HostBridges = []string{"nlbrc"} }},
		{"a new lease", func() { spec.Expires = spec.Expires.Add(time.Minute) }},
		{"one more set", func() {
			spec.Sets = append(spec.Sets, Set{Name: "third", Family: IPv4, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.253.0.9/32")}})
		}},
		{"one set less", func() { spec.Sets = spec.Sets[:len(spec.Sets)-1] }},
	} {
		change.do()
		if err := c.ApplyTable(testTable, spec); err != nil {
			t.Fatalf("%s: %v", change.what, err)
		}
		within("applied again with " + change.what)
		text := sh(t, "nft", "list", "table", "inet", testTable)
		if n := strings.Count(text, "\n\tset "); n != 6+len(spec.Sets) || strings.Contains(text, "nlbra") != (spec.HostBridges[0] != "nlbrc") || strings.Count(text, "jump mesh") != 1 {
			t.Fatalf("applied again with %s, not the table that was asked for (%d sets):\n%s", change.what, n, text)
		}
	}
	// What the rules stop allowing goes, counted or not.
	allow := spec.Allow
	spec.Allow = nil
	if err := c.ApplyTable(testTable, spec); err != nil {
		t.Fatal(err)
	}
	if passes(greedy[0]) {
		t.Error("an unanswered connection goes on although no rule allows it any more")
	}
	spec.Allow = allow
	// A table of that name that can't be changed into this one is replaced.
	sh(t, "nft", "delete", "table", "inet", testTable)
	sh(t, "nft", "add", "table", "inet", testTable)
	sh(t, "nft", "add", "set", "inet", testTable, "newsrc4", "{ type ipv6_addr; }")
	sh(t, "nft", "add", "chain", "inet", testTable, "forward", "{ type filter hook output priority 5; }")
	if err := c.ApplyTable(testTable, spec); err != nil {
		t.Fatal(err)
	}
	if text := sh(t, "nft", "list", "table", "inet", testTable); strings.Contains(text, "priority filter + 5") || !strings.Contains(text, "set newsrc4 {\n\t\ttype ipv4_addr") {
		t.Errorf("what was there stayed:\n%s", text)
	}
}
