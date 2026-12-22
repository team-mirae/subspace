// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package netlink

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"testing"
)

// The guard of the mesh address and the host's own destination NAT, against
// the running kernel (round 12). A container published on the mesh address
// is reached by a rule that rewrites the destination before routing: the
// packet is forwarded, and the input chain never sees it. A neighbour on
// another interface's link must not reach the container that way, nor a
// port of the host that a rule redirects, while a mesh peer and the host's
// own containers do, as before.
func TestIntegrationGuardBeforeNAT(t *testing.T) {
	c := needRoot(t)
	links := []string{"nlveth0", "nlunder0", "nlbra", "nlbrb", "nlca0", "nlcb0"}
	spaces := []string{"nlcli", "nlund", "nlca", "nlcb"}
	clean := func() {
		shQuiet("nft", "delete", "table", "inet", testTable)
		shQuiet("nft", "delete", "table", "ip", "nl_publish")
		for _, l := range links {
			shQuiet("ip", "link", "del", l)
		}
		for _, ns := range spaces {
			shQuiet("ip", "netns", "del", ns)
		}
	}
	clean()
	t.Cleanup(clean)
	const fwd = "/proc/sys/net/ipv4/ip_forward"
	was, err := os.ReadFile(fwd)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fwd, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.WriteFile(fwd, was, 0o644) })

	// nlveth0 plays the subspace interface (peer 10.253.0.2 in nlcli);
	// nlunder0 is the LAN, with a neighbour (10.254.0.2 in nlund) that
	// routes the mesh address at this host; nlbra and nlbrb are a container
	// runtime's bridges, each with a container (nlca, nlcb).
	for _, n := range []struct{ ns, host, peer, bridge, hostAddr, addr, via string }{
		{"nlcli", "nlveth0", "nlveth1", "", "10.253.0.1/24", "10.253.0.2/24", "10.253.0.1"},
		{"nlund", "nlunder0", "nlunder1", "", "10.254.0.1/24", "10.254.0.2/24", "10.254.0.1"},
		{"nlca", "nlca0", "nlca1", "nlbra", "10.255.1.1/24", "10.255.1.2/24", "10.255.1.1"},
		{"nlcb", "nlcb0", "nlcb1", "nlbrb", "10.255.2.1/24", "10.255.2.2/24", "10.255.2.1"},
	} {
		sh(t, "ip", "netns", "add", n.ns)
		sh(t, "ip", "link", "add", n.host, "type", "veth", "peer", "name", n.peer, "netns", n.ns)
		dev := n.host
		if n.bridge != "" {
			dev = n.bridge
			sh(t, "ip", "link", "add", n.bridge, "type", "bridge")
			sh(t, "ip", "link", "set", n.host, "master", n.bridge)
			sh(t, "ip", "link", "set", n.bridge, "up")
		}
		sh(t, "ip", "addr", "add", n.hostAddr, "dev", dev)
		sh(t, "ip", "link", "set", n.host, "up")
		sh(t, "ip", "-n", n.ns, "addr", "add", n.addr, "dev", n.peer)
		sh(t, "ip", "-n", n.ns, "link", "set", n.peer, "up")
		sh(t, "ip", "-n", n.ns, "link", "set", "lo", "up")
		sh(t, "ip", "-n", n.ns, "route", "add", "default", "via", n.via)
	}
	// The container nlca's port 7003, published on the mesh address alone,
	// the way container runtimes do it.
	sh(t, "nft", "add table ip nl_publish;"+
		" add chain ip nl_publish pre { type nat hook prerouting priority -100; };"+
		" add chain ip nl_publish post { type nat hook postrouting priority 100; };"+
		" add rule ip nl_publish pre ip daddr 10.253.0.1 tcp dport 5432 dnat to 10.255.1.2:7003;"+
		" add rule ip nl_publish pre ip daddr 10.253.0.1 tcp dport 5433 redirect to :7001;"+
		" add rule ip nl_publish post ip daddr 10.255.1.2 tcp dport 7003 masquerade")
	srv := exec.Command("ip", "netns", "exec", "nlca", os.Args[0], "-test.run=^TestHelperProcess$")
	srv.Env = append(os.Environ(), "NETLINK_HELPER=listen", "NL_ADDR=10.255.1.2:7003", "NL_SAY=ok")
	out, _ := srv.StdoutPipe()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
	if line, _ := bufio.NewReader(out).ReadString('\n'); line != "ready\n" {
		t.Fatalf("helper: %q", line)
	}
	ln, err := net.Listen("tcp", ":7001")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Write([]byte("ok"))
			conn.Close()
		}
	}()
	reach := func(ns, src, port string) bool {
		args := []string{os.Args[0], "-test.run=^TestHelperProcess$"}
		if ns != "" {
			args = append([]string{"ip", "netns", "exec", ns}, args...)
		}
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Env = append(os.Environ(), "NETLINK_HELPER=dial", "NL_SRC="+src, "NL_DST=10.253.0.1:"+port)
		return cmd.Run() == nil
	}
	who := []struct {
		what, ns, src, port string
		guard, noBridges    bool // reached with the guard, and with one that knows no bridges
	}{
		{"a neighbour on another interface's link, to a published port", "nlund", "10.254.0.2", "5432", false, false},
		{"a neighbour on another interface's link, to a redirected port", "nlund", "10.254.0.2", "5433", false, false},
		{"a neighbour on another interface's link, to a port of the host", "nlund", "10.254.0.2", "7001", false, false},
		{"a mesh peer, to a published port", "nlcli", "10.253.0.2", "5432", true, true},
		{"a mesh peer, to a redirected port", "nlcli", "10.253.0.2", "5433", true, true},
		{"the host itself, to a port of its own", "", "10.253.0.1", "7001", true, true},
		{"a container on another bridge, to a published port", "nlcb", "10.255.2.2", "5432", true, false},
		{"a container on another bridge, to a port of the host", "nlcb", "10.255.2.2", "7001", false, false},
	}
	for _, w := range who {
		if !reach(w.ns, w.src, w.port) {
			t.Fatalf("baseline: %s: not reached without any table (the checks would prove nothing)", w.what)
		}
	}
	guard := testSpec("nlveth0")
	guard.GuardOnly = true
	guard.HostBridges = []string{"nlbra", "nlbrb"}
	if err := c.ApplyTable(testTable, guard); err != nil {
		t.Fatal(err)
	}
	for _, w := range who {
		if got := reach(w.ns, w.src, w.port); got != w.guard {
			t.Errorf("with the guard, %s: reached = %v, want %v", w.what, got, w.guard)
		}
	}
	t.Logf("table:\n%s", sh(t, "nft", "list", "table", "inet", testTable))
	guard.HostBridges = nil
	if err := c.ApplyTable(testTable, guard); err != nil {
		t.Fatal(err)
	}
	for _, w := range who {
		if got := reach(w.ns, w.src, w.port); got != w.noBridges {
			t.Errorf("with a guard that knows no bridges, %s: reached = %v, want %v", w.what, got, w.noBridges)
		}
	}
	// The kernel datapath's table has the same guard.
	policy := testSpec("nlveth0")
	if err := c.ApplyTable(testTable, policy); err != nil {
		t.Fatal(err)
	}
	for _, w := range who[:3] {
		if reach(w.ns, w.src, w.port) {
			t.Errorf("with the kernel datapath's table, %s: reached", w.what)
		}
	}
	// What tells a container's bridge from others: what its ports are.
	all, err := c.Links()
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Link{}
	for _, l := range all {
		byName[l.Name] = l
	}
	if b, v := byName["nlbra"], byName["nlca0"]; b.Kind != "bridge" || b.Master != 0 || v.Kind != "veth" || v.Master != b.Index {
		t.Errorf("a bridge and its port read back as %+v and %+v", b, v)
	}
	if u := byName["nlunder0"]; u.Master != 0 {
		t.Errorf("an interface that is no port of anything has the master %d", u.Master)
	}
}
