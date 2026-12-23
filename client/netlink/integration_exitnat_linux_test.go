// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package netlink

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// udpIn is a UDP socket bound to addr in the network namespace ns ("": this
// one). A socket stays in the namespace it was made in, whichever thread
// uses it.
func udpIn(t *testing.T, ns, addr string) *net.UDPConn {
	t.Helper()
	type result struct {
		c   *net.UDPConn
		err error
	}
	made := make(chan result)
	go func() {
		if ns != "" {
			runtime.LockOSThread() // for good: the thread ends with the goroutine
			setns := uintptr(268)
			if runtime.GOARCH == "amd64" {
				setns = 308
			}
			f, err := os.Open("/var/run/netns/" + ns)
			if err != nil {
				made <- result{nil, err}
				return
			}
			defer f.Close()
			if _, _, e := syscall.RawSyscall(setns, f.Fd(), syscall.CLONE_NEWNET, 0); e != 0 {
				made <- result{nil, e}
				return
			}
		}
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr)))
		made <- result{c, err}
	}()
	r := <-made
	if r.err != nil {
		t.Fatalf("a socket on %s in %q: %v", addr, ns, r.err)
	}
	t.Cleanup(func() { r.c.Close() })
	return r.c
}

// exitNet makes the two networks of an exit's tests, with forwarding on:
// nlxc0 plays the mesh interface, with a client behind it in the namespace
// nlxc, and nlxo0 is the way out, with a remote host in nlxo. The table is
// taken away at the end.
func exitNet(t *testing.T, table string) *Client {
	t.Helper()
	c := needRoot(t)
	clean := func() {
		shQuiet("nft", "delete", "table", "inet", table)
		shQuiet("ip", "link", "del", "nlxc0")
		shQuiet("ip", "link", "del", "nlxo0")
		shQuiet("ip", "netns", "del", "nlxc")
		shQuiet("ip", "netns", "del", "nlxo")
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
	// nlxc0 plays the mesh interface, with a client behind it in nlxc;
	// nlxo0 is the way out, with a remote host in nlxo.
	for _, n := range []struct{ ns, host, peer, net string }{{"nlxc", "nlxc0", "nlxc1", "10.253.7"}, {"nlxo", "nlxo0", "nlxo1", "198.51.100"}} {
		sh(t, "ip", "netns", "add", n.ns)
		sh(t, "ip", "link", "add", n.host, "type", "veth", "peer", "name", n.peer, "netns", n.ns)
		sh(t, "ip", "addr", "add", n.net+".1/24", "dev", n.host)
		sh(t, "ip", "link", "set", n.host, "up")
		sh(t, "ip", "-n", n.ns, "addr", "add", n.net+".2/24", "dev", n.peer)
		sh(t, "ip", "-n", n.ns, "link", "set", n.peer, "up")
		sh(t, "ip", "-n", n.ns, "link", "set", "lo", "up")
	}
	sh(t, "ip", "-n", "nlxc", "route", "add", "default", "via", "10.253.7.1")
	return c
}

// The exit's NAT and the exit's own UDP ports, against the running kernel.
// A client's packets leave with the exit's address, and a source port the
// client chose where that is free. If that could be the port the exit's own
// WireGuard is on, the replies to it, which are whatever the remote host
// sends to that port, would be the client's: a peer whose endpoint a client
// sent such a packet to could not reach the exit any more.
func TestIntegrationExitNATKeepsOwnPorts(t *testing.T) {
	const table, port = "subspace_exit_nat", 41820
	c := exitNet(t, table)
	spec := ExitSpec{Interface: "nlxc0", Local: netip.MustParseAddr("10.253.7.1"), Clients: []netip.Addr{netip.MustParseAddr("10.253.7.2")},
		Blocked: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, OwnPorts: PortRange{port, port + 1}}
	if err := c.ApplyExitTable(table, spec); err != nil {
		t.Fatal(err)
	}
	text := sh(t, "nft", "list", "table", "inet", table)
	t.Logf("nft list table:\n%s", text)
	for _, want := range []string{
		"iifname \"nlxc0\" ip saddr @clients udp sport 1024-41819 masquerade to :1024-41819\n",
		"iifname \"nlxc0\" ip saddr @clients udp sport 41820-65535 masquerade to :41822-65535\n",
		"iifname \"nlxc0\" ip saddr @clients masquerade\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the table lacks\n%s", want)
		}
	}

	own := udpIn(t, "", "0.0.0.0:41820")        // the exit's WireGuard
	remote := udpIn(t, "nlxo", "0.0.0.0:41820") // a peer's, on the usual port
	recv := func(c *net.UDPConn) (string, netip.AddrPort) {
		b := make([]byte, 100)
		c.SetReadDeadline(time.Now().Add(time.Second))
		n, from, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return "", from
		}
		return string(b[:n]), from
	}
	send := func(c *net.UDPConn, what, to string) {
		t.Helper()
		if _, err := c.WriteToUDPAddrPort([]byte(what), netip.MustParseAddrPort(to)); err != nil {
			t.Fatal(err)
		}
	}
	client := udpIn(t, "nlxc", "10.253.7.2:41820")
	send(client, "from the client", "198.51.100.2:41820")
	got, from := recv(remote)
	if got != "from the client" || from.Addr() != netip.MustParseAddr("198.51.100.1") {
		t.Fatalf("the client's packet arrived as %q from %v", got, from)
	}
	if from.Port() == port {
		t.Errorf("the client's packet left from the port the exit's own socket is on")
	}
	send(remote, "for the client", from.String())
	if got, _ := recv(client); got != "for the client" {
		t.Errorf("the reply to the client's packet: %q", got)
	}
	send(remote, "for the exit", "198.51.100.1:41820")
	if got, _ := recv(own); got != "for the exit" {
		stolen, _ := recv(client)
		t.Errorf("the exit's socket got %q of what the remote host sent it (the client got %q)", got, stolen)
	}

	// Every other source port is kept, as before, and the rest of what a
	// client sends passes too.
	for _, p := range []uint16{53, 1023, 1024, 5000, 41819, 41822, 65535} {
		cl := udpIn(t, "nlxc", netip.AddrPortFrom(netip.MustParseAddr("10.253.7.2"), p).String())
		send(cl, "kept", "198.51.100.2:41820")
		if got, from := recv(remote); got != "kept" || from.Port() != p {
			t.Errorf("a packet from port %d arrived as %q from %v", p, got, from)
		}
		send(remote, "back", netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), p).String())
		if got, _ := recv(cl); got != "back" {
			t.Errorf("the reply to port %d: %q", p, got)
		}
	}
	sh(t, "ip", "netns", "exec", "nlxc", "ping", "-c", "1", "-W", "2", "198.51.100.2")
}

// One client of an exit holds PerClientLimit connections and no more, and
// what it holds is not in another client's way, or the host's own.
func TestIntegrationExitClientLimit(t *testing.T) {
	const table, limit = "subspace_exit_limit", 20
	c := exitNet(t, table)
	sh(t, "ip", "-n", "nlxc", "addr", "add", "10.253.7.3/24", "dev", "nlxc1")
	sh(t, "ip", "-n", "nlxc", "addr", "add", "10.253.7.4/24", "dev", "nlxc1")
	spec := ExitSpec{Interface: "nlxc0", Local: netip.MustParseAddr("10.253.7.1"), PerClientLimit: limit,
		Clients: []netip.Addr{netip.MustParseAddr("10.253.7.2"), netip.MustParseAddr("10.253.7.3")},
		Blocked: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, OwnPorts: PortRange{41820, 41821}}
	if err := c.ApplyExitTable(table, spec); err != nil {
		t.Fatal(err)
	}
	text := sh(t, "nft", "list", "table", "inet", table)
	t.Logf("nft list table:\n%s", text)
	for _, want := range []string{
		"iifname \"nlxc0\" ct state new ip saddr @clients add @newsrc4 { ip saddr ct count over 20 } counter packets 0 bytes 0 drop\n",
		"set newsrc4 {\n\t\ttype ipv4_addr\n\t\tsize 65536\n\t\tflags dynamic\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the table lacks\n%s", want)
		}
	}

	remote := udpIn(t, "nlxo", "0.0.0.0:7000")
	passes := func(cl *net.UDPConn) bool {
		t.Helper()
		if _, err := cl.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("198.51.100.2:7000")); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 10)
		// (Short: the kernel forgets an unanswered connection after 30 s.)
		remote.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, _, err := remote.ReadFromUDPAddrPort(b)
		return err == nil
	}
	greedy := make([]*net.UDPConn, limit+5)
	for i := range greedy {
		greedy[i] = udpIn(t, "nlxc", "10.253.7.2:0")
		if got := passes(greedy[i]); got != (i < limit) {
			t.Fatalf("connection %d of a client that may have %d: passed %v", i+1, limit, got)
		}
	}
	// What it has goes on, also while it tries more; the other client is not
	// affected.
	within := func(when string) {
		t.Helper()
		for i := range 5 {
			if passes(udpIn(t, "nlxc", "10.253.7.2:0")) {
				t.Fatalf("%s: a connection beyond the limit passed", when)
			}
			if !passes(greedy[i]) || !passes(greedy[limit-1-i]) {
				t.Fatalf("%s: a connection within the limit was cut", when)
			}
		}
	}
	within("at the limit")
	other := udpIn(t, "nlxc", "10.253.7.3:0")
	if !passes(other) {
		t.Error("another client's first connection was refused")
	}
	if passes(udpIn(t, "nlxc", "10.253.7.4:0")) {
		t.Error("an address that is no client's got through")
	}
	if text := sh(t, "nft", "list", "set", "inet", table, "newsrc4"); strings.Contains(text, "10.253.7.4") {
		t.Errorf("an address that is no client's is counted:\n%s", text)
	}
	// The table is applied again, as it is whenever another program changed
	// the ruleset, and with other clients and interfaces: what is open still
	// counts.
	for _, change := range []func(){func() {}, func() { spec.Clients = spec.Clients[:1] }, func() { spec.Others = []string{"nlxz0"} },
		func() { spec.Others = nil }, func() { spec.Blocked = append(spec.Blocked, netip.MustParsePrefix("192.168.0.0/16")) }} {
		change()
		if err := c.ApplyExitTable(table, spec); err != nil {
			t.Fatal(err)
		}
		within("applied again")
		text := sh(t, "nft", "list", "table", "inet", table)
		if n := strings.Count(text, "masquerade"); n != 3 {
			t.Fatalf("%d masquerade rules after the table was applied again:\n%s", n, text)
		}
		if strings.Contains(text, "set others") != (spec.Others != nil) || strings.Contains(text, "192.168.0.0/16") != (len(spec.Blocked) == 2) {
			t.Fatalf("not the table that was asked for:\n%s", text)
		}
	}
	if passes(other) {
		t.Error("a client that is none any more got through")
	}
	// A table of that name that can't be changed into this one is replaced.
	sh(t, "nft", "delete", "table", "inet", table)
	sh(t, "nft", "add", "table", "inet", table)
	sh(t, "nft", "add", "set", "inet", table, "newsrc4", "{ type ipv6_addr; }")
	sh(t, "nft", "add", "chain", "inet", table, "forward", "{ type filter hook output priority 5; }")
	if err := c.ApplyExitTable(table, spec); err != nil {
		t.Fatal(err)
	}
	if text := sh(t, "nft", "list", "table", "inet", table); strings.Contains(text, "ipv6_addr") || strings.Contains(text, "hook output") {
		t.Errorf("what was there stayed:\n%s", text)
	}
}

// One client of an exit opens PerClientBurst connections at once and then
// PerClientRate a second, whether it closes them or not; what is open goes on
// meanwhile, and other clients have a rate of their own. The table made again
// doesn't fill its bucket.
func TestIntegrationExitClientRate(t *testing.T) {
	const table, burst = "subspace_exit_rate", 30
	c := exitNet(t, table)
	sh(t, "ip", "-n", "nlxc", "addr", "add", "10.253.7.3/24", "dev", "nlxc1")
	spec := ExitSpec{Interface: "nlxc0", Local: netip.MustParseAddr("10.253.7.1"), PerClientLimit: 1000, PerClientRate: 1, PerClientBurst: burst,
		Clients: []netip.Addr{netip.MustParseAddr("10.253.7.2"), netip.MustParseAddr("10.253.7.3")},
		Blocked: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	if err := c.ApplyExitTable(table, spec); err != nil {
		t.Fatal(err)
	}
	text := sh(t, "nft", "list", "table", "inet", table)
	for _, want := range []string{
		"iifname \"nlxc0\" ct state new ip saddr @clients update @newrate4 { ip saddr timeout 5m limit rate over 1/second burst 30 packets } counter packets 0 bytes 0 drop\n",
		"set newrate4 {\n\t\ttype ipv4_addr\n\t\tsize 65536\n\t\tflags dynamic,timeout\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the table lacks\n%s\nin\n%s", want, text)
		}
	}

	remote := udpIn(t, "nlxo", "0.0.0.0:7000")
	passes := func(cl *net.UDPConn) bool {
		t.Helper()
		if _, err := cl.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("198.51.100.2:7000")); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 10)
		remote.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, _, err := remote.ReadFromUDPAddrPort(b)
		return err == nil
	}
	// opened is how many of the client's new connections have passed since
	// start. No clock but the kernel's is trusted: the bucket gets one more a
	// second at most.
	start, opened := time.Now(), 0
	try := func() bool {
		t.Helper()
		ok := passes(udpIn(t, "nlxc", "10.253.7.2:0"))
		if ok {
			opened++
		}
		if most := burst + int(time.Since(start)/time.Second) + 1; opened > most {
			t.Fatalf("%d connections opened in %v, want %d at most", opened, time.Since(start), most)
		}
		return ok
	}
	first := udpIn(t, "nlxc", "10.253.7.2:0")
	if !passes(first) {
		t.Fatal("the first connection was refused")
	}
	opened++
	for try() {
	}
	if opened < burst {
		t.Fatalf("%d connections opened at once, want %d", opened, burst)
	}
	if !passes(first) {
		t.Error("an open connection was cut by the rate")
	}
	if !passes(udpIn(t, "nlxc", "10.253.7.3:0")) {
		t.Error("another client's first connection was refused")
	}
	// Those opened so far count no more, as if they had been closed.
	if _, err := c.DeleteConntrack(func(f Flow) bool {
		return f.Src.Addr() == spec.Clients[0] && f.Src.Port() != first.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := c.ApplyExitTable(table, spec); err != nil {
			t.Fatal(err)
		}
		for try() {
		}
	}
	// It comes back with time.
	for end := time.Now().Add(10 * time.Second); !try(); {
		if time.Now().After(end) {
			t.Fatal("no new connection passes any more")
		}
	}
}
