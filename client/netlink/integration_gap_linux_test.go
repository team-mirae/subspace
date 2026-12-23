// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package netlink

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

// A connection a peer opened while no table was there, so that the kernel
// tracked nothing: once the table is in place the host's packets on it don't
// make it one the host opened, and it carries nothing more unless the rules
// allow it. If another table had the kernel take it up before, conntrack says
// that it began in the middle, and its entry can be found and deleted.
func TestIntegrationNFTablesUntrackedConnections(t *testing.T) {
	c := needRoot(t)
	const other = "nl_tracks"
	clean := func() {
		shQuiet("nft", "delete", "table", "inet", testTable)
		shQuiet("nft", "delete", "table", "inet", other)
		shQuiet("ip", "link", "del", "nlveth0")
		shQuiet("ip", "netns", "del", "nlcli")
	}
	clean()
	t.Cleanup(clean)
	sh(t, "ip", "netns", "add", "nlcli")
	sh(t, "ip", "link", "add", "nlveth0", "type", "veth", "peer", "name", "nlveth1", "netns", "nlcli")
	sh(t, "ip", "addr", "add", "10.253.0.1/24", "dev", "nlveth0")
	sh(t, "ip", "link", "set", "nlveth0", "up")
	sh(t, "ip", "-n", "nlcli", "addr", "add", "10.253.0.2/24", "dev", "nlveth1")
	sh(t, "ip", "-n", "nlcli", "link", "set", "nlveth1", "up")
	peer := netip.MustParseAddr("10.253.0.2")

	// open has the peer connect to a port of the host. Both ends keep sending
	// until the test is over; it returns how much of the peer's data arrived.
	open := func(port string) *atomic.Int64 {
		t.Helper()
		ln, err := net.Listen("tcp", "10.253.0.1:"+port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		got := new(atomic.Int64)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				for {
					if _, err := conn.Write([]byte("y")); err != nil {
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
			}()
			b := make([]byte, 64)
			for {
				n, err := conn.Read(b)
				if err != nil {
					return
				}
				got.Add(int64(n))
			}
		}()
		helper := exec.Command("ip", "netns", "exec", "nlcli", os.Args[0], "-test.run=^TestHelperProcess$")
		helper.Env = append(os.Environ(), "NETLINK_HELPER=stream", "NL_NET=tcp", "NL_SRC=10.253.0.2", "NL_DST=10.253.0.1:"+port)
		if err := helper.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { helper.Process.Kill(); helper.Wait() })
		return got
	}
	carries := func(got *atomic.Int64) bool {
		for before, end := got.Load(), time.Now().Add(5*time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if got.Load() > before+3 {
				return true
			}
		}
		return false
	}
	stopped := func(got *atomic.Int64) bool {
		time.Sleep(300 * time.Millisecond) // what is past the filter already
		before := got.Load()
		time.Sleep(1500 * time.Millisecond) // both ends keep sending
		return got.Load() == before
	}
	// entries are the kernel's entries for the peer's connections to port.
	entries := func(port uint16) (fromPeer, fromHost, midStream int) {
		t.Helper()
		if _, err := c.DeleteConntrack(func(f Flow) bool {
			switch {
			case f.Proto != ProtoTCP:
			case f.Src.Addr() == peer && f.Dst.Port() == port:
				fromPeer++
			case f.Dst.Addr() == peer && f.Src.Port() == port:
				fromHost++
				if f.MidStream {
					midStream++
				}
			}
			return false
		}); err != nil {
			t.Fatal(err)
		}
		return
	}

	refused, allowed := open("7002"), open("8009")
	if !carries(refused) || !carries(allowed) {
		t.Fatal("without a table the peer can't connect")
	}
	if p, h, _ := entries(7002); p+h != 0 {
		t.Fatalf("the kernel tracks the connection already (%d and %d entries): this proves nothing", p, h)
	}
	if err := c.ApplyTable(testTable, testSpec("nlveth0")); err != nil {
		t.Fatal(err)
	}
	if !stopped(refused) {
		t.Error("a connection the rules don't allow goes on, taken for one that the host opened")
	}
	if !carries(allowed) {
		t.Error("a connection the rules allow doesn't go on")
	}
	if p, h, _ := entries(8009); p != 1 || h != 0 {
		t.Errorf("the allowed connection has %d entries in the peer's name and %d in the host's", p, h)
	}

	// The same with another table that has the kernel track connections
	// before this one is back, and learns of them from the host's packets.
	if err := c.DeleteTable(testTable); err != nil {
		t.Fatal(err)
	}
	taken := open("7003")
	if !carries(taken) {
		t.Fatal("without a table the peer can't connect")
	}
	sh(t, "nft", "add table inet "+other+"; add chain inet "+other+" o { type filter hook output priority 0; policy accept; }; add rule inet "+other+" o ct state new counter")
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		p, h, mid := entries(7003)
		if h == 1 && mid == 1 {
			break
		}
		if p != 0 || h != mid || time.Now().After(end) {
			// (The peer's packet can be the first one seen: conntrack looks at
			// both directions. Forget it and wait for the host's.)
			if time.Now().After(end) {
				t.Fatalf("%d entries in the peer's name, %d in the host's, %d of them begun in the middle", p, h, mid)
			}
			if _, err := c.DeleteConntrack(func(f Flow) bool { return f.Src.Addr() == peer }); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := c.ApplyTable(testTable, testSpec("nlveth0")); err != nil {
		t.Fatal(err)
	}
	if !carries(taken) {
		t.Fatal("the entry in the host's name doesn't pass the peer's packets: this proves nothing")
	}
	if n, err := c.DeleteConntrack(func(f Flow) bool { return f.MidStream && f.Dst.Addr() == peer }); err != nil || n == 0 {
		t.Fatalf("deleted %d entries: %v", n, err)
	}
	if !stopped(taken) {
		t.Error("the connection goes on after its entry was deleted")
	}

	// What the host opens itself is not one of those.
	helper := exec.Command("ip", "netns", "exec", "nlcli", os.Args[0], "-test.run=^TestHelperProcess$")
	helper.Env = append(os.Environ(), "NETLINK_HELPER=listen", "NL_ADDR=10.253.0.2:7004")
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { helper.Process.Kill(); helper.Wait() })
	var conn net.Conn
	for end := time.Now().Add(5 * time.Second); conn == nil; time.Sleep(20 * time.Millisecond) {
		var err error
		if conn, err = net.DialTimeout("tcp", "10.253.0.2:7004", time.Second); err != nil && time.Now().After(end) {
			t.Fatal(err)
		}
	}
	defer conn.Close()
	seen := 0
	if _, err := c.DeleteConntrack(func(f Flow) bool {
		if f.Dst == netip.AddrPortFrom(peer, 7004) {
			seen++
			if f.MidStream {
				t.Errorf("a connection seen from its first packet is taken for one that was not: %+v", f)
			}
		}
		return false
	}); err != nil || seen == 0 {
		t.Fatalf("%d entries for the host's own connection: %v", seen, err)
	}
}
