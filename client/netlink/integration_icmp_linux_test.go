// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package netlink

// Integration tests (NETLINK_ROOT=1, see integration_linux_test.go) for
// what the table accepts as related to a connection, the per-source
// connection limit and the lease.

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func inetChecksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

// TestICMPHelper runs in another network namespace.
func TestICMPHelper(t *testing.T) {
	switch os.Getenv("NL_ICMP_HELPER") {
	case "udpsink": // listens on UDP and swallows what arrives
		c, err := net.ListenPacket("udp4", os.Getenv("NL_ADDR"))
		if err != nil {
			os.Exit(1)
		}
		os.Stdout.WriteString("ready\n")
		b := make([]byte, 2000)
		for {
			c.ReadFrom(b)
		}
	case "unreach": // sends ICMP port unreachable quoting a UDP packet
		conn, err := net.ListenPacket("ip4:icmp", os.Getenv("NL_SRC"))
		if err != nil {
			os.Exit(2)
		}
		sport, _ := strconv.Atoi(os.Getenv("NL_QSPORT"))
		dport, _ := strconv.Atoi(os.Getenv("NL_QDPORT"))
		inner := make([]byte, 20)
		inner[0] = 0x45
		binary.BigEndian.PutUint16(inner[2:], 20+8+1)
		inner[8], inner[9] = 64, 17
		copy(inner[12:16], net.ParseIP(os.Getenv("NL_QSRC")).To4())
		copy(inner[16:20], net.ParseIP(os.Getenv("NL_QDST")).To4())
		binary.BigEndian.PutUint16(inner[10:], inetChecksum(inner))
		udp := make([]byte, 8)
		binary.BigEndian.PutUint16(udp[0:], uint16(sport))
		binary.BigEndian.PutUint16(udp[2:], uint16(dport))
		binary.BigEndian.PutUint16(udp[4:], 9)
		msg := append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, inner...)
		msg = append(msg, udp...)
		binary.BigEndian.PutUint16(msg[2:], inetChecksum(msg))
		for range 3 {
			conn.WriteTo(msg, &net.IPAddr{IP: net.ParseIP(os.Getenv("NL_OUTER_DST"))})
			time.Sleep(100 * time.Millisecond)
		}
		os.Exit(0)
	default:
		t.Skip("helper process only")
	}
}

func startHelper(t *testing.T, ns string, env ...string) {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", ns, os.Args[0], "-test.run=^TestICMPHelper$")
	cmd.Env = append(os.Environ(), env...)
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	b := make([]byte, 6)
	if _, err := io.ReadFull(out, b); err != nil {
		t.Fatalf("helper in %s: %v", ns, err)
	}
}

// An ICMP error is accepted as related to a connection only from the
// connection's far end, and only addressed to the node's own address. A
// peer used to be able to end, with port unreachables of its own making,
// the host's connections on other interfaces and its connections to other
// peers: conntrack checks only that an error is addressed to the quoted
// packet's source (round 8).
func TestIntegrationNFTablesRelatedICMP(t *testing.T) {
	c := needRoot(t)
	for _, ns := range []string{"nlcli", "nlother"} {
		shQuiet("ip", "netns", "del", ns)
	}
	shQuiet("ip", "link", "del", "nlveth0")
	shQuiet("ip", "link", "del", "nlother0")
	shQuiet("nft", "delete", "table", "inet", testTable)
	t.Cleanup(func() {
		shQuiet("nft", "delete", "table", "inet", testTable)
		shQuiet("ip", "link", "del", "nlveth0")
		shQuiet("ip", "link", "del", "nlother0")
		shQuiet("ip", "netns", "del", "nlcli")
		shQuiet("ip", "netns", "del", "nlother")
	})
	// nlveth0 plays the subspace interface, with peers 10.253.0.2 and
	// 10.253.0.3 (allowed nothing) in nlcli; nlother0 is another
	// interface of the host, its far end 10.254.0.2 in nlother.
	sh(t, "ip", "netns", "add", "nlcli")
	sh(t, "ip", "netns", "add", "nlother")
	sh(t, "ip", "link", "add", "nlveth0", "type", "veth", "peer", "name", "nlveth1", "netns", "nlcli")
	sh(t, "ip", "addr", "add", "10.253.0.1/24", "dev", "nlveth0")
	sh(t, "ip", "link", "set", "nlveth0", "up")
	for _, a := range []string{"10.253.0.2/24", "10.253.0.3/24"} {
		sh(t, "ip", "-n", "nlcli", "addr", "add", a, "dev", "nlveth1")
	}
	sh(t, "ip", "-n", "nlcli", "link", "set", "nlveth1", "up")
	sh(t, "ip", "-n", "nlcli", "link", "set", "lo", "up")
	sh(t, "ip", "-n", "nlcli", "route", "add", "10.254.0.0/24", "via", "10.253.0.1")
	sh(t, "ip", "link", "add", "nlother0", "type", "veth", "peer", "name", "nlother1", "netns", "nlother")
	sh(t, "ip", "addr", "add", "10.254.0.1/24", "dev", "nlother0")
	sh(t, "ip", "link", "set", "nlother0", "up")
	sh(t, "ip", "-n", "nlother", "addr", "add", "10.254.0.2/24", "dev", "nlother1")
	sh(t, "ip", "-n", "nlother", "link", "set", "nlother1", "up")

	startHelper(t, "nlother", "NL_ICMP_HELPER=udpsink", "NL_ADDR=10.254.0.2:9999")
	startHelper(t, "nlcli", "NL_ICMP_HELPER=udpsink", "NL_ADDR=10.253.0.2:5353")

	// refused: the host opens a connected UDP socket from lsrc to rdst,
	// then from (a peer) sends a port unreachable to outerDst quoting it.
	// Reports whether the socket saw ECONNREFUSED.
	refused := func(lsrc, rdst, from, outerDst string) bool {
		la, _ := net.ResolveUDPAddr("udp4", lsrc+":0")
		ra, _ := net.ResolveUDPAddr("udp4", rdst)
		conn, err := net.DialUDP("udp4", la, ra)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.Write([]byte("hello"))
		time.Sleep(100 * time.Millisecond)
		lp := conn.LocalAddr().(*net.UDPAddr).Port
		cmd := exec.Command("ip", "netns", "exec", "nlcli", os.Args[0], "-test.run=^TestICMPHelper$")
		cmd.Env = append(os.Environ(), "NL_ICMP_HELPER=unreach", "NL_SRC="+from, "NL_OUTER_DST="+outerDst,
			"NL_QSRC="+lsrc, "NL_QDST="+ra.IP.String(), "NL_QSPORT="+strconv.Itoa(lp), "NL_QDPORT="+strconv.Itoa(ra.Port))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("unreach helper: %v %s", err, out)
		}
		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, err = conn.Read(make([]byte, 100))
		return errors.Is(err, syscall.ECONNREFUSED)
	}
	cases := []struct {
		name                       string
		lsrc, rdst, from, outerDst string
		withTable                  bool // still refused with the table
	}{
		{"the far end, about the connection to it", "10.253.0.1", "10.253.0.2:5353", "10.253.0.2", "10.253.0.1", true},
		{"another peer, about a connection on another interface", "10.254.0.1", "10.254.0.2:9999", "10.253.0.3", "10.254.0.1", false},
		{"another peer, about a connection to a peer", "10.253.0.1", "10.253.0.2:5353", "10.253.0.3", "10.253.0.1", false},
	}
	// Without the table each error ends its connection, so a case that
	// passes below is the table's doing.
	for _, tc := range cases {
		if !refused(tc.lsrc, tc.rdst, tc.from, tc.outerDst) {
			t.Fatalf("baseline (%s): the error did not end the connection without any table", tc.name)
		}
	}
	spec := testSpec("nlveth0")
	if err := c.ApplyTable(testTable, spec); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		if got := refused(tc.lsrc, tc.rdst, tc.from, tc.outerDst); got != tc.withTable {
			t.Errorf("%s: connection ended = %v, want %v", tc.name, got, tc.withTable)
		}
	}
	if out := sh(t, "nft", "list", "chain", "inet", testTable, "mesh"); !strings.Contains(out, "ct state related counter packets") ||
		strings.Contains(out, "ct state related counter packets 0 ") {
		t.Errorf("the errors were not dropped by the related rule:\n%s", out)
	}
	// With the host's peer unknown to the table, its errors don't pass
	// either.
	spec.Peers = nil
	if err := c.ApplyTable(testTable, spec); err != nil {
		t.Fatal(err)
	}
	if refused(cases[0].lsrc, cases[0].rdst, cases[0].from, cases[0].outerDst) {
		t.Error("an error from an address that is no peer's was accepted")
	}
}

// One source may hold PerSourceLimit connections and no more; and once
// the table's lease has run out, nothing passes the interface either way.
func TestIntegrationNFTablesLimitAndLease(t *testing.T) {
	c := needRoot(t)
	shQuiet("ip", "netns", "del", "nlcli")
	shQuiet("ip", "link", "del", "nlveth0")
	shQuiet("nft", "delete", "table", "inet", testTable)
	t.Cleanup(func() {
		shQuiet("nft", "delete", "table", "inet", testTable)
		shQuiet("ip", "link", "del", "nlveth0")
		shQuiet("ip", "netns", "del", "nlcli")
	})
	sh(t, "ip", "netns", "add", "nlcli")
	sh(t, "ip", "link", "add", "nlveth0", "type", "veth", "peer", "name", "nlveth1", "netns", "nlcli")
	sh(t, "ip", "addr", "add", "10.253.0.1/24", "dev", "nlveth0")
	sh(t, "ip", "link", "set", "nlveth0", "up")
	sh(t, "ip", "-n", "nlcli", "addr", "add", "10.253.0.2/24", "dev", "nlveth1")
	sh(t, "ip", "-n", "nlcli", "link", "set", "nlveth1", "up")
	sh(t, "ip", "-n", "nlcli", "link", "set", "lo", "up")

	ok, err := net.Listen("tcp", ":7001") // answers "ok" and closes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ok.Close() })
	go func() {
		for {
			conn, err := ok.Accept()
			if err != nil {
				return
			}
			conn.Write([]byte("ok"))
			conn.Close()
		}
	}()
	held, err := net.Listen("tcp", ":8002") // keeps connections open
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { held.Close() })
	go func() {
		for {
			conn, err := held.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, conn); conn.Close() }()
		}
	}()
	dial := func() bool {
		cmd := exec.Command("ip", "netns", "exec", "nlcli", os.Args[0], "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), "NETLINK_HELPER=dial", "NL_SRC=10.253.0.2", "NL_DST=10.253.0.1:7001")
		return cmd.Run() == nil
	}
	stream := func() *exec.Cmd {
		cmd := exec.Command("ip", "netns", "exec", "nlcli", os.Args[0], "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), "NETLINK_HELPER=stream", "NL_NET=tcp", "NL_SRC=10.253.0.2", "NL_DST=10.253.0.1:8002")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		return cmd
	}

	spec := testSpec("nlveth0")
	spec.PerSourceLimit = 2
	spec.Expires = time.Now().Add(time.Minute)
	if err := c.ApplyTable(testTable, spec); err != nil {
		t.Fatal(err)
	}
	if !dial() {
		t.Fatal("a first connection was refused")
	}
	s1, s2 := stream(), stream()
	time.Sleep(500 * time.Millisecond)
	if dial() {
		t.Error("a third connection from one source passed a limit of 2")
	}
	// Renewing the lease leaves the counts alone.
	until := time.Now().Add(2 * time.Minute)
	if err := c.RenewLease(testTable, spec.Expires, until); err != nil {
		t.Fatal(err)
	}
	spec.Expires = until
	if dial() {
		t.Error("a third connection from one source passed a limit of 2 after the lease was renewed")
	}
	s1.Process.Kill()
	s1.Wait()
	time.Sleep(500 * time.Millisecond)
	if !dial() {
		t.Error("a connection was refused after the source closed one of its two")
	}
	s2.Process.Kill()
	s2.Wait()

	// The lease: in force, run out, renewed.
	outbound := func() bool { // from the host to the peer, through the interface
		cmd := exec.Command("ip", "netns", "exec", "nlcli", os.Args[0], "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), "NETLINK_HELPER=listen", "NL_ADDR=10.253.0.2:7100")
		out, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cmd.Process.Kill(); cmd.Wait() }()
		b := make([]byte, 6)
		io.ReadFull(out, b)
		conn, err := net.DialTimeout("tcp", "10.253.0.2:7100", time.Second)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}
	if !dial() || !outbound() {
		t.Fatal("traffic stopped while the lease is in force")
	}
	past := time.Now().Add(-time.Second)
	if err := c.RenewLease(testTable, spec.Expires, past); err != nil {
		t.Fatal(err)
	}
	if dial() {
		t.Error("a connection from a peer passed after the lease ran out")
	}
	if outbound() {
		t.Error("a connection to a peer passed after the lease ran out")
	}
	if err := c.RenewLease(testTable, spec.Expires, time.Now().Add(time.Minute)); err == nil {
		t.Error("a renewal from a lease end the table doesn't have was taken")
	}
	if err := c.RenewLease(testTable, past, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !dial() || !outbound() {
		t.Error("traffic still stopped after the lease was renewed")
	}
	spec.Expires = time.Now().Add(-time.Second)
	if err := c.ApplyTable(testTable, spec); err != nil {
		t.Fatal(err)
	}
	if dial() {
		t.Error("a connection from a peer passed with a table whose lease has run out")
	}
}
