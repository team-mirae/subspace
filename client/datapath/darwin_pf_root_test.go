// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package datapath

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestRootPFGuard runs only as root with SUBSPACE_PF_ROOT=1 (it changes the
// machine for a few seconds): it loads the guard rules into an anchor of its
// own with the real pfctl, and shows that a packet for the guarded address
// arriving on another interface (a feth pair, frames written through BPF)
// is delivered without the rules while the Mac forwards, and dropped with
// them, also when another anchor under com.apple has a pass quick rule for
// it (the guard's anchor is evaluated first), while a local program still
// reaches the address over lo0. It logs what the same rules do in an
// anchor sorted after that one, and what pfctl -s Interfaces -v prints.
//
//	go test -c -o /tmp/dp.test ./client/datapath
//	sudo SUBSPACE_PF_ROOT=1 /tmp/dp.test -test.run TestRootPFGuard -test.v
func TestRootPFGuard(t *testing.T) {
	if os.Getenv("SUBSPACE_PF_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root and SUBSPACE_PF_ROOT=1")
	}
	sh := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
	}
	quiet := func(args ...string) { _ = exec.Command(args[0], args[1:]...).Run() }

	const lanIf, peerIf, tunIf = "feth240", "feth241", "utun250"
	guarded := netip.MustParseAddr("198.51.100.77") // stands in for the mesh address
	quiet("/sbin/ifconfig", lanIf, "destroy")
	quiet("/sbin/ifconfig", peerIf, "destroy")
	sh("/sbin/ifconfig", lanIf, "create")
	t.Cleanup(func() { quiet("/sbin/ifconfig", lanIf, "destroy") })
	sh("/sbin/ifconfig", peerIf, "create")
	t.Cleanup(func() { quiet("/sbin/ifconfig", peerIf, "destroy") })
	sh("/sbin/ifconfig", lanIf, "peer", peerIf)
	sh("/sbin/ifconfig", lanIf, "inet", "192.0.2.1/24", "up")
	sh("/sbin/ifconfig", peerIf, "up")
	sh("/sbin/ifconfig", "lo0", "alias", guarded.String()+"/32")
	t.Cleanup(func() { quiet("/sbin/ifconfig", "lo0", "-alias", guarded.String()) })

	pc, err := net.ListenPacket("udp4", guarded.String()+":47777")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	lan, err := net.InterfaceByName(lanIf)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := net.InterfaceByName(peerIf)
	if err != nil {
		t.Fatal(err)
	}
	bpf := openBPF(t, peerIf)
	defer syscall.Close(bpf)

	// received sends one datagram from the "LAN" and says whether it was
	// delivered to the listener on the guarded address.
	n := 0
	received := func() bool {
		n++
		want := fmt.Sprintf("probe-%d", n)
		frame := udpFrame(lan.HardwareAddr, peer.HardwareAddr, netip.MustParseAddr("192.0.2.2"), guarded, 47777, []byte(want))
		if _, err := syscall.Write(bpf, frame); err != nil {
			t.Fatalf("bpf write: %v", err)
		}
		buf := make([]byte, 64)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(time.Second))
			k, _, err := pc.ReadFrom(buf)
			if err != nil {
				return false
			}
			if string(buf[:k]) == want {
				return true
			}
		}
	}
	local := func() bool {
		c, err := net.Dial("udp4", guarded.String()+":47777")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write([]byte("local"))
		buf := make([]byte, 64)
		_ = pc.SetReadDeadline(time.Now().Add(time.Second))
		k, _, err := pc.ReadFrom(buf)
		return err == nil && string(buf[:k]) == "local"
	}

	// The test's anchor sorts where the real one does: before Apple's.
	oldAnchor, oldFile := pfAnchor, pfTokenFile
	pfAnchor, pfTokenFile = "com.apple/000.subspace-roottest", "/var/run/subspace-pf-roottest.token"
	defer func() { pfAnchor, pfTokenFile = oldAnchor, oldFile }()
	// Another anchor under com.apple, sorted after it, with a pass quick
	// rule for the address on the LAN interface (what a system feature's
	// rules could hold).
	const passAnchor = "com.apple/500.subspace-roottest-pass"
	defer quiet(pfctl, "-a", passAnchor, "-F", "rules")

	control := received()
	t.Logf("without the guard, a packet from another interface is delivered: %v", control)
	if !control {
		t.Log("the kernel dropped it by itself (forwarding off, check_interface on); the rules are still checked, their effect isn't shown")
	}

	d := &darwinNet{ifname: tunIf, addr4: guarded, v4: true}
	d.mu.Lock()
	d.applyPFLocked()
	err = d.pfErr
	d.mu.Unlock()
	defer d.close(tunIf)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	out, _ := exec.Command(pfctl, "-a", pfAnchor, "-s", "rules").Output()
	t.Logf("anchor %s:\n%s", pfAnchor, strings.TrimSpace(string(out)))
	out, _ = exec.Command(pfctl, "-s", "Interfaces", "-v").Output()
	t.Logf("pfctl -s Interfaces -v (no set skip but on lo0 expected):\n%s", strings.TrimSpace(string(out)))

	if received() {
		t.Fatal("with the guard, a packet from another interface was delivered")
	}
	if !local() {
		t.Fatal("with the guard, a local program can't reach the address over lo0")
	}
	pass := fmt.Sprintf("pass in quick on %s inet from any to %s no state\n", lanIf, guarded)
	c := exec.Command(pfctl, "-a", passAnchor, "-f", "-")
	c.Stdin = strings.NewReader(pass)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("loading %s: %v: %s", passAnchor, err, out)
	}
	out, _ = exec.Command(pfctl, "-a", "com.apple", "-s", "Anchors").Output()
	t.Logf("anchors under com.apple:\n%s", strings.TrimSpace(string(out)))
	if received() {
		t.Fatal("with the guard and a later anchor's pass quick rule, a packet from another interface was delivered")
	}
	// Why the name sorts first: the same rules in an anchor after the
	// pass quick one (where com.apple/subspace was).
	const lateAnchor = "com.apple/zzz.subspace-roottest-late"
	defer quiet(pfctl, "-a", lateAnchor, "-F", "rules")
	c = exec.Command(pfctl, "-a", lateAnchor, "-f", "-")
	c.Stdin = strings.NewReader(pfRules(tunIf, guarded))
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("loading %s: %v: %s", lateAnchor, err, out)
	}
	quiet(pfctl, "-a", pfAnchor, "-F", "rules")
	t.Logf("the guard in an anchor sorted after the pass quick one: a packet from another interface is delivered: %v", received())
	quiet(pfctl, "-a", lateAnchor, "-F", "rules")
	quiet(pfctl, "-a", passAnchor, "-F", "rules")
	d.mu.Lock()
	d.applyPFLocked()
	err = d.pfErr
	d.mu.Unlock()
	if err != nil || received() {
		t.Fatalf("the guard loaded again: %v, or a packet from another interface was delivered", err)
	}
	d.close(tunIf)
	if out, _ := exec.Command(pfctl, "-a", pfAnchor, "-s", "rules").Output(); strings.TrimSpace(string(out)) != "" {
		t.Fatalf("anchor left after close: %s", out)
	}
	if control && !received() {
		t.Fatal("after close, the packet is still dropped")
	}
}

func openBPF(t *testing.T, ifname string) int {
	t.Helper()
	for i := 0; i < 256; i++ {
		fd, err := syscall.Open(fmt.Sprintf("/dev/bpf%d", i), syscall.O_RDWR, 0)
		if err == syscall.EBUSY {
			continue
		}
		if err != nil {
			t.Fatalf("open bpf: %v", err)
		}
		if err := syscall.SetBpfInterface(fd, ifname); err != nil {
			syscall.Close(fd)
			t.Fatalf("bpf on %s: %v", ifname, err)
		}
		if err := syscall.SetBpfHeadercmpl(fd, 1); err != nil {
			syscall.Close(fd)
			t.Fatalf("bpf header: %v", err)
		}
		return fd
	}
	t.Fatal("no free bpf device")
	return -1
}

// udpFrame builds an Ethernet frame holding an IPv4 UDP datagram (UDP
// checksum 0: none).
func udpFrame(dstMAC, srcMAC net.HardwareAddr, src, dst netip.Addr, port uint16, payload []byte) []byte {
	ip := make([]byte, 20+8+len(payload))
	ip[0], ip[8], ip[9] = 0x45, 64, syscall.IPPROTO_UDP
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	s4, d4 := src.As4(), dst.As4()
	copy(ip[12:], s4[:])
	copy(ip[16:], d4[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(ip[20:], 40000)
	binary.BigEndian.PutUint16(ip[22:], port)
	binary.BigEndian.PutUint16(ip[24:], uint16(8+len(payload)))
	copy(ip[28:], payload)
	frame := append(append(append([]byte{}, dstMAC...), srcMAC...), 0x08, 0x00)
	return append(frame, ip...)
}
