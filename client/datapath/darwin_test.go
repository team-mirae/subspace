// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package datapath

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// fakeTools replaces the command runner and the sysctl reader, so the
// tests run no tool and change nothing on the machine.
func fakeTools(t *testing.T, sysctls map[string]uint32) *[]string {
	t.Helper()
	var ran []string
	oldCommand, oldSysctl := command, sysctlUint32
	t.Cleanup(func() { command, sysctlUint32 = oldCommand, oldSysctl })
	command = func(name string, args ...string) ([]byte, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	sysctlUint32 = func(name string) (uint32, error) {
		v, ok := sysctls[name]
		if !ok {
			return 0, syscall.ENOENT
		}
		return v, nil
	}
	return &ran
}

// The utun comes up with the tunnel MTU every platform uses (P4), and the
// system tools run by absolute path with fixed arguments.
func TestDarwinCommands(t *testing.T) {
	ran := fakeTools(t, nil)
	d := &darwinNet{}
	if err := d.up("utun9"); err != nil {
		t.Fatal(err)
	}
	if err := d.setAddress("utun9", netip.MustParseAddr("10.96.0.5")); err != nil {
		t.Fatal(err)
	}
	if err := d.addRoute("utun9", netip.MustParsePrefix("10.96.0.0/12")); err != nil {
		t.Fatal(err)
	}
	if err := d.addRoute("utun9", netip.MustParsePrefix("fd7a:115c:a1e0::/48")); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/sbin/ifconfig utun9 mtu 1280 up",
		"/sbin/ifconfig utun9 inet 10.96.0.5 10.96.0.5 netmask 255.255.255.255 up",
		"/sbin/route -q -n add -inet 10.96.0.0/12 -interface utun9",
		"/sbin/route -q -n add -inet6 fd7a:115c:a1e0::/48 -interface utun9",
	}
	if !slices.Equal(*ran, want) {
		t.Fatalf("commands:\n%s\nwant:\n%s", strings.Join(*ran, "\n"), strings.Join(want, "\n"))
	}
}

// macOS keeps the utun's address off the other interfaces by itself, but
// only while it isn't forwarding (finding #62): with Internet Sharing on,
// the datapath says the address is not shielded.
func TestDarwinGuard(t *testing.T) {
	sysctls := map[string]uint32{"net.inet.ip.forwarding": 0, "net.inet.ip.check_interface": 1,
		"net.inet6.ip6.forwarding": 1, "net.inet6.ip6.check_interface": 1}
	fakeTools(t, sysctls)
	d := &darwinNet{}
	if err := d.guardErr(); err != nil {
		t.Fatalf("before there is an address: %v", err)
	}
	if err := d.setAddress("utun9", netip.MustParseAddr("10.96.0.5")); err != nil {
		t.Fatal(err)
	}
	// IPv6 forwarding doesn't expose an IPv4 mesh address.
	if err := d.guardErr(); err != nil {
		t.Fatalf("IPv4 address, IPv4 forwarding off: %v", err)
	}
	sysctls["net.inet.ip.forwarding"] = 1
	if err := d.guardErr(); err == nil || !strings.Contains(err.Error(), "net.inet.ip.forwarding=1") {
		t.Fatalf("IPv4 forwarding on: %v", err)
	}
	if err := GuardErr(&userspace{os: d}); err == nil {
		t.Fatal("not reported through the datapath")
	}
	sysctls["net.inet.ip.forwarding"], sysctls["net.inet.ip.check_interface"] = 0, 0
	if err := d.guardErr(); err == nil || !strings.Contains(err.Error(), "check_interface=0") {
		t.Fatalf("interface check off: %v", err)
	}
	sysctls["net.inet.ip.check_interface"] = 1
	if err := d.setAddress("utun9", netip.MustParseAddr("fd7a:115c:a1e0::5")); err != nil {
		t.Fatal(err)
	}
	if err := d.guardErr(); err == nil || !strings.Contains(err.Error(), "net.inet6.ip6.forwarding=1") {
		t.Fatalf("IPv6 address, IPv6 forwarding on: %v", err)
	}
	// A sysctl this system doesn't have says nothing either way.
	delete(sysctls, "net.inet6.ip6.forwarding")
	delete(sysctls, "net.inet6.ip6.check_interface")
	if err := d.guardErr(); err != nil {
		t.Fatalf("unreadable sysctls: %v", err)
	}
	// A failed ifconfig sets no address to guard.
	command = func(string, ...string) ([]byte, error) {
		return []byte("ifconfig: ioctl (SIOCAIFADDR): permission denied"), errors.New("exit status 1")
	}
	d2 := &darwinNet{}
	if err := d2.setAddress("utun9", netip.MustParseAddr("10.96.0.5")); err == nil || !strings.Contains(err.Error(), "/sbin/ifconfig utun9 inet 10.96.0.5") {
		t.Fatalf("failed ifconfig: %v", err)
	}
	sysctls["net.inet.ip.forwarding"] = 1
	if err := d2.guardErr(); err != nil {
		t.Fatalf("no address set: %v", err)
	}
}
