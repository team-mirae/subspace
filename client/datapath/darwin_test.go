// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package datapath

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// fakePF stands in for pfctl: pf's enabled state, whether the main
// ruleset evaluates com.apple/*, and what each anchor holds.
type fakePF struct {
	enabled    bool
	refs       map[string]bool // tokens handed out and not given back
	next       int
	mainAnchor bool
	anchors    map[string]string
	loadFails  bool
}

func (p *fakePF) run(stdin string, args ...string) ([]byte, error) {
	switch {
	case len(args) == 4 && args[0] == "-a" && args[2] == "-f" && args[3] == "-":
		if p.loadFails {
			return []byte("pfctl: /dev/pf: Permission denied"), errors.New("exit status 1")
		}
		p.anchors[args[1]] = stdin
	case len(args) == 4 && args[0] == "-a" && args[2] == "-F":
		delete(p.anchors, args[1])
	case len(args) == 4 && args[0] == "-a" && args[2] == "-s":
		return []byte(p.anchors[args[1]]), nil // stdout; the real pfctl adds ALTQ notices on stderr
	case len(args) == 1 && args[0] == "-E":
		p.next++
		tok := fmt.Sprint(1000 + p.next)
		p.refs[tok], p.enabled = true, true
		return []byte("pf enabled\nToken : " + tok + "\n"), nil
	case len(args) == 2 && args[0] == "-X":
		delete(p.refs, args[1])
		if len(p.refs) == 0 {
			p.enabled = false
		}
	case len(args) == 2 && args[0] == "-s" && args[1] == "info":
		if p.enabled {
			return []byte("Status: Enabled for 0 days 00:00:01\n"), nil
		}
		return []byte("Status: Disabled\n"), nil
	case len(args) == 2 && args[0] == "-s" && args[1] == "rules":
		if p.mainAnchor {
			return []byte(`anchor "com.apple/*" all` + "\n"), nil
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("fake pfctl: unexpected %v", args)
	}
	return nil, nil
}

// fakeTools replaces the command runners, the sysctl reader and pf, so the
// tests run no tool and change nothing on the machine. It returns the
// commands other than pfctl that ran.
func fakeTools(t *testing.T, sysctls map[string]uint32) *[]string {
	ran, _ := fakeToolsPF(t, sysctls)
	return ran
}

func fakeToolsPF(t *testing.T, sysctls map[string]uint32) (*[]string, *fakePF) {
	t.Helper()
	var ran []string
	pf := &fakePF{refs: map[string]bool{}, mainAnchor: true, anchors: map[string]string{}}
	oldCommand, oldQuery, oldIn, oldSysctl, oldEvery, oldFile := command, query, commandIn, sysctlUint32, pfCheckEvery, pfTokenFile
	t.Cleanup(func() {
		command, query, commandIn, sysctlUint32, pfCheckEvery, pfTokenFile = oldCommand, oldQuery, oldIn, oldSysctl, oldEvery, oldFile
	})
	pfCheckEvery = 0 // tests call checkPF themselves
	pfTokenFile = filepath.Join(t.TempDir(), "pf.token")
	command = func(name string, args ...string) ([]byte, error) {
		if name == pfctl {
			return pf.run("", args...)
		}
		ran = append(ran, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	query = func(name string, args ...string) ([]byte, error) {
		if name != pfctl {
			return nil, fmt.Errorf("unexpected query %s", name)
		}
		out, err := pf.run("", args...)
		if err != nil {
			return nil, err
		}
		return out, nil
	}
	commandIn = func(stdin, name string, args ...string) ([]byte, error) {
		if name == pfctl {
			return pf.run(stdin, args...)
		}
		return nil, fmt.Errorf("unexpected %s", name)
	}
	sysctlUint32 = func(name string) (uint32, error) {
		v, ok := sysctls[name]
		if !ok {
			return 0, syscall.ENOENT
		}
		return v, nil
	}
	return &ran, pf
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

// Without the pf guard, macOS keeps the utun's address off the other
// interfaces by itself, but only while it isn't forwarding (finding #62):
// with Internet Sharing on, the datapath says the address is not shielded.
func TestDarwinGuardWithoutPF(t *testing.T) {
	sysctls := map[string]uint32{"net.inet.ip.forwarding": 0, "net.inet.ip.check_interface": 1,
		"net.inet6.ip6.forwarding": 1, "net.inet6.ip6.check_interface": 1}
	_, pf := fakeToolsPF(t, sysctls)
	pf.loadFails = true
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
	if err := d.guardErr(); err == nil || !strings.Contains(err.Error(), "net.inet.ip.forwarding=1") || !strings.Contains(err.Error(), "no pf guard") {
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

// The pf guard (finding #62): with it in place the mesh address is shielded
// even while the Mac forwards, and it comes back when another program
// reloads pf without it, empties the anchor or disables pf.
func TestDarwinPFGuard(t *testing.T) {
	sysctls := map[string]uint32{"net.inet.ip.forwarding": 1, "net.inet.ip.check_interface": 1,
		"net.inet6.ip6.forwarding": 1, "net.inet6.ip6.check_interface": 1}
	_, pf := fakeToolsPF(t, sysctls)
	d := &darwinNet{}
	v4, v6 := netip.MustParseAddr("10.96.0.5"), netip.MustParseAddr("fd7a:115c:a1e0::5")
	if err := d.setAddress("utun9", v4); err != nil {
		t.Fatal(err)
	}
	if err := d.setAddress("utun9", v6); err != nil {
		t.Fatal(err)
	}
	if err := d.guardErr(); err != nil {
		t.Fatalf("pf guard in place, forwarding on: %v", err)
	}
	want := "pass in quick on lo0 inet from any to 10.96.0.5 no state\n" +
		"block drop in quick on ! utun9 inet from any to 10.96.0.5\n" +
		"pass in quick on lo0 inet6 from any to fd7a:115c:a1e0::5 no state\n" +
		"block drop in quick on ! utun9 inet6 from any to fd7a:115c:a1e0::5\n"
	if got := pf.anchors[PFAnchor]; got != want {
		t.Fatalf("anchor:\n%s\nwant:\n%s", got, want)
	}
	if !pf.enabled || len(pf.refs) != 1 {
		t.Fatalf("pf enabled %v with %d references, want one", pf.enabled, len(pf.refs))
	}
	if b, err := os.ReadFile(pfTokenFile); err != nil || strings.TrimSpace(string(b)) != d.pfToken {
		t.Fatalf("token file %q, %v; token %q", b, err, d.pfToken)
	}

	// A new address replaces the old one of its family.
	moved := netip.MustParseAddr("10.97.0.9")
	if err := d.setAddress("utun9", moved); err != nil {
		t.Fatal(err)
	}
	if a := pf.anchors[PFAnchor]; strings.Contains(a, "10.96.0.5") || !strings.Contains(a, "to 10.97.0.9\n") {
		t.Fatalf("after a move:\n%s", a)
	}
	if len(pf.refs) != 1 {
		t.Fatalf("%d pf references after a move, want one", len(pf.refs))
	}

	// Another program empties the anchor: put back on the next check.
	delete(pf.anchors, PFAnchor)
	d.checkPF()
	if err := d.guardErr(); err != nil || !strings.Contains(pf.anchors[PFAnchor], "10.97.0.9") || d.restored != 1 {
		t.Fatalf("anchor emptied: %v, restored %d", err, d.restored)
	}
	// pf disabled (pfctl -d drops every reference): enabled again.
	pf.enabled, pf.refs = false, map[string]bool{}
	d.checkPF()
	if err := d.guardErr(); err != nil || !pf.enabled || len(pf.refs) != 1 {
		t.Fatalf("pf disabled: %v, enabled %v, refs %d", err, pf.enabled, len(pf.refs))
	}
	// A main ruleset that no longer evaluates com.apple/*: the guard is
	// missing, and forwarding exposes the address.
	pf.mainAnchor = false
	d.checkPF()
	if err := d.guardErr(); err == nil || !strings.Contains(err.Error(), `com.apple/*`) || !strings.Contains(err.Error(), "forwarding is on") {
		t.Fatalf("main ruleset without the anchor: %v", err)
	}
	// Without forwarding, check_interface still covers it.
	sysctls["net.inet.ip.forwarding"], sysctls["net.inet6.ip6.forwarding"] = 0, 0
	if err := d.guardErr(); err != nil {
		t.Fatalf("no pf guard, no forwarding: %v", err)
	}
	pf.mainAnchor = true
	d.checkPF()
	if d.pfErr != nil {
		t.Fatalf("main ruleset restored: %v", d.pfErr)
	}

	// Close empties the anchor and gives our reference back.
	d.close("utun9")
	if _, ok := pf.anchors[PFAnchor]; ok || len(pf.refs) != 0 || pf.enabled {
		t.Fatalf("after close: anchor %v, refs %v, enabled %v", pf.anchors, pf.refs, pf.enabled)
	}
	if _, err := os.Stat(pfTokenFile); !os.IsNotExist(err) {
		t.Fatalf("token file left: %v", err)
	}
	d.checkPF() // nothing after close
	if _, ok := pf.anchors[PFAnchor]; ok {
		t.Fatal("check after close loaded the anchor")
	}
}

// A killed daemon's reference on pf is given back by the next one, and its
// anchor emptied by RemoveLeftovers.
func TestDarwinPFLeftovers(t *testing.T) {
	_, pf := fakeToolsPF(t, nil)
	d := &darwinNet{}
	if err := d.setAddress("utun9", netip.MustParseAddr("10.96.0.5")); err != nil {
		t.Fatal(err)
	}
	// The process dies here without close.
	releaseStalePFToken()
	if len(pf.refs) != 0 {
		t.Fatalf("stale reference kept: %v", pf.refs)
	}
	done, err := RemoveLeftovers(true)
	if err != nil || len(done) != 1 || !strings.Contains(done[0], PFAnchor) {
		t.Fatalf("RemoveLeftovers: %v, %v", done, err)
	}
	if _, ok := pf.anchors[PFAnchor]; ok {
		t.Fatal("anchor left")
	}
	if done, err := RemoveLeftovers(true); err != nil || len(done) != 0 {
		t.Fatalf("second RemoveLeftovers: %v, %v", done, err)
	}
	// A token file that isn't a number is removed, not passed to pfctl.
	if err := os.WriteFile(pfTokenFile, []byte("-F all\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	releaseStalePFToken()
	if _, err := os.Stat(pfTokenFile); !os.IsNotExist(err) {
		t.Fatalf("bad token file left: %v", err)
	}
}

func TestPFRuleParsing(t *testing.T) {
	a := netip.MustParseAddr("10.96.0.5")
	// As pfctl -a ... -s rules prints the rules back.
	out := "pass in quick on lo0 inet from any to 10.96.0.5 no state\nblock drop in quick on ! utun9 inet from any to 10.96.0.5\n"
	if !hasBlockRule(out, "utun9", a) {
		t.Fatal("rule not found")
	}
	for _, bad := range []string{
		"block drop in quick on ! utun90 inet from any to 10.96.0.5\n",
		"block drop in quick on ! utun9 inet from any to 10.96.0.50\n",
		"pass in quick on ! utun9 inet from any to 10.96.0.5\n",
	} {
		if hasBlockRule(bad, "utun9", a) {
			t.Errorf("matched %q", bad)
		}
	}
	for _, name := range []string{"", "utun9 ", "utun9\nblock", "UTUN9", "a-b", "utun1234567890123"} {
		if validIfname(name) {
			t.Errorf("validIfname(%q)", name)
		}
	}
}
