// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package datapath

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/oshook"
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
	ifaces     string // what pfctl -s Interfaces -v prints
	enableErr  bool   // pfctl -E hands out a token but exits non-zero
	enables    int
	loads      int // anchors loaded
}

func (p *fakePF) run(stdin string, args ...string) ([]byte, error) {
	switch {
	case len(args) == 4 && args[0] == "-a" && args[2] == "-f" && args[3] == "-":
		if p.loadFails {
			return []byte("pfctl: /dev/pf: Permission denied"), errors.New("exit status 1")
		}
		p.anchors[args[1]] = stdin
		p.loads++
	case len(args) == 4 && args[0] == "-a" && args[2] == "-F":
		delete(p.anchors, args[1])
	case len(args) == 4 && args[0] == "-a" && args[2] == "-s":
		return []byte(p.anchors[args[1]]), nil // stdout; the real pfctl adds ALTQ notices on stderr
	case len(args) == 1 && args[0] == "-E":
		p.next++
		p.enables++
		tok := fmt.Sprint(1000 + p.next)
		p.refs[tok], p.enabled = true, true
		out := []byte("No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : " + tok + "\n")
		if p.enableErr {
			return out, errors.New("exit status 1")
		}
		return out, nil
	case len(args) == 3 && args[0] == "-s" && args[1] == "Interfaces" && args[2] == "-v":
		return []byte(p.ifaces), nil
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
	pf := &fakePF{refs: map[string]bool{}, mainAnchor: true, anchors: map[string]string{}, ifaces: "all\nen0\nlo0\nutun9\n"}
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
	done, err := RemoveLeftovers(nil, false)
	if err != nil || len(done) != 1 || !strings.Contains(done[0], PFAnchor) {
		t.Fatalf("RemoveLeftovers: %v, %v", done, err)
	}
	if _, ok := pf.anchors[PFAnchor]; ok {
		t.Fatal("anchor left")
	}
	if done, err := RemoveLeftovers(nil, false); err != nil || len(done) != 0 {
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
	for rules, ok := range map[string]bool{
		"scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n": true,
		"anchor \"com.apple/*\"\n":                               false,
		"anchor \"com.apple/*\" in on en0 all\n":                 false,
		"scrub-anchor \"com.apple/*\" all fragment reassemble\n": false,
		"anchor \"com.apple/000.subspace\" all\n":                false,
		"pass all # anchor \"com.apple/*\"\n":                    false,
	} {
		if evaluatesComApple(rules) != ok {
			t.Errorf("evaluatesComApple(%q) = %v", rules, !ok)
		}
	}
	// pfctl -s Interfaces -v marks the interfaces pf skips.
	out = "all\nbridge\nbridge100 (skip)\nen0\nlo (skip)\nlo0 (skip)\nutun9 (skip)\nutun3 (skip)\nvmenet0\n"
	if got := pfSkipped(out, "utun9"); !slices.Equal(got, []string{"bridge100", "utun3"}) {
		t.Errorf("skipped: %v", got)
	}
	if got := pfSkipped("all\nlo0 (skip)\nen0\n", "utun9"); got != nil {
		t.Errorf("only loopback skipped: %v", got)
	}
}

// The guard's anchor is evaluated before Apple's under com.apple/* (pf
// goes through them in the order of their names, and a quick rule ends
// the evaluation): a pass quick rule in one of them can't let a packet for
// the mesh address in before the guard refuses it.
func TestPFAnchorSortsFirst(t *testing.T) {
	for _, apple := range []string{"com.apple/100.InternetSharing", "com.apple/200.AirDrop", "com.apple/250.ApplicationFirewall",
		"com.apple/300.NetworkLinkConditioner", "com.apple/AirDrop", "com.apple/subspace"} {
		if PFAnchor >= apple {
			t.Errorf("%s sorts after %s", PFAnchor, apple)
		}
	}
	if !strings.HasPrefix(PFAnchor, "com.apple/") || strings.Count(PFAnchor, "/") != 1 {
		t.Errorf("%s is not directly under com.apple, which pf.conf evaluates", PFAnchor)
	}
}

// A main ruleset that doesn't evaluate com.apple/*: pf is not enabled for
// it (that would only switch on someone else's rules), and once the
// ruleset is back, the guard is installed and pf enabled.
func TestDarwinPFWithoutComApple(t *testing.T) {
	_, pf := fakeToolsPF(t, map[string]uint32{"net.inet.ip.forwarding": 1})
	pf.mainAnchor = false
	d := &darwinNet{}
	if err := d.setAddress("utun9", netip.MustParseAddr("10.96.0.5")); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(d.pfErr, errPFNoComApple) || pf.enabled || len(pf.refs) != 0 || d.pfToken != "" {
		t.Fatalf("pf enabled %v, refs %v, token %q, err %v", pf.enabled, pf.refs, d.pfToken, d.pfErr)
	}
	if err := d.guardErr(); err == nil {
		t.Fatal("no guard, forwarding on: no guard error")
	}
	pf.mainAnchor = true
	d.checkPF()
	if d.pfErr != nil || !pf.enabled || len(pf.refs) != 1 || d.guardErr() != nil {
		t.Fatalf("after pf.conf came back: %v, enabled %v, refs %v", d.pfErr, pf.enabled, pf.refs)
	}
	d.close("utun9")
	if pf.enabled || len(pf.refs) != 0 {
		t.Fatalf("after close: enabled %v, refs %v", pf.enabled, pf.refs)
	}
}

// pf disabled (pfctl -d, which drops every reference) while the guard was
// already missing for another reason: pf is enabled again once that
// reason is gone. The reference held from before used to be kept, and pf
// stayed disabled for good.
func TestDarwinPFDisabledWhileMissing(t *testing.T) {
	_, pf := fakeToolsPF(t, map[string]uint32{"net.inet.ip.forwarding": 1})
	d := &darwinNet{}
	if err := d.setAddress("utun9", netip.MustParseAddr("10.96.0.5")); err != nil || d.pfErr != nil {
		t.Fatal(err, d.pfErr)
	}
	pf.mainAnchor = false // someone loads a pf.conf of their own
	d.checkPF()
	if d.pfErr == nil {
		t.Fatal("guard reported in place without com.apple/*")
	}
	pf.enabled, pf.refs = false, map[string]bool{} // ... and runs pfctl -d
	pf.mainAnchor = true                           // ... and puts pf.conf back
	d.checkPF()
	if d.pfErr != nil || !pf.enabled || len(pf.refs) != 1 || d.guardErr() != nil {
		t.Fatalf("pf enabled %v, refs %v, err %v", pf.enabled, pf.refs, d.pfErr)
	}
}

// A token pfctl -E hands out is kept even if it exits non-zero, so it is
// given back on close rather than holding pf enabled until a reboot.
func TestDarwinPFTokenKeptOnEnableError(t *testing.T) {
	_, pf := fakeToolsPF(t, nil)
	pf.enableErr = true
	d := &darwinNet{}
	if err := d.setAddress("utun9", netip.MustParseAddr("10.96.0.5")); err != nil {
		t.Fatal(err)
	}
	if d.pfToken == "" || len(pf.refs) != 1 {
		t.Fatalf("token %q, refs %v", d.pfToken, pf.refs)
	}
	d.checkPF()
	if pf.enables != 1 {
		t.Fatalf("pf enabled %d times", pf.enables)
	}
	d.close("utun9")
	if len(pf.refs) != 0 || pf.enabled {
		t.Fatalf("after close: refs %v, enabled %v", pf.refs, pf.enabled)
	}
}

// An interface pf skips (set skip in the main ruleset) sees no rule: the
// guard is not in place there, but loopback and the utun may be skipped.
func TestDarwinPFSkippedInterface(t *testing.T) {
	sysctls := map[string]uint32{"net.inet.ip.forwarding": 1}
	_, pf := fakeToolsPF(t, sysctls)
	pf.ifaces = "all\nbridge100 (skip)\nen0\nlo0 (skip)\nutun9\n"
	d := &darwinNet{}
	if err := d.setAddress("utun9", netip.MustParseAddr("10.96.0.5")); err != nil {
		t.Fatal(err)
	}
	if err := d.guardErr(); err == nil || !strings.Contains(err.Error(), "bridge100") {
		t.Fatalf("bridge100 skipped, forwarding on: %v", err)
	}
	pf.ifaces = "all\nbridge100\nen0\nlo0 (skip)\nutun9 (skip)\n"
	d.checkPF()
	if err := d.guardErr(); err != nil {
		t.Fatalf("only loopback and the utun skipped: %v", err)
	}
}

// The guard that can't be installed is logged once, not at every check;
// a new reason is logged again, and so is its coming back.
func TestDarwinPFLogsOnce(t *testing.T) {
	_, pf := fakeToolsPF(t, nil)
	pf.mainAnchor = false
	var logged strings.Builder
	d := &darwinNet{log: slog.New(slog.NewTextHandler(&logged, nil))}
	if err := d.setAddress("utun9", netip.MustParseAddr("10.96.0.5")); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		d.checkPF()
	}
	if n := strings.Count(logged.String(), "could not shield"); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, logged.String())
	}
	pf.mainAnchor, pf.loadFails = true, true
	d.checkPF()
	d.checkPF()
	if n := strings.Count(logged.String(), "could not shield"); n != 2 {
		t.Fatalf("a new reason: logged %d times:\n%s", n, logged.String())
	}
	pf.loadFails = false
	d.checkPF()
	if !strings.Contains(logged.String(), "installed again") || d.pfErr != nil {
		t.Fatalf("back: %v\n%s", d.pfErr, logged.String())
	}
}

// An older build's anchor (com.apple/subspace) that a killed daemon left
// is emptied when a datapath opens and by RemoveLeftovers: it would keep
// refusing the mesh address on the new utun.
func TestDarwinPFOldAnchor(t *testing.T) {
	_, pf := fakeToolsPF(t, nil)
	old := "block drop in quick on ! utun4 inet from any to 10.96.0.5\n"
	pf.anchors["com.apple/subspace"] = old
	pfStart(nil)
	if _, ok := pf.anchors["com.apple/subspace"]; ok {
		t.Fatal("old anchor left at start")
	}
	pf.anchors["com.apple/subspace"] = old
	pf.anchors[PFAnchor] = old
	done, err := RemoveLeftovers(nil, false)
	if err != nil || !slices.Equal(done, []string{"pf anchor " + PFAnchor, "pf anchor com.apple/subspace"}) {
		t.Fatalf("RemoveLeftovers: %v, %v", done, err)
	}
	if len(pf.anchors) != 0 {
		t.Fatalf("anchors left: %v", pf.anchors)
	}
}

// The watchdog that empties the anchor after a daemon that died names it
// by itself (it can't import this package's build-tagged file).
func TestWatchdogKnowsTheAnchor(t *testing.T) {
	if oshook.ExitGuardAnchor != PFAnchor {
		t.Fatalf("oshook.ExitGuardAnchor is %q, the datapath's anchor %q", oshook.ExitGuardAnchor, PFAnchor)
	}
}

// Round 11: an exit's client sends everything into the utun by routes, and
// a more specific route from the network (DHCP option 121, an IPv6 router
// advertisement) took traffic out beside the exit. While an exit is used
// the anchor also holds rules that keep traffic in the tunnel: out by
// another interface goes what root's sockets send (the daemon's own) and
// what is addressed off the internet; mesh addresses and everything public
// do not. The rules go when the exit does, come back when another program
// empties the anchor, and are rules the real pfctl takes.
func TestDarwinPFExitGuard(t *testing.T) {
	_, pf := fakeToolsPF(t, nil)
	d := &darwinNet{}
	mesh := []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12"), netip.MustParsePrefix("fd00:96::/48")}
	if err := d.setExitGuard("utun9", mesh, true); err == nil {
		t.Fatal("exit rules loaded before the tunnel had an address")
	}
	if err := d.setAddress("utun9", netip.MustParseAddr("10.96.0.5")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pf.anchors[PFAnchor], " out ") {
		t.Fatalf("exit rules without an exit:\n%s", pf.anchors[PFAnchor])
	}
	if err := d.setExitGuard("utun9", mesh, true); err != nil {
		t.Fatal(err)
	}
	got := pf.anchors[PFAnchor]
	want := []string{
		"block drop in quick on ! utun9 inet from any to 10.96.0.5\n", // the address guard stays
		"pass out quick on lo0 all no state\n",
		"block drop out quick on ! utun9 inet from any to { 10.96.0.0/12 }\n",
		"block drop out quick on ! utun9 inet6 from any to { fd00:96::/48 }\n",
		"pass out quick on ! utun9 proto { tcp udp } from any to any user root\n",
		"192.168.0.0/16",
		"fe80::/10",
		"block drop out quick on ! utun9 all\n",
	}
	at := 0
	for _, w := range want {
		i := strings.Index(got[at:], w)
		if i < 0 {
			t.Fatalf("the anchor lacks %q after the rules before it:\n%s", w, got)
		}
		at += i + len(w)
	}
	if !strings.HasSuffix(got, "block drop out quick on ! utun9 all\n") {
		t.Fatalf("the last rule is not the drop:\n%s", got)
	}
	// Nothing public is among what may leave beside the tunnel.
	for _, l := range strings.Split(got, "\n") {
		if strings.HasPrefix(l, "pass out quick on ! utun9 inet") && (strings.Contains(l, " 0.0.0.0/0") || strings.Contains(l, "::/0") || strings.Contains(l, " any }")) {
			t.Errorf("a rule passes everything: %s", l)
		}
	}
	// The real pfctl parses them (no root needed to parse).
	if _, err := os.Stat(pfctl); err == nil {
		cmd := exec.Command(pfctl, "-n", "-f", "-")
		cmd.Stdin = strings.NewReader(got)
		if out, _ := cmd.CombinedOutput(); strings.Contains(string(out), "syntax error") || strings.Contains(string(out), "unknown") {
			t.Fatalf("pfctl refuses the rules:\n%s\n%s", out, got)
		}
	}

	// Asked again with the same ranges: not loaded again.
	loads := pf.loads
	if err := d.setExitGuard("utun9", mesh, true); err != nil || pf.loads != loads {
		t.Fatalf("asked again: %v, %d more loads", err, pf.loads-loads)
	}
	// Another program empties the anchor: put back on the next check.
	delete(pf.anchors, PFAnchor)
	d.checkPF()
	if !hasExitBlock(pf.anchors[PFAnchor], "utun9") {
		t.Fatalf("the exit rules were not put back:\n%s", pf.anchors[PFAnchor])
	}
	// Only the exit rules gone (someone loaded the address guard alone).
	pf.anchors[PFAnchor] = pfRules("utun9", netip.MustParseAddr("10.96.0.5"))
	d.checkPF()
	if !hasExitBlock(pf.anchors[PFAnchor], "utun9") {
		t.Fatal("exit rules missing from the anchor were not noticed")
	}
	// No longer on an exit: the rules go, the address guard stays.
	if err := d.setExitGuard("utun9", nil, false); err != nil {
		t.Fatal(err)
	}
	if got := pf.anchors[PFAnchor]; strings.Contains(got, " out ") || !strings.Contains(got, "10.96.0.5") {
		t.Fatalf("with the exit off:\n%s", got)
	}
	// As pfctl prints the rule back.
	if !hasExitBlock("pass out quick on lo0 all no state\nblock drop out quick on ! utun9 all\n", "utun9") || hasExitBlock("block drop out quick on ! utun9 all", "utun8") {
		t.Fatal("hasExitBlock")
	}
}

// The watch tells when the guard is lost and when it is back: the anchor
// gone and not to be put back while the Mac forwards, forwarding turned off
// (read every switchCheckEvery while the anchor is not in place), and
// nothing while either of the two shields the address.
func TestDarwinGuardChangesTold(t *testing.T) {
	sysctls := map[string]uint32{"net.inet.ip.forwarding": 1, "net.inet.ip.check_interface": 1}
	_, pf := fakeToolsPF(t, sysctls)
	// The fakes are the watch's and the test's: one at a time.
	var mu sync.Mutex
	do := func(f func()) { mu.Lock(); defer mu.Unlock(); f() }
	var reads int
	c, q, in, sys, oldSwitch := command, query, commandIn, sysctlUint32, switchCheckEvery
	command = func(name string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		return c(name, args...)
	}
	query = func(name string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		return q(name, args...)
	}
	commandIn = func(s, name string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		return in(s, name, args...)
	}
	sysctlUint32 = func(name string) (uint32, error) { mu.Lock(); defer mu.Unlock(); reads++; return sys(name) }
	t.Cleanup(func() { switchCheckEvery = oldSwitch })
	pfCheckEvery, switchCheckEvery = 5*time.Millisecond, 5*time.Millisecond

	d := &darwinNet{}
	u := &userspace{os: d}
	if err := d.setAddress("utun9", netip.MustParseAddr("10.96.0.5")); err != nil {
		t.Fatal(err)
	}
	defer d.close("utun9")
	changes := GuardChanges(u)
	silent := func(what string) {
		t.Helper()
		select {
		case <-changes:
			t.Fatal("told of a change: " + what)
		case <-time.After(50 * time.Millisecond):
		}
	}
	told := func(what string, want bool) {
		t.Helper()
		select {
		case <-changes:
		case <-time.After(5 * time.Second):
			t.Fatal("not told: " + what)
		}
		if err := GuardErr(u); (err == nil) != want {
			t.Fatalf("%s: %v", what, err)
		}
	}
	silent("nothing happened")
	do(func() {
		if reads != 0 {
			t.Errorf("%d switches read with the anchor in place", reads)
		}
		pf.anchors = map[string]string{}
	})
	silent("the anchor was emptied and put back")
	do(func() { pf.anchors = map[string]string{}; pf.loadFails = true })
	told("the anchor is gone and the Mac forwards", false)
	do(func() { sysctls["net.inet.ip.forwarding"] = 0 })
	told("forwarding was turned off", true)
	do(func() { sysctls["net.inet.ip.forwarding"] = 1 })
	told("forwarding was turned on", false)
	do(func() { pf.loadFails = false })
	told("the anchor is back", true)
	silent("the anchor is back")
}

// Whoever asks reads the kernel's switches as they are, before the watch
// has looked at them again. What was answered is noted, so that the guard's
// return is a change that is told: the ssh loop had stopped sshd on that
// answer, and nothing else would start it again.
func TestDarwinGuardAnswerIsNoted(t *testing.T) {
	sysctls := map[string]uint32{"net.inet.ip.forwarding": 0, "net.inet.ip.check_interface": 1}
	_, pf := fakeToolsPF(t, sysctls) // (no watch: the test looks in its place)
	pf.loadFails = true
	d := &darwinNet{}
	u := &userspace{os: d}
	if err := d.setAddress("utun9", netip.MustParseAddr("10.96.0.5")); err != nil {
		t.Fatal(err)
	}
	defer d.close("utun9")
	changes := GuardChanges(u)
	told := func() bool {
		select {
		case <-changes:
			return true
		default:
			return false
		}
	}
	if err := GuardErr(u); err != nil || told() {
		t.Fatalf("a Mac that doesn't forward: %v, or told of a change", err)
	}
	sysctls["net.inet.ip.forwarding"] = 1
	if GuardErr(u) == nil {
		t.Fatal("guarded without the anchor on a Mac that forwards")
	}
	if !told() {
		t.Error("not told: the answer was another than before")
	}
	if GuardErr(u) == nil || told() {
		t.Error("told again, or guarded, with nothing changed")
	}
	pf.loadFails = false
	d.checkPF()
	d.tellGuard()
	if err := GuardErr(u); err != nil {
		t.Fatal(err)
	}
	if !told() {
		t.Error("not told that the guard is back")
	}
}
