// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package datapath

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/team-mirae/subspace/client/filter"
)

// PFAnchor holds the mesh-address guard on macOS. The stock /etc/pf.conf
// evaluates every anchor under com.apple/* (anchor "com.apple/*"), so rules
// loaded here take effect without editing it; Internet Sharing and other
// system features use the same place. pf evaluates those anchors in the
// order of their names, and a quick rule that matches in one ends the
// evaluation: the name sorts before Apple's own (200.AirDrop and on), so
// that no pass quick rule in one of them lets a packet for the mesh address
// in from another interface before the guard has seen it.
const PFAnchor = "com.apple/000.subspace"

// pfOldAnchors are where builds before the release put the guard
// (com.apple/subspace, which sorts after every numbered anchor). One a
// killed daemon left there would keep refusing the mesh address on every
// interface but a utun that is gone: emptied on start and by
// RemoveLeftovers.
var pfOldAnchors = []string{"com.apple/subspace"}

// pfAnchor is the anchor used (the root test uses one of its own).
var pfAnchor = PFAnchor

const pfctl = "/sbin/pfctl"

// pfTokenFile keeps the reference pfctl -E gave us, so a daemon that was
// killed can give it back when the next one starts (/var/run is cleared at
// boot, as pf's own state is).
var pfTokenFile = "/var/run/subspace-pf.token"

// pfCheckEvery is how often the guard is checked, and installed again if
// another program reloaded pf without it or disabled pf (tests set it).
var pfCheckEvery = 10 * time.Second

// switchCheckEvery is how often the kernel's own switches (guardErr) are
// read while the anchor is not in place and they alone decide whether the
// mesh address is shielded (tests set it).
var switchCheckEvery = 5 * time.Second

// pfRules: loopback traffic to the mesh address passes (a local program
// talking to it), and any other interface but the utun is refused.
func pfRules(ifname string, addrs ...netip.Addr) string {
	var b strings.Builder
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		fam := "inet"
		if a.Is6() {
			fam = "inet6"
		}
		fmt.Fprintf(&b, "pass in quick on lo0 %s from any to %s no state\n", fam, a)
		fmt.Fprintf(&b, "block drop in quick on ! %s %s from any to %s\n", ifname, fam, a)
	}
	return b.String()
}

// pfExitRules keep a node's traffic in the tunnel while an exit node
// carries it (round 11): routes into the utun alone do not, since a more
// specific route wins, and the network the Mac is on can hand it such
// routes (DHCP option 121, IPv6 router advertisements). Out by any
// interface but the utun goes only:
//
//   - what root's sockets send (TCP and UDP): pf can't tell the daemon's
//     own sockets (WireGuard, the coordinator, relays, its lookups), which
//     must leave by the network, from other sockets, but it knows whose a
//     socket is, and the daemon is root's. Other root processes are not
//     held to the tunnel;
//   - what is addressed to something that is not the public internet's
//     (the LAN, link-local, multicast), which no exit carries either.
//
// An address in the mesh's ranges goes through the utun or nowhere, and
// everything else, which is what an exit is for, is dropped unless it
// goes through the tunnel.
func pfExitRules(ifname string, mesh []netip.Prefix) string {
	list := func(v4 bool, ps []netip.Prefix) string {
		var out []string
		for _, p := range ps {
			if p.IsValid() && p.Addr().Is4() == v4 {
				out = append(out, p.Masked().String())
			}
		}
		return strings.Join(out, " ")
	}
	var b strings.Builder
	b.WriteString("pass out quick on lo0 all no state\n")
	for _, v4 := range []bool{true, false} {
		fam := "inet"
		if !v4 {
			fam = "inet6"
		}
		if l := list(v4, mesh); l != "" {
			fmt.Fprintf(&b, "block drop out quick on ! %s %s from any to { %s }\n", ifname, fam, l)
		}
	}
	fmt.Fprintf(&b, "pass out quick on ! %s proto { tcp udp } from any to any user root\n", ifname)
	for _, v4 := range []bool{true, false} {
		fam := "inet"
		if !v4 {
			fam = "inet6"
		}
		fmt.Fprintf(&b, "pass out quick on ! %s %s from any to { %s }\n", ifname, fam, list(v4, filter.OffInternet()))
	}
	fmt.Fprintf(&b, "block drop out quick on ! %s all\n", ifname)
	return b.String()
}

// hasExitBlock looks for the last of pfExitRules as pfctl prints it back.
func hasExitBlock(rules, ifname string) bool {
	for _, l := range strings.Split(rules, "\n") {
		if strings.Join(strings.Fields(l), " ") == "block drop out quick on ! "+ifname+" all" {
			return true
		}
	}
	return false
}

// setExitGuard puts the rules that keep traffic in the tunnel into the
// anchor (on), or takes them out; the address guard stays either way. The
// watch (checkPF) puts back what another program removed.
func (d *darwinNet) setExitGuard(ifname string, mesh []netip.Prefix, on bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.ifname == "" {
		if on {
			return errors.New("no pf rules: the tunnel has no address yet")
		}
		return nil
	}
	if !on {
		mesh = nil
	}
	if d.exitOn != on || !slices.Equal(d.exitMesh, mesh) {
		d.exitOn, d.exitMesh = on, slices.Clone(mesh)
		d.applyPFLocked()
	}
	if on {
		return d.pfErr
	}
	return nil
}

var pfTokenRE = regexp.MustCompile(`Token\s*:\s*([0-9]+)`)

// errPFNoComApple: the main ruleset doesn't evaluate com.apple/*, so
// nothing the anchor holds applies.
var errPFNoComApple = errors.New(`no pf guard: the main pf ruleset does not evaluate anchor "com.apple/*" (was /etc/pf.conf replaced?)`)

// applyPFLocked loads the anchor for d.ifname and the addresses set, holds
// a reference on pf being enabled, and records whether the guard is in
// place. A failure is logged when it differs from the last one logged.
// d.mu is held.
func (d *darwinNet) applyPFLocked() {
	d.pfErr = d.loadPFLocked()
	d.logPFLocked()
	d.signal.set(d.guardErrLocked() != nil)
	if d.pfErr != nil {
		poke(d.wake)
	}
}

// logPFLocked logs d.pfErr once for each distinct error: the check runs
// every 10 s, and a guard that can't be installed (a replaced pf.conf)
// used to log the same error each time.
func (d *darwinNet) logPFLocked() {
	if d.pfErr == nil {
		d.pfSaid = ""
		return
	}
	if msg := d.pfErr.Error(); msg != d.pfSaid {
		d.pfSaid = msg
		if d.log != nil {
			d.log.Warn("could not shield the mesh address from other interfaces (pf); hosts on another network reach it if this Mac forwards", "err", d.pfErr)
		}
	}
}

func (d *darwinNet) loadPFLocked() error {
	if !validIfname(d.ifname) {
		return fmt.Errorf("no pf guard: bad interface name %q", d.ifname)
	}
	// Enabling pf for a main ruleset that doesn't evaluate the anchor
	// would only switch on someone else's rules.
	out, err := query(pfctl, "-s", "rules")
	if err != nil {
		return fmt.Errorf("no pf guard: pfctl -s rules: %v", err)
	}
	if !evaluatesComApple(string(out)) {
		return errPFNoComApple
	}
	rules := pfRules(d.ifname, d.addr4, d.addr6)
	if d.exitOn {
		rules += pfExitRules(d.ifname, d.exitMesh)
	}
	if out, err := commandIn(rules, pfctl, "-a", pfAnchor, "-f", "-"); err != nil {
		return fmt.Errorf("no pf guard: loading anchor %s: %v: %s", pfAnchor, err, strings.TrimSpace(string(out)))
	}
	// pfctl -d disables pf and drops every reference with it: ours is
	// gone, and a new one is needed. (It used to be dropped only when the
	// guard had been in place just before; otherwise pf stayed disabled.)
	if d.pfToken != "" {
		if on, err := pfEnabled(); err == nil && !on {
			d.pfToken = ""
		}
	}
	if d.pfToken == "" {
		out, err := command(pfctl, "-E")
		m := pfTokenRE.FindSubmatch(out)
		if m == nil {
			if err == nil {
				err = errors.New("no token in its answer")
			}
			return fmt.Errorf("no pf guard: enabling pf: %v: %s", err, strings.TrimSpace(string(out)))
		}
		// A token was given: it is ours to give back, whatever the exit
		// status said.
		d.pfToken = string(m[1])
		if err := os.WriteFile(pfTokenFile, []byte(d.pfToken+"\n"), 0o600); err != nil && d.log != nil {
			d.log.Warn("saving the pf enable token", "err", err)
		}
	}
	return d.checkPFLocked()
}

// pfEnabled says whether pf is enabled.
func pfEnabled() (bool, error) {
	out, err := query(pfctl, "-s", "info")
	if err != nil {
		return false, err
	}
	return strings.Contains(string(out), "Status: Enabled"), nil
}

// evaluatesComApple: the main ruleset, as pfctl -s rules prints it, has
// the anchor "com.apple/*" rule.
func evaluatesComApple(rules string) bool {
	for _, l := range strings.Split(rules, "\n") {
		// Only the stock, unrestricted form: one limited to a direction or
		// an interface would leave the others unguarded.
		if f := strings.Fields(l); len(f) == 3 && f[0] == "anchor" && f[1] == `"com.apple/*"` && f[2] == "all" {
			return true
		}
	}
	return false
}

// checkPFLocked: pf is enabled, the main ruleset evaluates com.apple/*,
// the anchor holds a refusing rule for every address set, and pf filters
// every interface but loopback and the utun (no set skip on another).
func (d *darwinNet) checkPFLocked() error {
	on, err := pfEnabled()
	if err != nil {
		return fmt.Errorf("no pf guard: pfctl -s info: %v", err)
	}
	if !on {
		return errors.New("no pf guard: pf is disabled")
	}
	out, err := query(pfctl, "-s", "rules")
	if err != nil {
		return fmt.Errorf("no pf guard: pfctl -s rules: %v", err)
	}
	if !evaluatesComApple(string(out)) {
		return errPFNoComApple
	}
	out, err = query(pfctl, "-a", pfAnchor, "-s", "rules")
	if err != nil {
		return fmt.Errorf("no pf guard: pfctl -a %s -s rules: %v", pfAnchor, err)
	}
	for _, a := range []netip.Addr{d.addr4, d.addr6} {
		if !a.IsValid() {
			continue
		}
		if !hasBlockRule(string(out), d.ifname, a) {
			return fmt.Errorf("no pf guard: anchor %s has no rule for %s on %s", pfAnchor, a, d.ifname)
		}
	}
	if d.exitOn && !hasExitBlock(string(out), d.ifname) {
		return fmt.Errorf("no pf guard: anchor %s has no rule that keeps traffic in %s while an exit node carries it", pfAnchor, d.ifname)
	}
	// An interface pf skips sees no rule at all. (An error here says
	// nothing either way: the guard is taken to be in place.)
	if out, err := query(pfctl, "-s", "Interfaces", "-v"); err == nil {
		if skipped := pfSkipped(string(out), d.ifname); len(skipped) > 0 {
			return fmt.Errorf("no pf guard: pf skips %s (set skip in the main ruleset), where no rule applies", strings.Join(skipped, ", "))
		}
	}
	return nil
}

// pfSkipped lists the interfaces pfctl -s Interfaces -v marks "(skip)",
// but lo0 and ifname: those the guard doesn't filter. Groups (names that
// don't end in a unit number) are left out; their members are listed
// with their own mark.
func pfSkipped(out, ifname string) []string {
	var skipped []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[len(f)-1] != "(skip)" {
			continue
		}
		name := f[0]
		if name == "lo0" || name == ifname || !validIfname(name) || name[len(name)-1] < '0' || name[len(name)-1] > '9' || slices.Contains(skipped, name) {
			continue
		}
		skipped = append(skipped, name)
	}
	return skipped
}

// hasBlockRule looks for the refusing rule as pfctl prints it back.
func hasBlockRule(rules, ifname string, a netip.Addr) bool {
	for _, l := range strings.Split(rules, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "block" && strings.Contains(l, "on ! "+ifname+" ") && f[len(f)-1] == a.String() {
			return true
		}
	}
	return false
}

func validIfname(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// watchPF runs checkPF every interval until close. While the anchor is not
// in place it also reads the kernel's switches, which other programs turn
// without a word (Internet Sharing, a virtual machine), every
// switchCheckEvery.
func (d *darwinNet) watchPF(every time.Duration, stop, wake chan struct{}) {
	defer d.watching.Done()
	t := time.NewTicker(every)
	defer t.Stop()
	switches := time.NewTimer(switchCheckEvery)
	defer switches.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			d.checkPF()
		case <-switches.C:
		case <-wake:
		}
		if d.tellGuard() {
			switches.Stop()
		} else {
			switches.Reset(switchCheckEvery)
		}
	}
}

// tellGuard tells the daemon if the guard was put in place or lost since
// the last time, and reports whether the anchor is in place.
func (d *darwinNet) tellGuard() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.signal.set(d.guardErrLocked() != nil)
	return d.pfErr == nil
}

// checkPF installs the guard again if another program reloaded pf without
// it, emptied the anchor or disabled pf.
func (d *darwinNet) checkPF() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.ifname == "" {
		return
	}
	if d.pfErr == nil {
		if d.pfErr = d.checkPFLocked(); d.pfErr == nil {
			return
		}
	}
	failed := d.pfErr
	d.applyPFLocked()
	if d.pfErr == nil {
		d.restored++
		if d.log != nil {
			d.log.Warn("the pf guard for the mesh address was missing; it is installed again", "was", failed, "times", d.restored)
		}
	}
}

func releasePFToken(tok string) {
	_, _ = command(pfctl, "-X", tok)
	_ = os.Remove(pfTokenFile)
}

// pfStart gives back what a killed daemon left of pf before a datapath
// opens: its reference on pf being enabled, and an older build's anchor.
// (Its own anchor is loaded again with the new utun's name.)
func pfStart(log *slog.Logger) {
	releaseStalePFToken()
	for _, a := range pfOldAnchors {
		if _, err := emptyPFAnchor(a); err != nil && log != nil {
			log.Warn("emptying the pf anchor an older build used", "anchor", a, "err", err)
		}
	}
}

// releaseStalePFToken gives back the reference a killed daemon left.
func releaseStalePFToken() {
	b, err := os.ReadFile(pfTokenFile)
	if err != nil {
		return
	}
	if tok := strings.TrimSpace(string(b)); tok != "" && strings.Trim(tok, "0123456789") == "" {
		releasePFToken(tok)
	} else {
		_ = os.Remove(pfTokenFile)
	}
}

// emptyPFAnchor empties anchor if it holds rules, and says whether it did.
func emptyPFAnchor(anchor string) (bool, error) {
	out, err := query(pfctl, "-a", anchor, "-s", "rules")
	if err != nil || strings.TrimSpace(string(out)) == "" {
		return false, nil
	}
	if err := run(pfctl, "-a", anchor, "-F", "rules"); err != nil {
		return false, err
	}
	return true, nil
}
