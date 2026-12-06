// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package datapath

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"
)

// PFAnchor holds the mesh-address guard on macOS. The stock /etc/pf.conf
// evaluates every anchor under com.apple/* (anchor "com.apple/*"), so rules
// loaded here take effect without editing it; Internet Sharing and other
// system features use the same place.
const PFAnchor = "com.apple/subspace"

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

var pfTokenRE = regexp.MustCompile(`Token\s*:\s*([0-9]+)`)

// applyPFLocked loads the anchor for d.ifname and the addresses set, holds
// a reference on pf being enabled, and records whether the guard is in
// place. d.mu is held.
func (d *darwinNet) applyPFLocked(warn bool) {
	d.pfErr = d.loadPFLocked()
	if d.pfErr != nil && warn && d.log != nil {
		d.log.Warn("could not shield the mesh address from other interfaces (pf)", "err", d.pfErr)
	}
}

func (d *darwinNet) loadPFLocked() error {
	if !validIfname(d.ifname) {
		return fmt.Errorf("no pf guard: bad interface name %q", d.ifname)
	}
	if out, err := commandIn(pfRules(d.ifname, d.addr4, d.addr6), pfctl, "-a", pfAnchor, "-f", "-"); err != nil {
		return fmt.Errorf("no pf guard: loading anchor %s: %v: %s", pfAnchor, err, strings.TrimSpace(string(out)))
	}
	if d.pfToken == "" {
		out, err := command(pfctl, "-E")
		m := pfTokenRE.FindSubmatch(out)
		if err != nil || m == nil {
			return fmt.Errorf("no pf guard: enabling pf: %v: %s", err, strings.TrimSpace(string(out)))
		}
		d.pfToken = string(m[1])
		if err := os.WriteFile(pfTokenFile, []byte(d.pfToken+"\n"), 0o600); err != nil && d.log != nil {
			d.log.Warn("saving the pf enable token", "err", err)
		}
	}
	return d.checkPFLocked()
}

// checkPFLocked: pf is enabled, the main ruleset evaluates com.apple/*, and
// the anchor holds a refusing rule for every address set.
func (d *darwinNet) checkPFLocked() error {
	out, err := command(pfctl, "-s", "info")
	if err != nil {
		return fmt.Errorf("no pf guard: pfctl -s info: %v", err)
	}
	if !strings.Contains(string(out), "Status: Enabled") {
		return errors.New("no pf guard: pf is disabled")
	}
	out, err = command(pfctl, "-s", "rules")
	if err != nil {
		return fmt.Errorf("no pf guard: pfctl -s rules: %v", err)
	}
	if !strings.Contains(string(out), `anchor "com.apple/*"`) {
		return errors.New(`no pf guard: the main pf ruleset does not evaluate anchor "com.apple/*" (was /etc/pf.conf replaced?)`)
	}
	out, err = command(pfctl, "-a", pfAnchor, "-s", "rules")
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
	return nil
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

// watchPF runs checkPF every interval until close.
func (d *darwinNet) watchPF(every time.Duration, stop chan struct{}) {
	defer d.watching.Done()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			d.checkPF()
		}
	}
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
		// pf was disabled behind our back: our reference is gone with it.
		if strings.Contains(d.pfErr.Error(), "disabled") {
			d.pfToken = ""
		}
	}
	failed := d.pfErr
	d.applyPFLocked(false)
	switch {
	case d.pfErr == nil:
		d.restored++
		if d.log != nil {
			d.log.Warn("the pf guard for the mesh address was missing; it is installed again", "was", failed, "times", d.restored)
		}
	case d.log != nil:
		d.log.Error("the pf guard for the mesh address could not be installed again; hosts on another network reach the mesh address if this Mac forwards", "err", d.pfErr)
	}
}

func releasePFToken(tok string) {
	_, _ = command(pfctl, "-X", tok)
	_ = os.Remove(pfTokenFile)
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
