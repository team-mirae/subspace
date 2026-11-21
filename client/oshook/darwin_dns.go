// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

// macOS: taking all of the system's DNS. Each enabled network service's
// DNS servers are set to the stub (127.0.0.1, port 53) with networksetup;
// what they were is saved first (state file) and put back by
// macRestoreDNS, which also runs when the daemon starts without all
// queries (cleaning up after a crash). The system's own resolvers for the
// stub's last resort are the primary service's DHCP-provided servers
// (State:/Network/Service/<id>/DNS, which a manual setting doesn't
// replace), else the servers that were set by hand.

const macStub = "127.0.0.1"

// macSaved is the state file: each service's DNS servers before the
// takeover (empty: none set, i.e. DHCP's).
type macSaved struct {
	Services map[string][]string `json:"services"`
}

func readMacSaved(path string) (macSaved, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return macSaved{}, false
	}
	var s macSaved
	if json.Unmarshal(b, &s) != nil || s.Services == nil {
		return macSaved{}, false
	}
	return s, true
}

func output(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// parseServices reads `networksetup -listallnetworkservices`: the enabled
// services (disabled ones start with "*").
func parseServices(out string) []string {
	var svcs []string
	sc := bufio.NewScanner(strings.NewReader(out))
	for first := true; sc.Scan(); first = false {
		l := strings.TrimSpace(sc.Text())
		if first && strings.HasPrefix(l, "An asterisk") || l == "" || strings.HasPrefix(l, "*") {
			continue
		}
		svcs = append(svcs, l)
	}
	return svcs
}

// parseDNSServers reads `networksetup -getdnsservers`: addresses, or a
// sentence when none are set.
func parseDNSServers(out string) []string {
	var as []string
	for _, l := range strings.Fields(out) {
		if a, err := netip.ParseAddr(l); err == nil {
			as = append(as, a.String())
		}
	}
	return as
}

func macServices() ([]string, error) {
	out, err := output("networksetup", "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	return parseServices(out), nil
}

func macGetDNS(svc string) ([]string, error) {
	out, err := output("networksetup", "-getdnsservers", svc)
	if err != nil {
		return nil, err
	}
	return parseDNSServers(out), nil
}

func macSetDNS(svc string, servers []string) error {
	args := []string{"-setdnsservers", svc}
	if len(servers) == 0 {
		args = append(args, "Empty")
	}
	return run("networksetup", append(args, servers...)...)
}

// macTakeDNS points every enabled service at the stub, saving what was
// there first. Services already saved (a takeover still in place) keep
// their saved values.
func macTakeDNS(state string) error {
	svcs, err := macServices()
	if err != nil {
		return err
	}
	saved, _ := readMacSaved(state)
	if saved.Services == nil {
		saved.Services = map[string][]string{}
	}
	for _, svc := range svcs {
		if _, ok := saved.Services[svc]; ok {
			continue
		}
		cur, err := macGetDNS(svc)
		if err != nil {
			return err
		}
		if slices.Equal(cur, []string{macStub}) {
			cur = nil // ours from an earlier run whose state is gone: fall back to DHCP
		}
		saved.Services[svc] = cur
	}
	b, _ := json.Marshal(saved)
	if err := os.WriteFile(state, b, 0o600); err != nil {
		return err // nothing changed yet
	}
	var errs []error
	for _, svc := range svcs {
		if err := macSetDNS(svc, []string{macStub}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// macRestoreDNS puts back what macTakeDNS saved, then forgets it.
func macRestoreDNS(state string) error {
	saved, ok := readMacSaved(state)
	if !ok {
		os.Remove(state)
		return nil
	}
	var errs []error
	for svc, servers := range saved.Services {
		if err := macSetDNS(svc, servers); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...) // keep the state file; the next restore retries
	}
	return os.Remove(state)
}

// macDNSTaken reports whether every saved service still points at the stub.
func macDNSTaken(state string) bool {
	saved, ok := readMacSaved(state)
	if !ok {
		return false
	}
	for svc := range saved.Services {
		cur, err := macGetDNS(svc)
		if err != nil && strings.Contains(err.Error(), "not a recognized network service") {
			continue // the adapter is gone: nothing to fix
		}
		if err != nil || !slices.Equal(cur, []string{macStub}) {
			return false
		}
	}
	return true
}

// parseScutilServers reads the ServerAddresses array of a scutil "show".
func parseScutilServers(out string) []netip.AddrPort {
	var ups []netip.AddrPort
	in := false
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(l, "ServerAddresses"):
			in = true
		case in && l == "}":
			in = false
		case in:
			if _, v, ok := strings.Cut(l, " : "); ok {
				if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil && !a.IsLoopback() {
					ups = append(ups, netip.AddrPortFrom(a, 53))
				}
			}
		}
	}
	return ups
}

func scutilShow(key string) string {
	cmd := exec.Command("scutil")
	cmd.Stdin = strings.NewReader("show " + key + "\n")
	out, _ := cmd.Output()
	return string(out)
}

// macOwnResolvers: the primary service's DHCP-provided servers, else the
// servers that were set by hand before the takeover.
func macOwnResolvers(state string) []netip.AddrPort {
	var primary string
	for _, l := range strings.Split(scutilShow("State:/Network/Global/IPv4"), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), " : "); ok && k == "PrimaryService" {
			primary = strings.TrimSpace(v)
		}
	}
	if primary != "" {
		if ups := parseScutilServers(scutilShow("State:/Network/Service/" + primary + "/DNS")); len(ups) > 0 {
			return ups
		}
	}
	saved, _ := readMacSaved(state)
	var ups []netip.AddrPort
	for _, servers := range saved.Services {
		for _, s := range servers {
			if a, err := netip.ParseAddr(s); err == nil && !a.IsLoopback() {
				if u := netip.AddrPortFrom(a, 53); !slices.Contains(ups, u) {
					ups = append(ups, u)
				}
			}
		}
	}
	return ups
}

// nameservers reads the nameserver lines of a resolv.conf, skipping
// loopback ones (stubs, including ours).
func nameservers(b []byte) []netip.AddrPort {
	var ups []netip.AddrPort
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) > 1 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil && !a.IsLoopback() {
				ups = append(ups, netip.AddrPortFrom(a, 53)) // a link-local one keeps its zone
			}
		}
	}
	return ups
}

// upstreamCache keeps the system's own resolvers and the takeover check
// for a little while: both run tools, and the stub asks per query.
type upstreamCache struct {
	mu      sync.Mutex
	ups     []netip.AddrPort
	upsAt   time.Time
	ok      bool
	checkAt time.Time
}

const upstreamCacheFor = 30 * time.Second

func (c *upstreamCache) get(f func() []netip.AddrPort) []netip.AddrPort {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.upsAt.IsZero() || time.Since(c.upsAt) > upstreamCacheFor {
		c.ups, c.upsAt = f(), time.Now()
	}
	return c.ups
}

func (c *upstreamCache) check(f func() bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.checkAt.IsZero() || time.Since(c.checkAt) > 20*time.Second {
		c.ok, c.checkAt = f(), time.Now()
	}
	return c.ok
}
