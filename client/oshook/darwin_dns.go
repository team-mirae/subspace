// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// macOS: /etc/resolver/<domain> for the mesh domain; for all queries also
// the network services' DNS servers. Each enabled service's DNS servers are
// set to the stub (127.0.0.1, port 53) with networksetup; what they were
// is saved first (state file) and put back by macRestoreDNS, which also
// runs when the daemon starts (Recover, RestoreDNS: cleaning up after a
// crash) and when the hook is installed without all queries. The system's
// own resolvers for the stub's last resort are the primary service's
// DHCP-provided servers (State:/Network/Service/<id>/DNS, which a manual
// setting doesn't replace), else the servers that were set by hand.

const (
	macStub = "127.0.0.1"
	// The tools, by absolute path (finding #126).
	networksetup = "/usr/sbin/networksetup"
	scutil       = "/usr/sbin/scutil"
)

type resolverDir struct {
	dir   string // systemPaths.resolverDir
	state string // saved DNS settings while all queries are taken
	prefs string // systemPaths.macPrefs

	mu        sync.Mutex
	domain    string
	taken     bool      // every enabled service pointed at the stub when last looked at
	checked   string    // signature of prefs and state at that look
	checkedAt time.Time // and when, for when there is no signature
	ups       []netip.AddrPort
	upsSig    string    // signature of the network and prefs when ups was looked up
	upsAt     time.Time // when ups was looked up
	upsMoved  time.Time // when upsSig last changed
	changes   chan struct{}
	watch     *watcher
}

func newResolverDir(stateDir string) *resolverDir {
	return &resolverDir{dir: systemPaths.resolverDir, state: filepath.Join(stateDir, "macos-dns.json"), prefs: systemPaths.macPrefs,
		changes: make(chan struct{}, 1)}
}

func (r *resolverDir) Name() string { return "macOS /etc/resolver" }
func (r *resolverDir) Listen() netip.AddrPort {
	return netip.MustParseAddrPort("127.0.0.1:53530")
}

// Searches: /etc/resolver files route domains to the stub, and add no
// search domain.
func (r *resolverDir) Searches() bool { return false }

// CaptureListen: network services' DNS servers take no port, so the stub
// also answers on 127.0.0.1:53.
func (r *resolverDir) CaptureListen() netip.AddrPort { return netip.MustParseAddrPort("127.0.0.1:53") }

// How long the system's own resolvers are remembered: until the network
// changes (the interfaces' addresses, the preferences), and at most
// upstreamMaxAge without that. Right after a change the answer may still be
// the old network's, or empty, because the new one's DHCP answer isn't in
// yet: for upstreamSettle it is looked up again every upstreamRetry.
const (
	upstreamMaxAge = 5 * time.Minute
	upstreamSettle = time.Minute
	upstreamRetry  = 10 * time.Second
)

// Upstreams runs scutil only when the network changed or the last answer
// is old; it used to run it every 30 s for as long as anything was looked
// up (W2).
func (r *resolverDir) Upstreams() []netip.AddrPort {
	if !fileExists(r.state) {
		return nil // only the mesh domain comes here
	}
	sig, _ := signature(r.prefs, r.state)
	sig += networkSignature()
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if sig != r.upsSig {
		r.upsSig, r.upsMoved, r.upsAt = sig, now, time.Time{}
	}
	maxAge := upstreamMaxAge
	if now.Sub(r.upsMoved) < upstreamSettle {
		maxAge = upstreamRetry
	}
	if r.upsAt.IsZero() || now.Sub(r.upsAt) > maxAge {
		r.ups, r.upsAt = macOwnResolvers(r.state), now
	}
	return r.ups
}

// networkSignature changes when the machine joins another network: the
// addresses of its interfaces. (A variable: tests move networks.)
var networkSignature = func() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "?"
	}
	var b strings.Builder
	for _, a := range addrs {
		b.WriteString(a.String())
		b.WriteByte(' ')
	}
	return b.String()
}

func (r *resolverDir) Install(_ string, domain string, _ []string, all bool) error {
	if err := os.MkdirAll(r.dir, 0o755); err != nil {
		return err
	}
	// A new file under this exact name, whatever was there (no temporary
	// file beside it: every name in this directory is a domain to macOS).
	file := filepath.Join(r.dir, domain)
	body := managedMarker + ". Removed when the tunnel goes down.\nnameserver 127.0.0.1\nport 53530\ntimeout 2\n"
	if cur, err := os.ReadFile(file); err != nil || string(cur) != body {
		os.Remove(file)
		f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		_, err = f.WriteString(body)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	r.removeResolverFiles(domain) // an earlier mesh domain's
	var err error
	if all {
		err = macTakeDNS(r.state)
	} else {
		err = macRestoreDNS(r.state) // also cleans up after a crash while taken
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.domain = domain
	// What is there now is what this call made of it: intact until
	// something changes. (A takeover that failed is the caller's to retry.)
	r.checked, _ = signature(r.prefs, r.state)
	r.taken, r.checkedAt = err == nil, time.Now()
	r.upsSig = ""
	if r.watch != nil {
		r.watch.stop()
	}
	// From here on, someone else's change to the resolver file or (with
	// all queries taken) to the network services is news.
	watched := []string{file}
	if fileExists(r.state) {
		watched = append(watched, r.prefs)
	}
	r.watch = watchFiles(watched, r.changes)
	return err
}

// Intact: the resolver file is there and, if all queries were taken, every
// enabled network service still points at the stub. The second part runs
// networksetup once per service, so it is only worked out again when the
// preferences file (or the saved state) has changed since the last time.
func (r *resolverDir) Intact() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.domain != "" && !fileExists(filepath.Join(r.dir, r.domain)) {
		return false
	}
	if !fileExists(r.state) {
		return true
	}
	sig, ok := signature(r.prefs, r.state)
	if ok && sig == r.checked {
		return r.taken
	}
	if !ok && time.Since(r.checkedAt) < 20*time.Second {
		return r.taken // no signature to go by: look every 20 s, as before
	}
	r.taken, r.checked, r.checkedAt = macDNSTaken(), sig, time.Now()
	return r.taken
}

func (r *resolverDir) Changes() <-chan struct{} { return r.changes }

// Recover undoes what an earlier process left: the network services' DNS
// servers, and resolver files of ours (a stale one sends the mesh domain's
// queries to a port anyone on the machine can listen on; finding #64).
func (r *resolverDir) Recover() error {
	err := macRestoreDNS(r.state)
	if rerr := r.removeResolverFiles(""); err == nil {
		err = rerr
	}
	return err
}

func (r *resolverDir) Remove() error {
	r.mu.Lock()
	if r.watch != nil {
		r.watch.stop()
		r.watch = nil
	}
	r.domain = ""
	r.mu.Unlock()
	return r.Recover()
}

// removeResolverFiles removes the files in the resolver directory that
// this program wrote (they start with managedMarker), except the one for
// keep. Others' files (another VPN's) are left alone.
func (r *resolverDir) removeResolverFiles(keep string) error {
	var errs []error
	for _, p := range r.ourResolverFiles(keep) {
		if err := os.Remove(p); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ourResolverFiles lists the files in the resolver directory that this
// program wrote, except the one for keep.
func (r *resolverDir) ourResolverFiles(keep string) []string {
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return nil // no directory: nothing of ours
	}
	var ours []string
	for _, e := range entries {
		if e.Name() == keep || !e.Type().IsRegular() {
			continue
		}
		p := filepath.Join(r.dir, e.Name())
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		head := make([]byte, len(managedMarker))
		n, _ := f.Read(head)
		f.Close()
		if string(head[:n]) == managedMarker {
			ours = append(ours, p)
		}
	}
	return ours
}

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

func writeMacSaved(path string, s macSaved) error {
	b, _ := json.Marshal(s)
	return writeFileAtomic(path, b, 0o600)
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
	out, err := output(networksetup, "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	return parseServices(out), nil
}

func macGetDNS(svc string) ([]string, error) {
	out, err := output(networksetup, "-getdnsservers", svc)
	if err != nil {
		return nil, err
	}
	return parseDNSServers(out), nil
}

// serviceGone: networksetup's answer for a service that no longer exists
// (an adapter that was unplugged for good, a removed VPN).
func serviceGone(err error) bool {
	return err != nil && strings.Contains(err.Error(), "not a recognized network service")
}

// How often and how far apart a change networksetup couldn't commit is
// tried again (the preferences are locked while another program, or the
// Settings app, is changing them). A var: tests don't wait.
var macSetTries, macSetPause = 3, 300 * time.Millisecond

func macSetDNS(svc string, servers []string) error {
	args := []string{"-setdnsservers", svc}
	if len(servers) == 0 {
		args = append(args, "Empty")
	}
	args = append(args, servers...)
	var err error
	for i := range macSetTries {
		if i > 0 {
			time.Sleep(macSetPause)
		}
		if err = run(networksetup, args...); err == nil || serviceGone(err) {
			return err
		}
	}
	return err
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
	var take []string
	for _, svc := range svcs {
		cur, err := macGetDNS(svc)
		if serviceGone(err) {
			continue // removed while we were looking
		}
		taken := err == nil && slices.Equal(cur, []string{macStub})
		if _, ok := saved.Services[svc]; !ok {
			if err != nil {
				return err
			}
			if taken {
				cur = nil // ours from an earlier run whose state is gone: fall back to DHCP
			}
			saved.Services[svc] = cur
		}
		// A service that points at the stub already is left alone: when
		// one service was changed behind the hook's back, only that one is
		// set again (each set is a commit of the system's preferences, and
		// those are what made bringing the tunnel up take seconds).
		if !taken {
			take = append(take, svc)
		}
	}
	// What was there is on disk before anything is changed, and only
	// services whose settings were saved are changed.
	if err := writeMacSaved(state, saved); err != nil {
		return err
	}
	var errs []error
	for _, svc := range take {
		if err := macSetDNS(svc, []string{macStub}); err != nil && !serviceGone(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// macRestoreDNS puts back what macTakeDNS saved, then forgets it, service
// by service:
//
//   - a service that no longer exists has nothing to restore and is
//     dropped. It used to fail the whole restore every time, so the state
//     file was never cleared, the saved values of the other services were
//     written again at every start (over whatever had been set since), and
//     the daemon kept checking the services for good (finding #110);
//   - a service that no longer points at the stub was changed by someone
//     since: that is newer than what was saved, and stays;
//   - a service whose restore fails stays in the state file for the next
//     try; the others are done and are not written again.
func macRestoreDNS(state string) error {
	saved, ok := readMacSaved(state)
	if !ok {
		os.Remove(state)
		return nil
	}
	var errs []error
	left := macSaved{Services: map[string][]string{}}
	for svc, servers := range saved.Services {
		cur, err := macGetDNS(svc)
		if err == nil && slices.Equal(cur, []string{macStub}) {
			err = macSetDNS(svc, servers)
		}
		if err != nil && !serviceGone(err) {
			errs = append(errs, err)
			left.Services[svc] = servers
		}
	}
	if len(left.Services) == 0 {
		if err := os.Remove(state); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if len(left.Services) != len(saved.Services) {
		if err := writeMacSaved(state, left); err != nil {
			errs = append(errs, err)
		}
	}
	return fmt.Errorf("restoring the system's DNS servers (will be tried again): %w", errors.Join(errs...))
}

// macDNSTaken reports whether every enabled service points at the stub.
// (Not only the saved ones: a service that was added or enabled since is
// not taken yet, and its queries go around the stub until it is.)
func macDNSTaken() bool {
	svcs, err := macServices()
	if err != nil {
		return false
	}
	for _, svc := range svcs {
		cur, err := macGetDNS(svc)
		if serviceGone(err) {
			continue // removed while we were looking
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
	out, _ := command("show "+key+"\n", scutil)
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
