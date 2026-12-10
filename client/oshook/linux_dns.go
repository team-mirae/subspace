// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// The two Linux methods: systemd-resolved's per-link settings, and a
// managed /etc/resolv.conf.

// linuxStub is where the stub listens in both Linux methods: a loopback
// address of its own on port 53, which only a process allowed to bind
// privileged ports can take. It used to be 127.0.0.1:53530 with
// systemd-resolved: on the kernel datapath the interface, and resolved's
// per-link settings with it, outlive a daemon that died, and until the
// service restarted it any local user who bound that port answered the
// host's DNS (finding #64). resolved accepts any loopback server but its
// own stubs (127.0.0.53, 127.0.0.54).
const linuxStub = "127.77.0.53"

// Linux with systemd-resolved: per-link DNS on the mesh interface. For all
// queries the link also gets the routing domain "~." and the default route,
// so resolved sends everything to the stub.
type resolved struct {
	mu     sync.Mutex
	iface  string
	all    bool
	ups    []netip.AddrPort
	upsSig string // resolved's uplink resolv.conf when ups was read
}

// resolvedUplink lists the servers resolved itself uses on the other links.
const resolvedUplink = "/run/systemd/resolve/resolv.conf"

func (r *resolved) Name() string { return "systemd-resolved (resolvectl)" }
func (r *resolved) Listen() netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(linuxStub), 53)
}
func (r *resolved) CaptureListen() netip.AddrPort { return netip.AddrPort{} }

// Searches: the link's search domains are also in the resolv.conf that
// resolved writes for programs that read it themselves.
func (r *resolved) Searches() bool { return true }

// Upstreams, for all queries: the servers resolved itself uses on the
// other links (its uplink resolv.conf), not the stub. The file is read
// again when it has changed, not on a timer.
func (r *resolved) Upstreams() []netip.AddrPort {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.all {
		return nil
	}
	if sig, ok := signature(resolvedUplink); !ok || sig != r.upsSig || r.upsSig == "" {
		r.ups = nil
		if b, err := os.ReadFile(resolvedUplink); err == nil {
			r.ups = nameservers(b)
		}
		r.upsSig = sig
	}
	return r.ups
}

func (r *resolved) Install(iface, domain string, search []string, all bool) error {
	r.mu.Lock()
	r.iface, r.all, r.upsSig = iface, all, ""
	r.mu.Unlock()
	resolvectl := SystemTool("resolvectl")
	if err := run(resolvectl, "dns", iface, linuxStub); err != nil {
		return err
	}
	args := []string{"domain", iface}
	if all {
		args = append(args, "~.")
	}
	args = append(args, "~"+domain)
	args = append(args, search...)
	if err := run(resolvectl, args...); err != nil {
		return err
	}
	return run(resolvectl, "default-route", iface, fmt.Sprint(all))
}

func (r *resolved) Intact() bool { return true }

// Changes: resolved keeps a link's settings until the link goes.
func (r *resolved) Changes() <-chan struct{} { return nil }

// Recover: per-link settings go away with the old interface. Until then
// (a kernel datapath's interface outlives a daemon that died) they send
// queries to linuxStub, where no unprivileged process can listen.
func (r *resolved) Recover() error { return nil }

func (r *resolved) Remove() error {
	r.mu.Lock()
	iface := r.iface
	r.mu.Unlock()
	if iface == "" {
		return nil
	}
	return run(SystemTool("resolvectl"), "revert", iface)
}

// Linux without resolved: a managed /etc/resolv.conf whose first nameserver
// is the stub, which forwards everything else to the original servers. The
// original contents are kept in the state directory and put back by
// Remove, or by Recover in the next process if this one doesn't get to it.
//
// The file is replaced atomically where the system allows it, and written
// in place otherwise (replaceFile: the service's sandbox makes only that
// one path in /etc writable, and containers bind-mount it). If it is a
// symbolic link, the file it leads to is what is replaced, never written
// through the link: with systemd-resolved in uplink mode that is
// resolved's file under /run, which resolved may regenerate; Intact
// notices and the daemon re-applies.
type resolvConf struct {
	path   string // /etc/resolv.conf
	backup string // the original contents

	mu        sync.Mutex
	upstreams []netip.AddrPort
	changes   chan struct{}
	watch     *watcher
}

func newResolvConf(stateDir string) *resolvConf {
	return &resolvConf{path: systemPaths.resolvConf, backup: filepath.Join(stateDir, "resolv.conf.orig"), changes: make(chan struct{}, 1)}
}

func (r *resolvConf) Name() string { return "/etc/resolv.conf (managed block)" }
func (r *resolvConf) Listen() netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(linuxStub), 53)
}
func (r *resolvConf) Upstreams() []netip.AddrPort {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.upstreams
}

// CaptureListen: resolv.conf already sends every query to the stub.
func (r *resolvConf) CaptureListen() netip.AddrPort { return netip.AddrPort{} }

func (r *resolvConf) Searches() bool { return true }

func managed(b []byte) bool { return bytes.HasPrefix(b, []byte(managedMarker)) }

func (r *resolvConf) Install(_ string, _ string, search []string, _ bool) error {
	target, cur, err := readResolved(r.path)
	if err != nil {
		return err
	}
	orig := cur
	if managed(cur) {
		if orig, err = os.ReadFile(r.backup); err != nil {
			return fmt.Errorf("resolv.conf is managed but the backup is missing: %w", err)
		}
	} else if err := writeFileAtomic(r.backup, cur, 0o644); err != nil {
		// On disk before anything is changed: it is all a later process
		// has to restore from.
		return err
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "%s (restored on subspace down; original in %s)\nnameserver %s\n", managedMarker, r.backup, linuxStub)
	var upstreams []netip.AddrPort
	var searchLine []string
	searchLine = append(searchLine, search...)
	sc := bufio.NewScanner(bytes.NewReader(orig))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		switch f[0] {
		case "nameserver":
			if len(f) > 1 {
				if a, err := netip.ParseAddr(f[1]); err == nil && a.String() != linuxStub {
					upstreams = append(upstreams, netip.AddrPortFrom(a, 53))
				}
			}
		case "search", "domain":
			searchLine = append(searchLine, f[1:]...)
		default:
			out.WriteString(sc.Text() + "\n")
		}
	}
	if len(searchLine) > 0 {
		out.WriteString("search " + strings.Join(searchLine, " ") + "\n")
	}
	if err := replaceResolved(target, out.Bytes(), 0o644); err != nil {
		return err
	}
	r.mu.Lock()
	r.upstreams = upstreams
	// From here on someone else's change to the file is news (a new
	// watcher each time: this write is not).
	if r.watch != nil {
		r.watch.stop()
	}
	r.watch = watchFiles([]string{r.path}, r.changes)
	r.mu.Unlock()
	return nil
}

func (r *resolvConf) Changes() <-chan struct{} { return r.changes }

func (r *resolvConf) Recover() error { return r.Remove() }

func (r *resolvConf) Intact() bool {
	_, b, err := readResolved(r.path)
	return err == nil && managed(b)
}

// Remove puts the original contents back if the file is still the managed
// one (otherwise another program has written its own since, which is
// newer than the backup), and forgets the backup.
func (r *resolvConf) Remove() error {
	r.mu.Lock()
	if r.watch != nil {
		r.watch.stop()
		r.watch = nil
	}
	r.mu.Unlock()
	b, err := os.ReadFile(r.backup)
	if err != nil {
		return nil
	}
	if target, cur, err := readResolved(r.path); err == nil && managed(cur) {
		if err := replaceResolved(target, b, 0o644); err != nil {
			return err // the backup stays for the next try
		}
	}
	return os.Remove(r.backup)
}
