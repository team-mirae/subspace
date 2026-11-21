// SPDX-License-Identifier: BSD-2-Clause

// Package oshook wires subspace into the operating system through its own
// tools (docs/spec.md §1, §1a): mesh DNS routing and trust-store
// installation. Each tool runs with a fixed argument list and no shell.
//
//	DNS    macOS: /etc/resolver/<mesh_domain>; for all queries, the network
//	       services' DNS servers (networksetup), saved and restored
//	       Linux with systemd-resolved: resolvectl per-link DNS + routing
//	       domain (~. for all queries)
//	       Linux otherwise: a managed block in /etc/resolv.conf (always all)
//	Trust  macOS: security add-trusted-cert (System keychain)
//	       Debian: update-ca-certificates; Amazon Linux/RHEL: update-ca-trust;
//	       Arch: trust anchor
package oshook

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/team-mirae/subspace/core/validate"
)

// Distro describes the OS for choosing hooks.
type Distro struct {
	ID, Like, Pretty string
}

// DetectDistro reads /etc/os-release (empty on macOS).
func DetectDistro() Distro {
	if runtime.GOOS == "darwin" {
		return Distro{ID: "macos", Pretty: "macOS"}
	}
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return Distro{}
	}
	defer f.Close()
	var d Distro
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			d.ID = v
		case "ID_LIKE":
			d.Like = v
		case "PRETTY_NAME":
			d.Pretty = v
		}
	}
	return d
}

// Is reports whether the distro is id or derives from it.
func (d Distro) Is(id string) bool {
	return d.ID == id || strings.Contains(" "+d.Like+" ", " "+id+" ")
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ---- trust store ----

const trustName = "subspace-root"

// InstallTrust adds the mesh root CA (PEM) to the OS trust store.
func InstallTrust(pem []byte) error {
	d := DetectDistro()
	tmp, err := os.CreateTemp("", trustName+"-*.pem")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	tmp.Write(pem)
	tmp.Close()
	switch {
	case d.ID == "macos":
		return run("/usr/bin/security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", tmp.Name())
	case d.Is("arch"):
		return run("trust", "anchor", "--store", tmp.Name())
	case d.Is("debian") || d.Is("ubuntu"):
		if err := os.WriteFile("/usr/local/share/ca-certificates/"+trustName+".crt", pem, 0o644); err != nil {
			return err
		}
		return run("update-ca-certificates")
	case d.Is("fedora") || d.Is("rhel") || d.Is("amzn") || d.ID == "amzn" || d.Is("centos"):
		if err := os.WriteFile("/etc/pki/ca-trust/source/anchors/"+trustName+".pem", pem, 0o644); err != nil {
			return err
		}
		return run("update-ca-trust")
	}
	return fmt.Errorf("don't know how to install a trusted root on %q (ID=%s ID_LIKE=%s)", d.Pretty, d.ID, d.Like)
}

// RemoveTrust removes the mesh root CA from the OS trust store.
func RemoveTrust(pem []byte, commonName string) error {
	d := DetectDistro()
	switch {
	case d.ID == "macos":
		return run("/usr/bin/security", "delete-certificate", "-c", commonName, "/Library/Keychains/System.keychain")
	case d.Is("arch"):
		tmp, err := os.CreateTemp("", trustName+"-*.pem")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		tmp.Write(pem)
		tmp.Close()
		return run("trust", "anchor", "--remove", tmp.Name())
	case d.Is("debian") || d.Is("ubuntu"):
		os.Remove("/usr/local/share/ca-certificates/" + trustName + ".crt")
		return run("update-ca-certificates", "--fresh")
	case d.Is("fedora") || d.Is("rhel") || d.Is("amzn") || d.ID == "amzn" || d.Is("centos"):
		os.Remove("/etc/pki/ca-trust/source/anchors/" + trustName + ".pem")
		return run("update-ca-trust")
	}
	return errors.New("unsupported OS for trust removal")
}

// ---- DNS ----

// DNSHook routes the mesh domain to the stub resolver.
type DNSHook interface {
	// Name describes the method, for status and doctor.
	Name() string
	// Listen is where the stub must listen for this method.
	Listen() netip.AddrPort
	// Install points the mesh domain (and search domains) at the stub, and
	// with all every other query too (the coordinator set network-wide
	// fallback resolvers); without all it undoes an earlier all.
	Install(iface, domain string, search []string, all bool) error
	// CaptureListen is where the stub must also listen before Install with
	// all (the zero value: Listen suffices).
	CaptureListen() netip.AddrPort
	// Upstreams are the system's own resolvers, for non-mesh queries the
	// fallbacks didn't answer (nil when the stub only gets the mesh domain).
	Upstreams() []netip.AddrPort
	// Remove undoes Install.
	Remove() error
	// Recover undoes what a previous daemon process installed and didn't
	// remove (it crashed): left in place, the system's DNS would point at
	// a stub that isn't running, and the new process couldn't even look
	// up the coordinator to get a map.
	Recover() error
	// Intact reports whether what Install set is still in place (another
	// program, e.g. NetworkManager or dhcpcd, may rewrite resolv.conf).
	Intact() bool
}

// NewDNSHook picks the method for this host. stateDir keeps backups.
func NewDNSHook(stateDir string) DNSHook {
	switch {
	case runtime.GOOS == "darwin":
		return checked{&resolverDir{state: stateDir + "/macos-dns.json"}}
	case resolvedActive():
		return checked{&resolved{}}
	default:
		return checked{&resolvConf{backup: stateDir + "/resolv.conf.orig"}}
	}
}

// checked validates what the coordinator supplied before a hook uses it:
// the mesh domain becomes a file name under /etc/resolver, and the domains
// end up in resolvectl's arguments and in /etc/resolv.conf, so a "domain"
// such as "../../etc/sudoers.d/x", "-x" or one with a newline must never
// reach them.
type checked struct{ DNSHook }

func (c checked) Install(iface, domain string, search []string, all bool) error {
	if err := checkDomains(domain, search); err != nil {
		return err
	}
	return c.DNSHook.Install(iface, domain, search, all)
}

// CleanDomains prepares the coordinator's DNS settings for a hook. DNS
// names are case-insensitive, so they are lowercased first. A search
// domain that is still invalid is dropped (and returned in dropped) rather
// than costing the mesh domain its routing; an invalid mesh domain is left
// for Install to refuse.
func CleanDomains(domain string, search []string) (string, []string, []string) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	var keep, dropped []string
	for _, s := range search {
		l := strings.ToLower(strings.TrimSuffix(s, "."))
		if validate.Domain(l) != nil {
			dropped = append(dropped, s)
			continue
		}
		if !slices.Contains(keep, l) {
			keep = append(keep, l)
		}
	}
	return domain, keep, dropped
}

func checkDomains(domain string, search []string) error {
	if err := validate.Domain(domain); err != nil {
		return fmt.Errorf("refusing mesh domain from the coordinator: %w", err)
	}
	for _, s := range search {
		if err := validate.Domain(s); err != nil {
			return fmt.Errorf("refusing search domain from the coordinator: %w", err)
		}
	}
	return nil
}

// resolvedActive reports whether lookups go through systemd-resolved, so
// per-link DNS set with resolvectl takes effect: resolv.conf names its stub
// (127.0.0.53/54), or nsswitch asks it (nss-resolve). Running resolved is
// not enough: in "uplink" mode (Amazon Linux 2023's default) resolv.conf is
// a symlink to /run/systemd/resolve/resolv.conf listing the upstream
// servers, and glibc queries those directly, bypassing resolved.
func resolvedActive() bool {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return false
	}
	rc, _ := os.ReadFile("/etc/resolv.conf")
	ns, _ := os.ReadFile("/etc/nsswitch.conf")
	return resolvedInPath(rc, ns)
}

func resolvedInPath(resolvConf, nsswitch []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(resolvConf))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) > 1 && f[0] == "nameserver" && (f[1] == "127.0.0.53" || f[1] == "127.0.0.54") {
			return true
		}
	}
	sc = bufio.NewScanner(bytes.NewReader(nsswitch))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || f[0] != "hosts:" {
			continue
		}
		for _, src := range f[1:] {
			switch {
			case src == "resolve":
				return true // nss-resolve answers before any "dns" entry
			case src == "dns":
				return false
			}
		}
	}
	return false
}

// ResolvedAvailable reports whether systemd-resolved is installed (even if
// resolv.conf doesn't use it): doctor recommends switching to it, the
// sturdiest method (per-link DNS and a routing domain, nothing for other
// programs to overwrite).
func ResolvedAvailable() bool {
	_, err := exec.LookPath("resolvectl")
	return err == nil && runtime.GOOS == "linux"
}

// macOS: /etc/resolver/<domain> for the mesh domain; for all queries also
// the network services' DNS servers (darwin_dns.go).
type resolverDir struct {
	domain string
	state  string // saved DNS settings while all queries are taken
	cache  upstreamCache
}

func (r *resolverDir) Name() string { return "macOS /etc/resolver" }
func (r *resolverDir) Listen() netip.AddrPort {
	return netip.MustParseAddrPort("127.0.0.1:53530")
}

// CaptureListen: network services' DNS servers take no port, so the stub
// also answers on 127.0.0.1:53.
func (r *resolverDir) CaptureListen() netip.AddrPort { return netip.MustParseAddrPort("127.0.0.1:53") }

func (r *resolverDir) Upstreams() []netip.AddrPort {
	if !fileExists(r.state) {
		return nil // only the mesh domain comes here
	}
	return r.cache.get(func() []netip.AddrPort { return macOwnResolvers(r.state) })
}

func (r *resolverDir) Install(_ string, domain string, _ []string, all bool) error {
	if err := os.MkdirAll("/etc/resolver", 0o755); err != nil {
		return err
	}
	r.domain = domain
	body := "# Managed by subspace. Removed when the tunnel goes down.\nnameserver 127.0.0.1\nport 53530\ntimeout 2\n"
	if err := os.WriteFile("/etc/resolver/"+domain, []byte(body), 0o644); err != nil {
		return err
	}
	if all {
		return macTakeDNS(r.state)
	}
	return macRestoreDNS(r.state) // also cleans up after a crash while taken
}

func (r *resolverDir) Intact() bool {
	return !fileExists(r.state) || r.cache.check(func() bool { return macDNSTaken(r.state) })
}

func (r *resolverDir) Recover() error { return macRestoreDNS(r.state) }

func (r *resolverDir) Remove() error {
	err := macRestoreDNS(r.state)
	if r.domain != "" {
		if rerr := os.Remove("/etc/resolver/" + r.domain); err == nil {
			err = rerr
		}
	}
	return err
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// Linux with systemd-resolved: per-link DNS on the mesh interface. For all
// queries the link also gets the routing domain "~." and the default route,
// so resolved sends everything to the stub.
type resolved struct {
	iface string
	all   bool
	cache upstreamCache
}

func (r *resolved) Name() string                  { return "systemd-resolved (resolvectl)" }
func (r *resolved) Listen() netip.AddrPort        { return netip.MustParseAddrPort("127.0.0.1:53530") }
func (r *resolved) CaptureListen() netip.AddrPort { return netip.AddrPort{} }

// Upstreams, for all queries: the servers resolved itself uses on the
// other links (its uplink resolv.conf), not the stub.
func (r *resolved) Upstreams() []netip.AddrPort {
	if !r.all {
		return nil
	}
	return r.cache.get(func() []netip.AddrPort {
		b, err := os.ReadFile("/run/systemd/resolve/resolv.conf")
		if err != nil {
			return nil
		}
		return nameservers(b)
	})
}

func (r *resolved) Install(iface, domain string, search []string, all bool) error {
	r.iface, r.all = iface, all
	if err := run("resolvectl", "dns", iface, "127.0.0.1:53530"); err != nil {
		return err
	}
	args := []string{"domain", iface}
	if all {
		args = append(args, "~.")
	}
	args = append(args, "~"+domain)
	args = append(args, search...)
	if err := run("resolvectl", args...); err != nil {
		return err
	}
	return run("resolvectl", "default-route", iface, fmt.Sprint(all))
}

func (r *resolved) Intact() bool { return true }

// Recover: per-link settings go away with the old interface.
func (r *resolved) Recover() error { return nil }

func (r *resolved) Remove() error {
	if r.iface == "" {
		return nil
	}
	return run("resolvectl", "revert", r.iface)
}

// Linux without resolved: a managed /etc/resolv.conf whose first nameserver
// is the stub, which forwards everything else to the original servers.
// The file is written in place, through a symlink if it is one (the service
// sandbox makes only that path writable, so it can't be replaced): with
// systemd-resolved in uplink mode that is resolved's file under /run, which
// resolved may regenerate; Intact notices and the daemon re-applies.
type resolvConf struct {
	backup    string // the original contents
	mu        sync.Mutex
	upstreams []netip.AddrPort
}

const resolvMarker = "# Managed by subspace"

func (r *resolvConf) Name() string           { return "/etc/resolv.conf (managed block)" }
func (r *resolvConf) Listen() netip.AddrPort { return netip.MustParseAddrPort("127.77.0.53:53") }
func (r *resolvConf) Upstreams() []netip.AddrPort {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.upstreams
}

// CaptureListen: resolv.conf already sends every query to the stub.
func (r *resolvConf) CaptureListen() netip.AddrPort { return netip.AddrPort{} }

func (r *resolvConf) Install(_ string, _ string, search []string, _ bool) error {
	cur, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return err
	}
	orig := cur
	if bytes.HasPrefix(cur, []byte(resolvMarker)) {
		if orig, err = os.ReadFile(r.backup); err != nil {
			return fmt.Errorf("resolv.conf is managed but the backup is missing: %w", err)
		}
	} else if err := os.WriteFile(r.backup, cur, 0o644); err != nil {
		return err
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "%s (restored on subspace down; original in %s)\nnameserver 127.77.0.53\n", resolvMarker, r.backup)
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
				if a, err := netip.ParseAddr(f[1]); err == nil && a.String() != "127.77.0.53" {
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
	r.mu.Lock()
	r.upstreams = upstreams
	r.mu.Unlock()
	return os.WriteFile("/etc/resolv.conf", out.Bytes(), 0o644)
}

func (r *resolvConf) Recover() error { return r.Remove() }

func (r *resolvConf) Intact() bool {
	b, err := os.ReadFile("/etc/resolv.conf")
	return err == nil && bytes.HasPrefix(b, []byte(resolvMarker))
}

func (r *resolvConf) Remove() error {
	b, err := os.ReadFile(r.backup)
	if err != nil {
		return nil
	}
	cur, _ := os.ReadFile("/etc/resolv.conf")
	if bytes.HasPrefix(cur, []byte(resolvMarker)) {
		if err := os.WriteFile("/etc/resolv.conf", b, 0o644); err != nil {
			return err
		}
	}
	return os.Remove(r.backup)
}
