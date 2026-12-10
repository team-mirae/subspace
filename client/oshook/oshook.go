// SPDX-License-Identifier: BSD-2-Clause

// Package oshook wires subspace into the operating system through its own
// tools (docs/spec.md §1, §1a): mesh DNS routing and trust-store
// installation. Each tool runs by its path in a system directory, with a
// fixed argument list and no shell.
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
	"path/filepath"
	"runtime"
	"slices"
	"strings"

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

// ---- running OS tools ----

// systemDirs are where the operating system keeps its own tools.
var systemDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// SystemTool returns the path of an OS tool: in the first of the system's
// own directories that has it. The daemon and the root CLI run tools by
// such a path, never by bare name: PATH can be the one of the user who
// called sudo (macOS keeps it), and a program of that name in a directory
// of theirs would run as root (finding #126). A tool that isn't there
// still gets a path, so that running it says what is missing.
func SystemTool(name string) string {
	for _, dir := range systemDirs {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return filepath.Join(systemDirs[0], name)
}

// HasSystemTool reports whether the OS has the tool (SystemTool).
func HasSystemTool(name string) bool {
	_, err := os.Stat(SystemTool(name))
	return err == nil
}

// command runs a tool and returns its combined output; stdin, if not
// empty, is what it reads. Tests replace it.
var command = func(stdin, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

func output(name string, args ...string) (string, error) {
	out, err := command("", name, args...)
	if err != nil {
		return "", fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func run(name string, args ...string) error {
	_, err := output(name, args...)
	return err
}

// ---- trust store ----

const trustName = "subspace-root"

// macTrustArgs are the arguments of `security` that trust the root in file
// for TLS and for the basic X.509 policy only. Without a policy the root
// is trusted for everything a certificate can be used for, code signing
// and S/MIME included, although the mesh's CAs only ever vouch for mesh
// host names (finding #53).
func macTrustArgs(file string) []string {
	return []string{"add-trusted-cert", "-d", "-r", "trustRoot", "-p", "ssl", "-p", "basic", "-k", "/Library/Keychains/System.keychain", file}
}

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
		return run("/usr/bin/security", macTrustArgs(tmp.Name())...)
	case d.Is("arch"):
		return run(SystemTool("trust"), "anchor", "--store", tmp.Name())
	case d.Is("debian") || d.Is("ubuntu"):
		if err := os.WriteFile("/usr/local/share/ca-certificates/"+trustName+".crt", pem, 0o644); err != nil {
			return err
		}
		return run(SystemTool("update-ca-certificates"))
	case d.Is("fedora") || d.Is("rhel") || d.Is("amzn") || d.ID == "amzn" || d.Is("centos"):
		if err := os.WriteFile("/etc/pki/ca-trust/source/anchors/"+trustName+".pem", pem, 0o644); err != nil {
			return err
		}
		return run(SystemTool("update-ca-trust"))
	}
	return fmt.Errorf("don't know how to install a trusted root on %q (ID=%s ID_LIKE=%s)", d.Pretty, d.ID, d.Like)
}

// TrustPresent reports whether InstallTrust's root named commonName looks
// installed in the OS trust store (false where that can't be told).
func TrustPresent(commonName string) bool {
	d := DetectDistro()
	switch {
	case d.ID == "macos":
		return run("/usr/bin/security", "find-certificate", "-c", commonName, "/Library/Keychains/System.keychain") == nil
	case d.Is("arch"):
		out, err := output(SystemTool("trust"), "list", "--filter=ca-anchors")
		return err == nil && strings.Contains(out, "label: "+commonName)
	case d.Is("debian") || d.Is("ubuntu"):
		_, err := os.Stat("/usr/local/share/ca-certificates/" + trustName + ".crt")
		return err == nil
	case d.Is("fedora") || d.Is("rhel") || d.Is("amzn") || d.ID == "amzn" || d.Is("centos"):
		_, err := os.Stat("/etc/pki/ca-trust/source/anchors/" + trustName + ".pem")
		return err == nil
	}
	return false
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
		return run(SystemTool("trust"), "anchor", "--remove", tmp.Name())
	case d.Is("debian") || d.Is("ubuntu"):
		os.Remove("/usr/local/share/ca-certificates/" + trustName + ".crt")
		return run(SystemTool("update-ca-certificates"), "--fresh")
	case d.Is("fedora") || d.Is("rhel") || d.Is("amzn") || d.ID == "amzn" || d.Is("centos"):
		os.Remove("/etc/pki/ca-trust/source/anchors/" + trustName + ".pem")
		return run(SystemTool("update-ca-trust"))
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
	// Searches reports whether Install gives the system the search domains,
	// so that its resolvers may ask for x.y.<search domain> when x.y did
	// not resolve as given (the C library's do, for names with dots too).
	Searches() bool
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
	// up the coordinator to get a map. See also RestoreDNS.
	Recover() error
	// Intact reports whether what Install set is still in place (another
	// program, e.g. NetworkManager or dhcpcd, may rewrite resolv.conf). It
	// is cheap to call: a few stats; the OS's tools run only after
	// something changed.
	Intact() bool
	// Changes delivers a value when what Install set may have been changed
	// by someone else, i.e. when Intact is worth calling: the owner can
	// wait on it instead of calling Intact every few seconds. Nothing
	// arrives before Install or after Remove; a nil channel (which never
	// delivers) means nothing can change it behind the hook's back
	// (systemd-resolved's per-link settings).
	Changes() <-chan struct{}
}

// NewDNSHook picks the method for this host. stateDir keeps backups.
func NewDNSHook(stateDir string) DNSHook {
	switch {
	case runtime.GOOS == "darwin":
		return checked{newResolverDir(stateDir)}
	case resolvedActive():
		return checked{&resolved{}}
	default:
		return checked{newResolvConf(stateDir)}
	}
}

// RestoreDNS puts the system's DNS configuration back as it was before a
// daemon took it, using only what that daemon left in stateDir and in the
// system: no session, no map, no running stub. It is what a hook's Recover
// does, for when there is no hook: the daemon calls it first thing when it
// starts (the previous process may have crashed with all of the system's
// DNS pointing at its stub, and nothing resolves until that is undone,
// the coordinator's name included), on `subspace down` with the tunnel
// already down, and `subspace uninstall` calls it after stopping the
// service (finding #110). Calling it with nothing to restore does nothing.
//
//   - macOS: the network services' DNS servers that still point at the
//     stub get their saved values back, and resolver files this program
//     wrote are removed.
//   - Linux, managed resolv.conf: the original contents are put back if
//     the file is still the managed one.
//   - Linux, systemd-resolved: nothing to do; the per-link settings went
//     with the interface.
func RestoreDNS(stateDir string) error { return restoreDNS(runtime.GOOS, stateDir) }

func restoreDNS(goos, stateDir string) error {
	if goos == "darwin" {
		return newResolverDir(stateDir).Recover()
	}
	return newResolvConf(stateDir).Recover()
}

// systemPaths are the system files the DNS hooks work on (a variable so
// that tests work on a temporary directory instead).
var systemPaths = struct {
	// resolverDir: macOS reads a resolver for the domain <name> from each
	// file <name> in it.
	resolverDir string
	// macPrefs holds the network services' settings, their DNS servers
	// among them. configd rewrites it when one changes, and at no other
	// time that matters here, so its modification time says when it is
	// worth running networksetup again to see whether the services still
	// point at the stub (W2: that used to run for every saved service
	// every 20 s, about a thousand processes an hour).
	macPrefs string
	// resolvConf is the libc resolver's configuration.
	resolvConf string
}{"/etc/resolver", "/Library/Preferences/SystemConfiguration/preferences.plist", "/etc/resolv.conf"}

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
	if !HasSystemTool("resolvectl") {
		return false
	}
	rc, _ := os.ReadFile(systemPaths.resolvConf)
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
	return runtime.GOOS == "linux" && HasSystemTool("resolvectl")
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// managedMarker starts every file this package writes for the system's
// resolvers (resolv.conf, /etc/resolver/<domain>): how a later process
// knows a file as its own.
const managedMarker = "# Managed by subspace"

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
