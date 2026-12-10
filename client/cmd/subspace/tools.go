// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/netlink"
	"github.com/team-mirae/subspace/client/oshook"
	"github.com/team-mirae/subspace/core"
	"github.com/team-mirae/subspace/core/api"
)

// subspace cert issue <name> [--out DIR]
func cmdCert(args []string) error {
	if len(args) < 1 || args[0] != "issue" {
		return errors.New("usage: subspace cert issue <name> [--out DIR]")
	}
	fs := flag.NewFlagSet("cert issue", flag.ExitOnError)
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	out := fs.String("out", ".", "directory for <name>.crt and <name>.key")
	var name string
	rest := args[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		name, rest = rest[0], rest[1:]
	}
	fs.Parse(rest)
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	if name == "" {
		return errors.New("usage: subspace cert issue <name>")
	}
	if name != filepath.Base(name) || strings.HasPrefix(name, ".") {
		return fmt.Errorf("%q is not a service name", name)
	}
	// Before anything is issued: this runs as root, and the key must not
	// land where another user can get at it or put something in its way.
	if err := checkOutDir(*out, invokingUID()); err != nil {
		return err
	}
	resp, err := daemon.Call(*socket, daemon.Request{Cmd: "cert", Name: name})
	if err != nil {
		return err
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	crt, key := filepath.Join(*out, name+".crt"), filepath.Join(*out, name+".key")
	if err := replaceWith(key, bytes.NewReader(resp.KeyPEM), 0o600); err != nil {
		return err
	}
	if err := replaceWith(crt, bytes.NewReader(resp.CertPEM), 0o644); err != nil {
		return err
	}
	fmt.Printf("Issued %s (valid 7 days; run again to renew):\n  %s\n  %s\nClients trust it after `subspace trust install`.\n", clean(resp.Name), crt, key)
	return nil
}

// invokingUID is the user this command acts for: under sudo, the one who
// called it.
func invokingUID() int {
	if os.Geteuid() == 0 {
		if uid, err := strconv.Atoi(os.Getenv("SUDO_UID")); err == nil && uid > 0 {
			return uid
		}
	}
	return os.Getuid()
}

// checkOutDir refuses a directory for a private key that other users can
// write to: there they could replace or remove what is written, and it is
// where a file or link planted under the key's name would have been
// (finding #54: `sudo subspace cert issue` wrote into whatever was at
// ./<name>.key, a world-readable file or a link to anywhere). The calling
// user's own directory is fine whatever its mode: who may write there is
// their decision. A shared directory such as /tmp is not, and neither is
// another user's directory, however closed: its owner can replace or
// remove what root writes there. Root's own directories are fine when no
// one else may write to them.
func checkOutDir(dir string, invoker int) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	owner, ok := fileOwner(fi) // no owners to compare: the mode decides
	if ok && owner == invoker && invoker != 0 {
		return nil
	}
	if ok && owner != 0 {
		return fmt.Errorf("%s belongs to another user (uid %d): not putting a private key there (use --out with a directory that only you or root can write)", dir, owner)
	}
	if fi.Mode().Perm()&0o022 == 0 {
		return nil
	}
	return fmt.Errorf("%s can be written by other users: not putting a private key there (use --out with a directory that only you can write)", dir)
}

// syncFile makes a file's contents, or a directory's entries, durable
// (tests record its calls).
var syncFile = (*os.File).Sync

// replaceWith puts what src holds at target, with the given mode, without
// ever writing into or through what is at target now: the contents go to a
// new file beside it (created exclusively, so a file or link someone put
// in the way is neither written nor followed), are synced, and the file is
// renamed over target; then the directory is synced, so that a crash
// leaves the old file or the complete new one, never an empty one
// (findings #54, #76).
func replaceWith(target string, src io.Reader, mode os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(target)+".new-*")
	if err != nil {
		return err
	}
	_, err = io.Copy(tmp, src)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = syncFile(tmp)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), target)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if d, err := os.Open(dir); err == nil {
		syncFile(d) // best effort: not every file system syncs directories
		d.Close()
	}
	return nil
}

// trustInstall puts the mesh root (PEM) in the system trust store and
// records it, and returns what the root may vouch for. The trust store
// makes every program on the host believe the root, so before anything is
// installed the root's own name constraints must hold it to the mesh this
// node (fqdn) is enrolled in (api.CheckMeshRoot): what the daemon pinned
// is whatever the coordinator sent at enrollment, and nothing before this
// point has looked at how far it reaches.
func trustInstall(certPEM []byte, fqdn string) (string, error) {
	if fqdn == "" {
		return "", errors.New("this node has no mesh name yet: enroll first (subspace up)")
	}
	blk, _ := pem.Decode(certPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return "", errors.New("the daemon returned no root certificate")
	}
	root, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", fmt.Errorf("the pinned root: %w", err)
	}
	scope, err := api.CheckMeshRoot(root, fqdn)
	if err != nil {
		return "", fmt.Errorf("not installing the root %q: %w. A mesh root is limited to its mesh domain and addresses by critical name constraints; this one is not, so trusting it system-wide would let it vouch for names outside the mesh. Nothing was changed", root.Subject.CommonName, err)
	}
	if err := installTrust(certPEM); err != nil {
		return "", err
	}
	// Kept beside the state, which logout wipes: logout, uninstall
	// and trust uninstall find the root through it afterwards.
	if err := recordTrust(certPEM); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not record the installed root (logout won't remove it by itself):", clean(err.Error()))
	}
	return scope.String(), nil
}

// subspace trust install|uninstall
func cmdTrust(args []string) error {
	if len(args) < 1 || (args[0] != "install" && args[0] != "uninstall") {
		return errors.New("usage: subspace trust install|uninstall")
	}
	fs := flag.NewFlagSet("trust", flag.ExitOnError)
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	fs.Parse(args[1:])
	if os.Geteuid() != 0 {
		return errors.New("changing the system trust store needs root (sudo subspace trust " + args[0] + ")")
	}
	resp, err := daemon.Call(*socket, daemon.Request{Cmd: "root"})
	if args[0] == "install" {
		if err != nil {
			return err
		}
		if resp.Error != "" {
			return errors.New(resp.Error)
		}
		// The node's own name says which mesh the root has to be for.
		st, err := daemon.Call(*socket, daemon.Request{Cmd: "status"})
		if err != nil {
			return err
		}
		if st.Error != "" {
			return errors.New(st.Error)
		}
		scope, err := trustInstall(resp.CertPEM, st.Status.FQDN)
		if err != nil {
			return err
		}
		fmt.Printf("Trusted %q system-wide for TLS. Its name constraints let it vouch only for %s.\n", clean(resp.Name), clean(scope))
		fmt.Println("Apps with their own trust stores (Firefox, Node.js, Java) are not changed; see `subspace doctor`.")
		return nil
	}
	// The daemon's root if it has one (an older install left no record);
	// the recorded one in any case, also after logout.
	var cur []byte
	var curName string
	if err == nil && resp.Error == "" {
		cur, curName = resp.CertPEM, resp.Name
	}
	_, _, haveRec := recordedTrust()
	if cur == nil && !haveRec {
		if err != nil {
			return err
		}
		return fmt.Errorf("%s, and no installed root is on record", resp.Error)
	}
	if !haveRec {
		// Asked for explicitly: remove it even where its presence can't be
		// told.
		if err := removeTrust(cur, curName); err != nil {
			return err
		}
		fmt.Printf("Removed %q from the system trust store.\n", clean(curName))
		return nil
	}
	names, err := untrustRoots(cur, curName)
	for _, n := range names {
		fmt.Printf("Removed %q from the system trust store.\n", clean(n))
	}
	return err
}

// subspace doctor
func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	fs.Parse(args)
	// Each line is cleaned whole: its arguments are errors and names from
	// the daemon, relays and the coordinator.
	ok := func(f string, a ...any) { fmt.Println(clean(fmt.Sprintf("  ok    "+f, a...))) }
	warn := func(f string, a ...any) { fmt.Println(clean(fmt.Sprintf("  WARN  "+f, a...))) }
	bad := func(f string, a ...any) { fmt.Println(clean(fmt.Sprintf("  FAIL  "+f, a...))) }

	d := oshook.DetectDistro()
	fmt.Printf("subspace %s on %s (%s/%s)\n\n", core.Version, clean(d.Pretty), runtime.GOOS, runtime.GOARCH)

	fmt.Println("daemon")
	st, err := call(*socket, daemon.Request{Cmd: "status"})
	switch {
	case err != nil && errors.Is(err, daemon.ErrNoDaemon):
		bad("%v", err)
	case err != nil:
		bad("%v", err)
	case !st.Enrolled:
		warn("not enrolled")
	case !st.Running:
		warn("enrolled as %s, tunnel down", st.FQDN)
	default:
		ok("%s, %s datapath on %s", st.FQDN, st.Datapath, st.Interface)
		if st.Error != "" {
			bad("%s", st.Error)
		}
		if time.Until(st.MapLease) < 0 {
			bad("network map lease expired: no coordinator contact")
		}
		switch {
		case st.DNSError != "":
			bad("mesh DNS not installed (%s): %s", st.DNSMethod, st.DNSError)
		case st.DNS != "":
			ok("mesh DNS: %s", st.DNS)
		default:
			warn("mesh DNS not running")
		}
		if st.DNSRedone > 0 {
			warn("another program overwrote the mesh DNS configuration %d time(s); it was re-applied", st.DNSRedone)
		}
		if strings.HasPrefix(st.DNSMethod, "/etc/resolv.conf") && oshook.ResolvedAvailable() {
			warn("systemd-resolved is installed but not in use; for mesh DNS nothing can overwrite: systemctl enable --now systemd-resolved && ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf")
		}
		if filepath.IsAbs(st.Executable) {
			// Finding #90: whoever can replace it is root at its next start.
			if why := writableBy(st.Executable); why != "" {
				bad("%s: whoever can write there can replace the daemon, which runs as root", why)
			}
		}
		if msg := unitOutdated(); msg != "" {
			warn("%s", msg)
		}
		// The offered release's manifest: expired, older than offered
		// before, or of the old format.
		if r, err := daemon.CallTimeout(*socket, daemon.Request{Cmd: "release", Name: "check"}, daemon.LongCallTimeout); err == nil && r.Release != nil {
			for _, w := range r.Release.Warnings {
				warn("release: %s", w)
			}
		} else if err == nil && r.Error != "" && !strings.Contains(r.Error, "no release") {
			warn("release check: %s", r.Error)
		}
		if st.NAT != "" {
			ok("NAT: %s %v", st.NAT, st.Mapped)
		}
		for _, r := range st.Relays {
			switch {
			case !r.Registered:
				bad("relay %s (priority %d): not registered: %s", r.Name, r.Priority, r.Error)
			case !r.ExhaustedUntil.IsZero():
				warn("relay %s (priority %d): daily cap reached, resumes %s", r.Name, r.Priority, r.ExhaustedUntil.Local().Format(time.DateTime))
			case !r.UDP:
				warn("relay %s (priority %d): registered, TLS only (UDP to the relay doesn't work from here)", r.Name, r.Priority)
			default:
				ok("relay %s (priority %d): registered, rtt %v", r.Name, r.Priority, r.RTT.Round(time.Millisecond))
			}
		}
		switch in := st.SSHServer; {
		case in.State == "running" && time.Until(in.CertUntil) < 3*24*time.Hour:
			warn("%s; host certificate renewal is overdue", sshServerLine(in))
		case in.State == "running", in.State == "off":
			ok("%s", sshServerLine(in))
		default:
			bad("%s", sshServerLine(in))
		}
	}

	fmt.Println("\nplatform")
	switch runtime.GOOS {
	case "linux":
		sup := netlink.Supported()
		if sup.WireGuard {
			ok("kernel WireGuard available")
		} else {
			warn("no kernel WireGuard (%v): the userspace datapath is used", sup.WireGuardErr)
			if _, err := os.Stat("/dev/net/tun"); err != nil {
				bad("/dev/net/tun missing: no datapath possible")
			}
		}
		if sup.NFTables {
			ok("nf_tables available")
		} else if sup.WireGuard && os.Geteuid() != 0 && errors.Is(sup.NFTablesErr, syscall.EPERM) {
			// Reading nf_tables needs CAP_NET_ADMIN; not a fault of the host.
			warn("nf_tables not checked: needs root (sudo subspace doctor)")
		} else if sup.WireGuard {
			bad("nf_tables unavailable (%v): the kernel datapath can't enforce policy", sup.NFTablesErr)
		}
		if c, err := netlink.Open(); err == nil {
			if tables, err := c.Tables(); err == nil {
				var others []string
				for _, t := range tables {
					if t != "subspace" {
						others = append(others, t)
					}
				}
				if len(others) > 0 {
					warn("other nftables inet tables present (%s): a drop there wins over subspace's accept; allow the subspace interface and UDP ports there", strings.Join(others, ", "))
				}
			}
			c.Close()
		}
		for _, fw := range []string{"ufw", "firewalld"} {
			if exec.Command(oshook.SystemTool("systemctl"), "is-active", "--quiet", fw).Run() == nil {
				warn("%s is active: allow UDP 41820-41821 and the subspace0 interface", fw)
			}
		}
		// The DNS stub (port 53) and the managed sshd's fallback (822)
		// count on only privileged processes binding ports below 1024
		// (finding #64); containers often lower this to 0.
		if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_unprivileged_port_start"); err == nil {
			if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n <= 822 {
				warn("net.ipv4.ip_unprivileged_port_start=%d: any local user can listen on the mesh DNS stub's port (53) and the managed sshd's fallback port (822); set it to 1024", n)
			}
		}
		for _, tool := range []string{"ssh"} {
			if _, err := exec.LookPath(tool); err != nil {
				warn("%s not found", tool)
			}
		}
		trustTool := "update-ca-certificates"
		switch {
		case d.Is("arch"):
			trustTool = "trust"
		case d.Is("fedora") || d.Is("rhel") || d.ID == "amzn":
			trustTool = "update-ca-trust"
		}
		if !oshook.HasSystemTool(trustTool) {
			warn("%s not found: subspace trust install won't work", trustTool)
		} else {
			ok("trust store tool: %s", trustTool)
		}
	case "darwin":
		for _, tool := range []string{"/usr/bin/security", "/sbin/ifconfig", "/sbin/route", "/usr/bin/ssh"} {
			if _, err := os.Stat(tool); err != nil {
				bad("%s missing", tool)
			}
		}
		if out, err := exec.Command("/usr/sbin/scutil", "--dns").Output(); err == nil && st.FQDN != "" {
			domain := st.FQDN[strings.Index(st.FQDN, ".")+1:]
			domain = domain[strings.Index(domain, ".")+1:]
			if strings.Contains(string(out), domain) {
				ok("macOS resolver configured for %s", domain)
			} else if st.Running {
				warn("scutil --dns doesn't list the mesh domain %s", domain)
			}
		}
	}

	fmt.Println("\ncoexistence")
	if _, err := exec.LookPath("tailscale"); err == nil {
		ok("Tailscale installed: it uses 100.64.0.0/10; subspace stays out of that range")
	}
	if ip, err := netip.ParseAddr(st.MeshIP); err == nil && netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		bad("mesh address %v is inside 100.64.0.0/10 and will collide with Tailscale", ip)
	}
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err == nil && st.MeshIP != "" && ifc.Name != st.Interface && p.Bits() < 32 && p.Contains(netip.MustParseAddr(st.MeshIP)) {
				warn("local network %v on %s overlaps the mesh address %s", p, ifc.Name, st.MeshIP)
			}
		}
	}

	if st.Server != "" {
		fmt.Println("\nclock")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Head(st.Server + "/healthz")
		if err == nil {
			resp.Body.Close()
			if t, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
				skew := time.Since(t).Round(time.Second)
				if skew < -30*time.Second || skew > 30*time.Second {
					bad("clock differs from the coordinator by %v: certificates and assertions will fail", skew)
				} else {
					ok("clock within %v of the coordinator", skew.Abs()+time.Second)
				}
			}
		} else {
			warn("coordinator unreachable over HTTPS: %v", err)
		}
	}
	fmt.Println("\nnote: Firefox, Node.js and Java keep their own trust stores; import the root there if needed (subspace trust install covers the system store).")
	return nil
}
