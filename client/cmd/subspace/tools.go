// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/netlink"
	"github.com/team-mirae/subspace/client/oshook"
	"github.com/team-mirae/subspace/core"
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
	resp, err := daemon.Call(*socket, daemon.Request{Cmd: "cert", Name: name})
	if err != nil {
		return err
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	crt, key := filepath.Join(*out, name+".crt"), filepath.Join(*out, name+".key")
	if err := os.WriteFile(key, resp.KeyPEM, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(crt, resp.CertPEM, 0o644); err != nil {
		return err
	}
	fmt.Printf("Issued %s (valid 7 days; run again to renew):\n  %s\n  %s\nClients trust it after `subspace trust install`.\n", resp.Name, crt, key)
	return nil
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
	if err != nil {
		return err
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	if args[0] == "install" {
		if err := oshook.InstallTrust(resp.CertPEM); err != nil {
			return err
		}
		fmt.Printf("Trusted %q system-wide. It is name-constrained: it can only vouch for mesh names.\n", resp.Name)
		fmt.Println("Apps with their own trust stores (Firefox, Node.js, Java) are not changed; see `subspace doctor`.")
		return nil
	}
	if err := oshook.RemoveTrust(resp.CertPEM, resp.Name); err != nil {
		return err
	}
	fmt.Printf("Removed %q from the system trust store.\n", resp.Name)
	return nil
}

// subspace doctor
func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	fs.Parse(args)
	ok := func(f string, a ...any) { fmt.Printf("  ok    "+f+"\n", a...) }
	warn := func(f string, a ...any) { fmt.Printf("  WARN  "+f+"\n", a...) }
	bad := func(f string, a ...any) { fmt.Printf("  FAIL  "+f+"\n", a...) }

	d := oshook.DetectDistro()
	fmt.Printf("subspace %s on %s (%s/%s)\n\n", core.Version, d.Pretty, runtime.GOOS, runtime.GOARCH)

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
		if msg := unitOutdated(); msg != "" {
			warn("%s", msg)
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
			if exec.Command("systemctl", "is-active", "--quiet", fw).Run() == nil {
				warn("%s is active: allow UDP 41820-41821 and the subspace0 interface", fw)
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
		if _, err := exec.LookPath(trustTool); err != nil {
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
