// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/sshd"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/sshcert"
)

// subspace ssh [user@]node [ssh args...]
// subspace ssh setup-host [--mesh-only]
func cmdSSH(args []string) error {
	if len(args) > 0 && args[0] == "setup-host" {
		return cmdSSHSetupHost(args[1:])
	}
	if len(args) > 0 && args[0] == "server" {
		return cmdSSHServer(args[1:])
	}
	inv, err := parseSSHArgs(args)
	if err != nil {
		return err
	}
	socket, target, login := inv.socket, inv.target, inv.login
	if login == "" {
		if u, err := user.Current(); err == nil {
			login = u.Username
		}
	}

	// A fresh key for this login only; it never leaves this machine and is
	// deleted when ssh exits.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	pubLine, err := sshcert.MarshalAuthorizedKey(priv.Public(), "subspace-ephemeral")
	if err != nil {
		return err
	}
	req := api.SSHCertRequest{Target: target, Principal: login, PublicKey: pubLine}
	var resp *api.SSHCertResponse
	deadline := time.Now().Add(3 * time.Minute)
	prompted := false
	for {
		r, err := daemon.Call(socket, daemon.Request{Cmd: "sshcert", SSH: &req})
		if err != nil {
			return err
		}
		if r.Error != "" {
			return errors.New(r.Error)
		}
		resp = r.SSH
		if resp.Certificate != "" {
			break
		}
		if !prompted {
			fmt.Fprintf(os.Stderr, "%s requires a security-key touch for each login. Approve it here:\n\n  %s\n\nWaiting...\n", target, resp.ApproveURL)
			prompted = true
		}
		req.Approval = resp.Approval
		if time.Now().After(deadline) {
			return errors.New("approval timed out")
		}
		time.Sleep(2 * time.Second)
	}

	// The coordinator's answer goes into ssh's command line: accept only a
	// mesh peer's address and a plain host name.
	st, err := call(socket, daemon.Request{Cmd: "status"})
	if err != nil {
		return err
	}
	if err := checkSSHTarget(resp, st.Peers); err != nil {
		return err
	}

	dir, err := os.MkdirTemp("", "subspace-ssh-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	keyFile := filepath.Join(dir, "id")
	pemKey, err := sshcert.MarshalPrivateKey(priv, "subspace-ephemeral")
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyFile, pemKey, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(keyFile+"-cert.pub", []byte(resp.Certificate+"\n"), 0o600); err != nil {
		return err
	}
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(resp.KnownHosts+"\n"), 0o600); err != nil {
		return err
	}
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		return errors.New("ssh not found (subspace uses the system OpenSSH client)")
	}
	argv := sshArgv(keyFile, kh, login, resp, inv)
	// Run ssh as a child (not exec) so the temporary key is removed after.
	cmd := exec.Command(sshPath, argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		os.RemoveAll(dir)
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
			os.Exit(ws.ExitStatus())
		}
		os.Exit(1)
	}
	return err
}

// checkSSHTarget checks the coordinator-supplied parts of the ssh command
// line: the address must be an IP literal that is the mesh address of a
// peer in the current map (so it can't be an option, a host name, or a
// host outside the mesh), and the FQDN a plain DNS name.
func checkSSHTarget(resp *api.SSHCertResponse, peers []daemon.PeerInfo) error {
	ip, err := netip.ParseAddr(resp.Address)
	if err != nil || ip.Zone() != "" || ip.String() != resp.Address {
		return fmt.Errorf("coordinator returned a bad target address %q", resp.Address)
	}
	if !sshd.ValidFQDN(resp.FQDN) {
		return fmt.Errorf("coordinator returned a bad target name %q", resp.FQDN)
	}
	for _, p := range peers {
		if p.MeshIP == resp.Address {
			return nil
		}
	}
	return fmt.Errorf("target address %s is not a mesh peer of this node (try again once the network map has the target)", resp.Address)
}

// Client keepalive: a probe every 20 s, and the session is given up after
// 30 minutes without an answer (a sleeping laptop resumes inside that).
const (
	sshAliveInterval = 20
	sshAliveCount    = 90
)

// sshArgv builds the ssh command line. The destination comes after "--",
// so nothing the coordinator returns can be read as an option.
func sshArgv(keyFile, kh, login string, resp *api.SSHCertResponse, inv sshInvocation) []string {
	argv := []string{"ssh",
		"-i", keyFile, "-o", "CertificateFile=" + keyFile + "-cert.pub", "-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile=" + kh, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=" + resp.FQDN,
		"-o", "UpdateHostKeys=no", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
		"-l", login}
	if resp.Port != 0 {
		argv = append(argv, "-p", fmt.Sprint(resp.Port)) // the target's built-in mesh sshd
	}
	argv = append(argv, inv.sshOpts...)
	// Keepalives keep the WireGuard session and any NAT or firewall state
	// on the path warm while the session sits idle (a backgrounded terminal),
	// and give a path that broke time to recover: ssh gives up only after
	// sshAliveCount unanswered probes. ssh takes the first value it sees, so
	// these come after the caller's options and the caller's -o wins.
	argv = append(argv, "-o", fmt.Sprintf("ServerAliveInterval=%d", sshAliveInterval),
		"-o", fmt.Sprintf("ServerAliveCountMax=%d", sshAliveCount))
	argv = append(argv, "--", resp.Address)
	return append(argv, inv.command...)
}

const sshdDropIn = sshd.SystemDropIn

// cmdSSHSetupHost gets a host certificate for this machine's sshd and makes
// sshd trust only this tranche's user CA for certificate logins, and only
// certificates issued for this host (principal <login>@<fqdn>). Hosts set up
// by a version before v0.3.0 expect plain-login certificates, which the
// coordinator no longer issues: re-run this there.
func cmdSSHSetupHost(args []string) error {
	fs := flag.NewFlagSet("ssh setup-host", flag.ExitOnError)
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	hostKey := fs.String("host-key", "/etc/ssh/ssh_host_ed25519_key", "sshd host key (Ed25519)")
	meshOnly := fs.Bool("mesh-only", false, "also make sshd listen only on the mesh address (spec §7 hardening)")
	fs.Parse(args)
	if os.Geteuid() != 0 {
		return errors.New("needs root (sudo subspace ssh setup-host)")
	}
	pub, err := os.ReadFile(*hostKey + ".pub")
	if err != nil {
		return fmt.Errorf("read host key: %w (generate one with ssh-keygen -A)", err)
	}
	r, err := daemon.Call(*socket, daemon.Request{Cmd: "sshhost", Key: strings.TrimSpace(string(pub))})
	if err != nil {
		return err
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	certFile := *hostKey + "-cert.pub"
	if err := os.WriteFile(certFile, []byte(r.SSHHost.Certificate+"\n"), 0o644); err != nil {
		return err
	}
	caFile := "/etc/ssh/subspace_user_ca.pub"
	if err := os.WriteFile(caFile, []byte(r.SSHHost.UserCA+"\n"), 0o644); err != nil {
		return err
	}
	// Target binding: accept only certificates issued for this host
	// (principal <login>@<fqdn>), and no principals file beside it.
	fqdn := r.SSHHost.FQDN
	if !sshd.ValidFQDN(fqdn) {
		return fmt.Errorf("coordinator returned a bad host name %q", fqdn)
	}
	want := sshd.SystemDirectives(certFile, caFile, fqdn)
	conf := "# Managed by subspace (subspace ssh setup-host)\n" + strings.Join(want, "\n") + "\n"
	if *meshOnly {
		st, err := call(*socket, daemon.Request{Cmd: "status"})
		if err != nil || st.MeshIP == "" {
			return errors.New("--mesh-only needs the tunnel up")
		}
		conf += "ListenAddress " + st.MeshIP + "\n"
	}
	if err := os.MkdirAll(filepath.Dir(sshdDropIn), 0o755); err != nil {
		return err
	}
	// On a failure below the drop-in goes back to what it was.
	before, hadBefore := os.ReadFile(sshdDropIn)
	undo := func() {
		if hadBefore == nil {
			os.WriteFile(sshdDropIn, before, 0o644)
		} else {
			os.Remove(sshdDropIn)
		}
	}
	if err := os.WriteFile(sshdDropIn, []byte(conf), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("sshd", "-t").CombinedOutput(); err != nil {
		undo()
		return fmt.Errorf("sshd -t rejected the config (put the old one back): %s", out)
	}
	// sshd takes the first value it reads for each setting, so a file read
	// before the drop-in can override it: check what is in effect.
	if out, err := exec.Command("sshd", "-T").Output(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not check the effective sshd configuration (sshd -T: %v)\n", err)
	} else if miss := sshd.MissingDirectives(string(out), want); len(miss) > 0 {
		undo()
		return fmt.Errorf("another sshd configuration file overrides these settings (put the old drop-in back); remove them there and re-run:\n  %s", strings.Join(miss, "\n  "))
	}
	for _, unit := range []string{"sshd", "ssh"} {
		if exec.Command("systemctl", "reload", unit).Run() == nil {
			break
		}
	}
	fmt.Printf("sshd now presents a host certificate (valid until %s) and trusts this tranche's user CA.\nRe-run before then to renew.\n", r.SSHHost.ValidBefore.Local().Format(time.DateOnly))
	return nil
}

// cmdSSHServer turns the built-in mesh sshd on or off, or shows it.
func cmdSSHServer(args []string) error {
	sock, op := daemon.DefaultSocket, ""
	for i := 0; i < len(args); i++ { // --socket may come before or after on|off
		switch a := args[i]; {
		case (a == "-socket" || a == "--socket") && i+1 < len(args):
			sock, i = args[i+1], i+1
		case op == "" && !strings.HasPrefix(a, "-"):
			op = a
		default:
			return errors.New("usage: subspace ssh server on|off|status [--socket PATH]")
		}
	}
	socket := &sock
	st, err := call(*socket, daemon.Request{Cmd: "sshserver", Name: op})
	if err != nil {
		return err
	}
	// The daemon applies the change within a moment; show the settled state.
	settled := func() bool {
		switch op {
		case "on":
			return !st.Running || st.SSHServer.State == "running" || st.SSHServer.Error != ""
		case "off":
			return st.SSHServer.Port == 0
		}
		return true
	}
	if !settled() {
		for i := 0; i < 40 && !settled(); i++ {
			time.Sleep(250 * time.Millisecond)
			if st, err = call(*socket, daemon.Request{Cmd: "status"}); err != nil {
				return err
			}
		}
	}
	fmt.Println(sshServerLine(st.SSHServer))
	return nil
}

// sshInvocation is a parsed `subspace ssh` command line.
type sshInvocation struct {
	socket  string
	login   string // "" means the local username
	target  string
	sshOpts []string // passed to ssh before the address
	command []string // the remote command
}

// sshValueOpts are ssh's options that take a value (ssh(1)).
const sshValueOpts = "BbcDEeFIiJLlmOoPpQRSWw"

// parseSSHArgs parses
//
//	subspace ssh [options] [user@]node [options] [--] [command...]
//
// The login comes from user@node, -l USER (-lUSER) or --user USER
// (--user=USER), before or after the node; the certificate is issued for
// it. Other ssh options pass through; --socket is ours.
func parseSSHArgs(args []string) (sshInvocation, error) {
	inv := sshInvocation{socket: daemon.DefaultSocket}
	setLogin := func(u string) error {
		if u == "" {
			return errors.New("empty user name")
		}
		if inv.login != "" && inv.login != u {
			return fmt.Errorf("two different users given (%s and %s)", inv.login, u)
		}
		inv.login = u
		return nil
	}
	usage := errors.New("usage: subspace ssh [-l user] [user@]node [ssh options] [--] [command...]")
	i := 0
	for i < len(args) {
		a := args[i]
		next := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", a)
			}
			i++
			return args[i], nil
		}
		switch {
		case a == "--":
			i++
			if inv.target == "" {
				if i >= len(args) {
					return inv, usage
				}
				inv.target = args[i]
				i++
			}
			inv.command = args[i:]
			i = len(args)
			continue
		case a == "--socket" || a == "-socket":
			v, err := next()
			if err != nil {
				return inv, err
			}
			inv.socket = v
		case a == "--user" || a == "-l":
			v, err := next()
			if err != nil {
				return inv, err
			}
			if err := setLogin(v); err != nil {
				return inv, err
			}
		case strings.HasPrefix(a, "--user="):
			if err := setLogin(strings.TrimPrefix(a, "--user=")); err != nil {
				return inv, err
			}
		case strings.HasPrefix(a, "-l") && len(a) > 2:
			if err := setLogin(a[2:]); err != nil {
				return inv, err
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			inv.sshOpts = append(inv.sshOpts, a)
			if len(a) == 2 && strings.ContainsRune(sshValueOpts, rune(a[1])) {
				v, err := next()
				if err != nil {
					return inv, err
				}
				inv.sshOpts = append(inv.sshOpts, v)
			}
		case inv.target == "":
			inv.target = a
		default: // first non-option after the node: the remote command
			inv.command = args[i:]
			i = len(args)
			continue
		}
		i++
	}
	if inv.target == "" {
		return inv, usage
	}
	if u, h, ok := strings.Cut(inv.target, "@"); ok {
		if err := setLogin(u); err != nil {
			return inv, err
		}
		inv.target = h
	}
	if inv.target == "" {
		return inv, usage
	}
	return inv, nil
}
