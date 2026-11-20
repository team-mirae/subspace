// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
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
	socket := daemon.DefaultSocket
	var rest []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--socket" && i+1 < len(args) {
			socket, i = args[i+1], i+1
			continue
		}
		rest = append(rest, args[i])
	}
	if len(rest) == 0 {
		return errors.New("usage: subspace ssh [user@]node [ssh arguments...]")
	}
	target, sshArgs := rest[0], rest[1:]
	login := ""
	if u, h, ok := strings.Cut(target, "@"); ok {
		login, target = u, h
	}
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
	argv := []string{"ssh",
		"-i", keyFile, "-o", "CertificateFile=" + keyFile + "-cert.pub", "-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile=" + kh, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=" + resp.FQDN,
		"-o", "UpdateHostKeys=no", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
		"-l", login}
	if resp.Port != 0 {
		argv = append(argv, "-p", fmt.Sprint(resp.Port)) // the target's built-in mesh sshd
	}
	// Leading "-" arguments are ssh options; the rest is the remote command.
	i := 0
	for i < len(sshArgs) && strings.HasPrefix(sshArgs[i], "-") && sshArgs[i] != "--" {
		argv = append(argv, sshArgs[i])
		if len(sshArgs[i]) == 2 && strings.ContainsAny(sshArgs[i][1:], "oLRDJpFiEcmlbBeIQSWw") && i+1 < len(sshArgs) {
			i++
			argv = append(argv, sshArgs[i])
		}
		i++
	}
	if i < len(sshArgs) && sshArgs[i] == "--" {
		i++
	}
	argv = append(argv, resp.Address)
	argv = append(argv, sshArgs[i:]...)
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

const sshdDropIn = "/etc/ssh/sshd_config.d/50-subspace.conf"

// cmdSSHSetupHost gets a host certificate for this machine's sshd and makes
// sshd trust only this tranche's user CA for certificate logins.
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
	conf := fmt.Sprintf("# Managed by subspace (subspace ssh setup-host)\nHostCertificate %s\nTrustedUserCAKeys %s\n", certFile, caFile)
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
	if err := os.WriteFile(sshdDropIn, []byte(conf), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("sshd", "-t").CombinedOutput(); err != nil {
		os.Remove(sshdDropIn)
		return fmt.Errorf("sshd -t rejected the config (removed it): %s", out)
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
