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
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/oshook"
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
	shown := "" // the approval whose URL was printed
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
		switch {
		case shown == "":
			fmt.Fprintf(os.Stderr, "%s requires a security-key touch (one also covers your own further logins as this user to this node for 10 minutes). Approve it here:\n\n  %s\n\nWaiting...\n", clean(target), clean(resp.ApproveURL))
		case resp.Approval != shown:
			// The request shown above is gone (it expired, or the daemon or
			// the control server restarted): its page can no longer approve
			// anything, and waiting on it would only time out.
			fmt.Fprintf(os.Stderr, "That request is no longer open. Approve this one instead:\n\n  %s\n\nWaiting...\n", clean(resp.ApproveURL))
		}
		shown = resp.Approval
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

	// From here on a signal that would end this process goes to ssh instead
	// (runPassing), and the key below is removed when ssh ends.
	sig := make(chan os.Signal, 4)
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT} {
		if !signal.Ignored(s) { // nohup: stays ignored, for ssh too
			signal.Notify(sig, s)
		}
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
	err = runPassing(cmd, sig)
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		os.RemoveAll(dir)
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
			if ws.Signaled() {
				endBy(ws.Signal())
			}
			os.Exit(ws.ExitStatus())
		}
		os.Exit(1)
	}
	return err
}

// endBy ends this process the way ssh ended, by the signal s, so that the
// caller sees it too: a shell stops a loop at Ctrl-C only if the command it
// ran died of it. Of other signals than these three (SIGQUIT would have the
// Go runtime print its goroutines) it gets the status that a shell gives them.
func endBy(s syscall.Signal) {
	switch s {
	case syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP:
		signal.Reset(s)
		if syscall.Kill(os.Getpid(), s) == nil {
			time.Sleep(time.Second) // it may reach another thread, a moment later
		}
	}
	os.Exit(128 + int(s))
}

// runPassing runs cmd and passes it the signals that arrive on sig. This
// process catches them, so it is still there to clean up when cmd has ended
// by one: a closed terminal, a Ctrl-C while ssh connects, a kill.
func runPassing(cmd *exec.Cmd, sig <-chan os.Signal) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case s := <-sig:
				cmd.Process.Signal(s)
			case <-done:
				return
			}
		}
	}()
	return cmd.Wait()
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
//
// The target is known by the tranche's host CA in the known_hosts file kh and
// by nothing else: no other known_hosts file, no KnownHostsCommand (OpenSSH
// 8.5 and later, which every supported platform has) and no host key
// fingerprints from DNS, whatever ssh_config names.
//
// AddKeysToAgent=no: the key is for this login and is deleted with it. An
// ssh_config with AddKeysToAgent yes (often under Host *) would leave a copy
// of each one in the user's agent, which then offers them all to every
// server the user logs in to.
func sshArgv(keyFile, kh, login string, resp *api.SSHCertResponse, inv sshInvocation) []string {
	argv := []string{"ssh",
		"-i", keyFile, "-o", "CertificateFile=" + keyFile + "-cert.pub", "-o", "IdentitiesOnly=yes",
		"-o", "AddKeysToAgent=no",
		"-o", "UserKnownHostsFile=" + kh, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "KnownHostsCommand=none", "-o", "VerifyHostKeyDNS=no",
		"-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=" + resp.FQDN,
		"-o", "UpdateHostKeys=no", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
		"-l", login}
	if resp.Port != 0 {
		argv = append(argv, "-p", fmt.Sprint(resp.Port)) // the target's built-in mesh sshd
	}
	argv = append(argv, inv.sshOpts...)
	for _, d := range sshSafeDefaults {
		if !inv.given[d.keyword] {
			argv = append(argv, "-o", d.option)
		}
	}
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
	if err := sshd.CheckHostAnswer(strings.TrimSpace(string(pub)), r.SSHHost.Certificate, r.SSHHost.UserCA); err != nil {
		return fmt.Errorf("%w; nothing was written", err)
	}
	certFile := *hostKey + "-cert.pub"
	if err := os.WriteFile(certFile, []byte(r.SSHHost.Certificate+"\n"), 0o644); err != nil {
		return err
	}
	caFile := sshd.SystemCAFile
	if err := os.WriteFile(caFile, []byte(r.SSHHost.UserCA+"\n"), 0o644); err != nil {
		return err
	}
	// Target binding: accept only certificates issued for this host
	// (principal <login>@<fqdn>), and no principals file beside it.
	fqdn := r.SSHHost.FQDN
	if !sshd.ValidFQDN(fqdn) {
		return fmt.Errorf("coordinator returned a bad host name %q", fqdn)
	}
	// The daemon keeps this drop-in bound to the node's current name and
	// tranche CA (sshd.SystemSync), so it is written in the form that
	// reads back: sshd.SystemDropInContent.
	want := sshd.SystemDirectives(certFile, caFile, fqdn)
	st, serr := call(*socket, daemon.Request{Cmd: "status"})
	listen := ""
	if *meshOnly {
		if serr != nil || st.MeshIP == "" {
			return errors.New("--mesh-only needs the tunnel up")
		}
		listen = st.MeshIP
	}
	conf := sshd.SystemDropInContent(certFile, caFile, fqdn, listen)
	// The system's sshd, by its path: this runs as root, and PATH may be
	// the calling user's.
	sshdBin, err := sshd.Find()
	if err != nil {
		return err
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
	if out, err := exec.Command(sshdBin, "-t").CombinedOutput(); err != nil {
		undo()
		return fmt.Errorf("sshd -t rejected the config (put the old one back): %s", out)
	}
	// sshd takes the first value it reads for each setting, so a file read
	// before the drop-in can override it, and a Match block can override
	// it for some logins: check what is in effect, for a mesh login as
	// each user who can log in.
	passwd, _ := os.ReadFile("/etc/passwd")
	users, unchecked := loginUsers(string(passwd), os.Getenv("SUDO_USER"))
	effective := func(args ...string) (string, error) {
		out, err := exec.Command(sshdBin, args...).Output()
		return string(out), err
	}
	who, miss, err := overriddenDirectives(effective, want, users, fqdn, st.MeshIP, matchAddrs(st.Peers))
	nsswitch, _ := os.ReadFile("/etc/nsswitch.conf")
	if src := otherPasswdSources(string(nsswitch)); len(src) > 0 {
		fmt.Fprintf(os.Stderr, "warning: accounts also come from %s; only those in /etc/passwd were checked for sshd Match blocks that override these settings\n", strings.Join(src, ", "))
	}
	if len(unchecked) > 0 {
		fmt.Fprintf(os.Stderr, "warning: %d accounts were not checked for sshd Match blocks that override these settings: %s\n", len(unchecked), clean(strings.Join(unchecked, ", ")))
	}
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "warning: could not check the effective sshd configuration (%s)\n", clean(err.Error()))
	case len(miss) > 0 && who == "":
		undo()
		return fmt.Errorf("another sshd configuration file overrides these settings (put the old drop-in back); remove them there and re-run:\n  %s", strings.Join(miss, "\n  "))
	case len(miss) > 0:
		undo()
		return fmt.Errorf("a Match block in the sshd configuration overrides these settings for logins as %s (put the old drop-in back); remove them there and re-run:\n  %s", who, strings.Join(miss, "\n  "))
	}
	for _, unit := range []string{"sshd", "ssh"} {
		if exec.Command(oshook.SystemTool("systemctl"), "reload", unit).Run() == nil {
			break
		}
	}
	fmt.Printf("sshd now presents a host certificate (valid until %s) and trusts this tranche's user CA.\nRe-run before then to renew.\n", r.SSHHost.ValidBefore.Local().Format(time.DateOnly))
	if *meshOnly {
		for _, gap := range meshOnlyGaps(effective, st.MeshIP, sshSocketListener()) {
			fmt.Fprintf(os.Stderr, "warning: %s\n", gap)
		}
	}
	return nil
}

// meshOnlyGaps says where sshd stays reachable other than on mesh after
// --mesh-only, which only adds a ListenAddress: other ListenAddress lines
// in effect, and listener, a socket that listens for sshd on addresses of
// its own (sshSocketListener).
func meshOnlyGaps(effective func(args ...string) (string, error), mesh, listener string) []string {
	var gaps []string
	if out, err := effective("-T"); err != nil {
		gaps = append(gaps, fmt.Sprintf("could not check where sshd listens (%s); --mesh-only may not have taken effect", clean(err.Error())))
	} else if other := sshd.ListensElsewhere(out, mesh); len(other) > 0 {
		gaps = append(gaps, fmt.Sprintf("sshd still listens on %s besides the mesh address %s: --mesh-only adds a ListenAddress and another sshd configuration file has its own, which stays in effect. Remove it there and re-run.",
			clean(strings.Join(other, ", ")), mesh))
	}
	if listener != "" {
		gaps = append(gaps, listener)
	}
	return gaps
}

// maxCheckedUsers bounds the users setup-host checks for Match blocks
// (each is one run of sshd -T -C per address).
const maxCheckedUsers = 128

// loginUsers lists the users a Match block could single out: root, the
// user who called sudo, and the accounts in passwd (the contents of
// /etc/passwd) that have a login shell, at most maxCheckedUsers. Only names
// that are safe in a connection specification can be checked; unchecked
// lists the login accounts left out, for either reason.
func loginUsers(passwd, sudoUser string) (users, unchecked []string) {
	users = []string{"root"}
	add := func(name string) {
		if name == "" || slices.Contains(users, name) || slices.Contains(unchecked, name) {
			return
		}
		safe := len(name) <= 64
		for _, r := range name {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
				safe = false
			}
		}
		if safe && len(users) < maxCheckedUsers {
			users = append(users, name)
		} else {
			unchecked = append(unchecked, name)
		}
	}
	add(sudoUser)
	for _, l := range strings.Split(passwd, "\n") {
		f := strings.Split(l, ":")
		if len(f) < 7 || strings.HasPrefix(l, "#") {
			continue
		}
		switch filepath.Base(f[6]) {
		case "nologin", "false", "sync", "shutdown", "halt", "":
			continue
		}
		add(f[0])
	}
	return users, unchecked
}

// otherPasswdSources returns the sources of accounts that nsswitch (the
// contents of /etc/nsswitch.conf) names besides local files (sss, ldap,
// winbind and the like): their users aren't in /etc/passwd, so loginUsers
// doesn't list them.
func otherPasswdSources(nsswitch string) []string {
	var out []string
	for _, l := range strings.Split(nsswitch, "\n") {
		l, _, _ = strings.Cut(l, "#")
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		if !ok || strings.TrimSpace(k) != "passwd" {
			continue
		}
		for _, s := range strings.Fields(v) {
			if strings.HasPrefix(s, "[") {
				continue // an action such as [NOTFOUND=return]
			}
			switch s {
			case "files", "compat", "systemd", "altfiles", "cache", "nis_compat":
			default:
				if !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// matchAddrs returns the source addresses to check Match Address blocks
// with: a mesh login comes from a peer, so one peer address per tranche
// (at most four).
func matchAddrs(peers []daemon.PeerInfo) []string {
	var addrs, tranches []string
	for _, p := range peers {
		if len(addrs) == 4 {
			break
		}
		if ip, err := netip.ParseAddr(p.MeshIP); err != nil || ip.Zone() != "" || slices.Contains(tranches, p.Tranche) {
			continue
		}
		tranches = append(tranches, p.Tranche)
		addrs = append(addrs, p.MeshIP)
	}
	return addrs
}

// overriddenDirectives returns the lines of want that are not in effect in
// the sshd configuration, and for whom: who is "" if they are missing for
// every login (another file sets them first), else the first user (and
// source address) for whom a Match block changes them. `sshd -T` alone
// prints the configuration outside every Match block, so a block such as
//
//	Match User alice
//	    AuthorizedPrincipalsFile /etc/ssh/principals/%u
//
// went unnoticed, and alice's plain-login certificates were accepted again
// (finding #31's hole, per user). With -C sshd applies the Match blocks
// that fit a connection: here a login as each user, to this node's mesh
// address (local), from each of addrs (peers' mesh addresses; local
// itself when there are none). effective runs sshd with the given
// arguments. An error means the configuration could not be checked at all.
func overriddenDirectives(effective func(args ...string) (string, error), want, users []string, fqdn, local string, addrs []string) (who string, miss []string, err error) {
	out, err := effective("-T")
	if err != nil {
		return "", nil, fmt.Errorf("sshd -T: %w", err)
	}
	if miss := sshd.MissingDirectives(out, want); len(miss) > 0 {
		return "", miss, nil
	}
	if local == "" {
		local = "127.0.0.1" // tunnel down: still evaluates User, Group and Host blocks
	}
	if len(addrs) == 0 {
		addrs = []string{local}
	}
	for _, u := range users {
		for _, a := range addrs {
			spec := "user=" + u + ",host=" + fqdn + ",addr=" + a + ",laddr=" + local + ",lport=22"
			out, err := effective("-T", "-C", spec)
			if err != nil {
				return "", nil, fmt.Errorf("sshd -T -C %s: %w", spec, err)
			}
			if miss := sshd.MissingDirectives(out, want); len(miss) > 0 {
				if len(addrs) > 1 || a != local {
					return u + " from " + a, miss, nil
				}
				return u, miss, nil
			}
		}
	}
	return "", nil, nil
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
			return errors.New("usage: subspace ssh server on|off|unguarded|status [--socket PATH]")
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
		case "on", "unguarded":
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
	// given holds what the caller's options set of sshSafeDefaults, by
	// lower-case ssh_config keyword.
	given map[string]bool
}

// sshFlagKeywords maps the ssh flags that set one of sshSafeDefaults'
// keywords to that keyword.
var sshFlagKeywords = map[byte][]string{
	'A': {"forwardagent"}, 'a': {"forwardagent"},
	'X': {"forwardx11"}, 'x': {"forwardx11"}, 'Y': {"forwardx11", "forwardx11trusted"},
	'L': {"clearallforwardings"}, 'R': {"clearallforwardings"}, 'D': {"clearallforwardings"},
	'K': {"gssapidelegatecredentials"}, 'k': {"gssapidelegatecredentials"},
	'w': {"tunnel"},
	'S': {"controlpath"}, 'M': {"controlpath"},
}

// sshOptionKeywords maps the ssh_config keywords a -o may give to the
// keyword of sshSafeDefaults they decide.
var sshOptionKeywords = map[string]string{
	"forwardagent": "forwardagent", "forwardx11": "forwardx11", "forwardx11trusted": "forwardx11trusted",
	"clearallforwardings": "clearallforwardings", "localforward": "clearallforwardings",
	"remoteforward": "clearallforwardings", "dynamicforward": "clearallforwardings",
	"gssapidelegatecredentials": "gssapidelegatecredentials", "tunnel": "tunnel", "tunneldevice": "tunnel",
	"controlpath": "controlpath", "controlmaster": "controlpath", "controlpersist": "controlpath",
}

// note records what the ssh option opt (with its value v) decides of
// sshSafeDefaults.
func (inv *sshInvocation) note(opt byte, v string) {
	if inv.given == nil {
		inv.given = map[string]bool{}
	}
	for _, k := range sshFlagKeywords[opt] {
		inv.given[k] = true
	}
	if opt == 'o' {
		name := strings.TrimSpace(v)
		if i := strings.IndexAny(name, "= \t"); i >= 0 {
			name = name[:i]
		}
		if k, ok := sshOptionKeywords[strings.ToLower(name)]; ok {
			inv.given[k] = true
		}
	}
}

// sshSafeDefaults are set unless the command line itself sets them. The
// target may be a host that turns whatever it is handed against the user,
// and a ForwardAgent or ForwardX11 in the user's ssh_config (often under
// Host *) would hand it the user's agent or display. They come after the
// caller's options: ssh keeps the first value it reads, and reads the
// command line before any config file.
var sshSafeDefaults = []struct{ keyword, option string }{
	{"forwardagent", "ForwardAgent=no"},
	{"forwardx11", "ForwardX11=no"},
	{"forwardx11trusted", "ForwardX11Trusted=no"},
	{"clearallforwardings", "ClearAllForwardings=yes"},
	{"gssapidelegatecredentials", "GSSAPIDelegateCredentials=no"},
	{"tunnel", "Tunnel=no"},
	{"controlpath", "ControlPath=none"},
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
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 1:
			// A bundle of short options, as getopt reads it: flags, then
			// at most one option that takes a value, which is the rest of
			// the word or else the next word (-vp 2222, -vp2222).
			j := 1
			for j < len(a) && !strings.ContainsRune(sshValueOpts, rune(a[j])) {
				inv.note(a[j], "")
				j++
			}
			if j == len(a) {
				inv.sshOpts = append(inv.sshOpts, a)
				break
			}
			opt, v := a[j], a[j+1:]
			attached := v != ""
			if !attached {
				var err error
				if v, err = next(); err != nil {
					return inv, err
				}
			}
			if opt == 'l' {
				if j > 1 {
					inv.sshOpts = append(inv.sshOpts, a[:j])
				}
				if err := setLogin(v); err != nil {
					return inv, err
				}
				break
			}
			inv.note(opt, v)
			if attached {
				inv.sshOpts = append(inv.sshOpts, a)
			} else {
				inv.sshOpts = append(inv.sshOpts, a, v)
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			inv.sshOpts = append(inv.sshOpts, a)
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
