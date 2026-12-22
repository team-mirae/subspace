// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/core/api"
)

// The coordinator-supplied address goes after "--", and must be the mesh
// address of a peer.
func TestSSHArgv(t *testing.T) {
	resp := &api.SSHCertResponse{Address: "10.96.1.2", FQDN: "n.cloud.mesh.test", Port: 41822}
	inv := sshInvocation{sshOpts: []string{"-o", "BatchMode=yes"}, command: []string{"uptime", "-p"}}
	argv := sshArgv("/tmp/k/id", "/tmp/k/kh", "root", resp, inv)
	i := slices.Index(argv, "--")
	if i < 0 || argv[i+1] != "10.96.1.2" || !slices.Equal(argv[i+2:], []string{"uptime", "-p"}) {
		t.Fatalf("argv %q", argv)
	}
	if j := slices.Index(argv, "BatchMode=yes"); j < 0 || j > i {
		t.Fatalf("ssh options after the destination: %q", argv)
	}

	peers := []daemon.PeerInfo{{Name: "n", MeshIP: "10.96.1.2"}, {Name: "m", MeshIP: "10.96.1.3"}}
	if err := checkSSHTarget(resp, peers); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []api.SSHCertResponse{
		{Address: "-oProxyCommand=sh -c id", FQDN: "n.cloud.mesh.test"},
		{Address: "evil.example", FQDN: "n.cloud.mesh.test"},
		{Address: "10.96.1.9", FQDN: "n.cloud.mesh.test"}, // not a peer
		{Address: "1.1.1.1", FQDN: "n.cloud.mesh.test"},
		{Address: "fe80::1%eth0", FQDN: "n.cloud.mesh.test"},
		{Address: "010.096.001.002", FQDN: "n.cloud.mesh.test"},
		{Address: "", FQDN: "n.cloud.mesh.test"},
		{Address: "10.96.1.2", FQDN: "n x"},
		{Address: "10.96.1.2", FQDN: ""},
	} {
		if err := checkSSHTarget(&bad, peers); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// The keepalives come after the caller's options, so a caller's -o wins.
func TestSSHArgvKeepalive(t *testing.T) {
	resp := &api.SSHCertResponse{Address: "10.96.1.2", FQDN: "n.cloud.mesh.test"}
	inv := sshInvocation{sshOpts: []string{"-o", "ServerAliveInterval=5"}}
	argv := sshArgv("/tmp/k/id", "/tmp/k/kh", "root", resp, inv)
	mine, ours := slices.Index(argv, "ServerAliveInterval=5"), slices.Index(argv, "ServerAliveInterval=20")
	if mine < 0 || ours < 0 || mine > ours || ours > slices.Index(argv, "--") {
		t.Fatalf("argv %q", argv)
	}
}

// optionValue is the value ssh uses for the option name in argv: the first
// one given before the destination.
func optionValue(argv []string, name string) string {
	for i, a := range argv {
		if a == "--" {
			break
		}
		if k, v, ok := strings.Cut(a, "="); ok && i > 0 && argv[i-1] == "-o" && strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

// The tranche's host CA is the only thing that vouches for the target: every
// other source of host keys ssh_config can name is off, and the caller's
// options don't bring one back.
func TestSSHArgvHostKeySources(t *testing.T) {
	resp := &api.SSHCertResponse{Address: "10.96.1.2", FQDN: "n.cloud.mesh.test"}
	want := map[string]string{"UserKnownHostsFile": "/tmp/k/kh", "GlobalKnownHostsFile": "/dev/null", "KnownHostsCommand": "none",
		"VerifyHostKeyDNS": "no", "StrictHostKeyChecking": "yes", "HostKeyAlias": "n.cloud.mesh.test", "UpdateHostKeys": "no"}
	var other []string
	for k := range want {
		other = append(other, "-o", k+"=other")
	}
	for _, opts := range [][]string{nil, other} {
		argv := sshArgv("/tmp/k/id", "/tmp/k/kh", "root", resp, sshInvocation{sshOpts: opts})
		for k, v := range want {
			if got := optionValue(argv, k); got != v {
				t.Errorf("with %q: %s=%q, want %q", opts, k, got, v)
			}
		}
	}
}

// The key made for one login is never handed to the user's ssh-agent,
// whatever ssh_config or the caller's options say.
func TestSSHArgvKeyStaysOutOfAgent(t *testing.T) {
	resp := &api.SSHCertResponse{Address: "10.96.1.2", FQDN: "n.cloud.mesh.test"}
	for _, opts := range [][]string{nil, {"-o", "AddKeysToAgent=yes"}} {
		argv := sshArgv("/tmp/k/id", "/tmp/k/kh", "root", resp, sshInvocation{sshOpts: opts})
		if v := optionValue(argv, "AddKeysToAgent"); v != "no" {
			t.Errorf("with %q: AddKeysToAgent=%q: %q", opts, v, argv)
		}
	}
}

// Agent, X11 and port forwarding, credential delegation, tunnels and
// connection sharing are off unless the command line itself asks for them:
// the user's ssh_config doesn't turn them on for a mesh target.
func TestSSHArgvNoForwarding(t *testing.T) {
	resp := &api.SSHCertResponse{Address: "10.96.1.2", FQDN: "n.cloud.mesh.test"}
	argv := func(args string) []string {
		inv, err := parseSSHArgs(strings.Fields(args))
		if err != nil {
			t.Fatal(err)
		}
		return sshArgv("/tmp/k/id", "/tmp/k/kh", "root", resp, inv)
	}
	all := []string{"ForwardAgent=no", "ForwardX11=no", "ForwardX11Trusted=no", "ClearAllForwardings=yes",
		"GSSAPIDelegateCredentials=no", "Tunnel=no", "ControlPath=none"}
	a := argv("n")
	for _, o := range all {
		i := slices.Index(a, o)
		if i < 1 || a[i-1] != "-o" || i > slices.Index(a, "--") {
			t.Errorf("%s missing or misplaced: %q", o, a)
		}
	}
	for args, dropped := range map[string]string{
		"-A n":                            "ForwardAgent=no",
		"-vA n":                           "ForwardAgent=no",
		"-o ForwardAgent=yes n":           "ForwardAgent=no",
		"-oforwardagent yes n":            "ForwardAgent=no",
		"-X n":                            "ForwardX11=no",
		"-L 8080:localhost:80 n":          "ClearAllForwardings=yes",
		"-NL8080:localhost:80 n":          "ClearAllForwardings=yes",
		"-o LocalForward=1:localhost:2 n": "ClearAllForwardings=yes",
		"-D 1080 n":                       "ClearAllForwardings=yes",
		"-S /tmp/ctl n":                   "ControlPath=none",
	} {
		a := argv(args)
		if slices.Contains(a, dropped) {
			t.Errorf("%q: %s still set although the command line decides it: %q", args, dropped, a)
		}
		if n := len(slices.DeleteFunc(slices.Clone(all), func(o string) bool { return !slices.Contains(a, o) })); n != len(all)-1 {
			t.Errorf("%q: %d of the defaults set, want all but one: %q", args, n, a)
		}
	}
	if a := argv("-Y n"); slices.Contains(a, "ForwardX11=no") || slices.Contains(a, "ForwardX11Trusted=no") || !slices.Contains(a, "ForwardAgent=no") {
		t.Errorf("-Y: %q", a)
	}
}
