// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/sshd"
)

func TestLoginUsers(t *testing.T) {
	passwd := `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
ec2-user:x:1000:1000:EC2 Default User:/home/ec2-user:/bin/bash
alice:x:1001:1001::/home/alice:/usr/bin/zsh
svc:x:998:998::/var/lib/svc:/bin/false
# comment:x:1:1::/:/bin/sh
bad name:x:1002:1002::/home/bad:/bin/sh
a,b=c:x:1003:1003::/home/x:/bin/sh
short:x:1004
`
	got, unchecked := loginUsers(passwd, "alice")
	if want := []string{"root", "alice", "ec2-user"}; !slices.Equal(got, want) {
		t.Fatalf("login users %q, want %q", got, want)
	}
	// Names that can't be checked are said, not dropped.
	if want := []string{"bad name", "a,b=c"}; !slices.Equal(unchecked, want) {
		t.Fatalf("unchecked %q, want %q", unchecked, want)
	}
	// Past the cap, the rest are listed as unchecked.
	var many strings.Builder
	for i := range maxCheckedUsers + 5 {
		fmt.Fprintf(&many, "u%d:x:%d:%d::/home/u:/bin/sh\n", i, 2000+i, 2000+i)
	}
	if got, unchecked := loginUsers(many.String(), ""); len(got) != maxCheckedUsers || len(unchecked) != 6 {
		t.Fatalf("%d checked, %d unchecked", len(got), len(unchecked))
	}
}

// Accounts from other sources than local files are named.
func TestOtherPasswdSources(t *testing.T) {
	for conf, want := range map[string][]string{
		"passwd: files systemd\ngroup: files\n":                         nil,
		"passwd:     files sss\nshadow: files sss\n":                    {"sss"},
		"# passwd: ldap\npasswd: compat [NOTFOUND=return] ldap winbind": {"ldap", "winbind"},
		"": nil,
	} {
		if got := otherPasswdSources(conf); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", conf, got, want)
		}
	}
}

// Match Address blocks are checked with peers' addresses, where mesh
// logins come from: one per tranche.
func TestMatchAddrs(t *testing.T) {
	peers := []daemon.PeerInfo{{MeshIP: "10.96.1.2", Tranche: "core"}, {MeshIP: "10.96.1.3", Tranche: "core"},
		{MeshIP: "10.97.0.9", Tranche: "edge"}, {MeshIP: "bogus", Tranche: "x"}}
	if got := matchAddrs(peers); !slices.Equal(got, []string{"10.96.1.2", "10.97.0.9"}) {
		t.Fatalf("addresses %q", got)
	}
	if got, _ := loginUsers("", ""); !slices.Equal(got, []string{"root"}) {
		t.Fatalf("no passwd: %q", got)
	}
}

// setup-host looks at the configuration sshd applies to a mesh login as
// each user, not only at what stands outside every Match block: a block
// that brings back a principals file for one user re-opens plain-login
// certificates for that user.
func TestSetupHostSeesMatchBlocks(t *testing.T) {
	want := sshd.SystemDirectives("/etc/ssh/k-cert.pub", "/etc/ssh/ca.pub", "n.core.mesh.test")
	global := "port 22\nhostcertificate /etc/ssh/k-cert.pub\ntrustedusercakeys /etc/ssh/ca.pub\nauthorizedprincipalsfile none\n"
	for _, l := range sshd.PrincipalsDirectives("n.core.mesh.test") {
		k, v, _ := strings.Cut(l, " ")
		global += strings.ToLower(k) + " " + v + "\n"
	}
	var asked []string
	// As sshd -T [-C spec] prints it: a Match User alice block sets a
	// principals file, a Match Address block (the mesh) another CA.
	config := func(matchUser, matchAddr string) func(args ...string) (string, error) {
		return func(args ...string) (string, error) {
			asked = append(asked, strings.Join(args, " "))
			out := global
			if len(args) == 3 && args[1] == "-C" {
				spec := "," + args[2] + ","
				if matchUser != "" && strings.Contains(spec, ",user="+matchUser+",") {
					out = strings.Replace(out, "authorizedprincipalsfile none", "authorizedprincipalsfile /etc/ssh/principals/%u", 1)
				}
				if matchAddr != "" && strings.Contains(spec, ",addr="+matchAddr+",") {
					out = strings.Replace(out, "trustedusercakeys /etc/ssh/ca.pub", "trustedusercakeys /etc/ssh/other_ca.pub", 1)
				}
			}
			return out, nil
		}
	}
	users := []string{"root", "ec2-user", "alice"}

	who, miss, err := overriddenDirectives(config("", ""), want, users, "n.core.mesh.test", "10.96.0.5", nil)
	if err != nil || who != "" || len(miss) != 0 {
		t.Fatalf("nothing overridden, yet: %q %q %v", who, miss, err)
	}
	if len(asked) != 4 || asked[0] != "-T" || asked[3] != "-T -C user=alice,host=n.core.mesh.test,addr=10.96.0.5,laddr=10.96.0.5,lport=22" {
		t.Fatalf("sshd was asked: %q", asked)
	}

	who, miss, err = overriddenDirectives(config("alice", ""), want, users, "n.core.mesh.test", "10.96.0.5", nil)
	if err != nil || who != "alice" || len(miss) != 1 || miss[0] != "AuthorizedPrincipalsFile none" {
		t.Fatalf("Match User alice: %q %q %v", who, miss, err)
	}
	who, miss, err = overriddenDirectives(config("", "10.96.0.5"), want, users, "n.core.mesh.test", "10.96.0.5", nil)
	if err != nil || who != "root" || len(miss) != 1 || miss[0] != "TrustedUserCAKeys /etc/ssh/ca.pub" {
		t.Fatalf("Match Address on the mesh: %q %q %v", who, miss, err)
	}

	// A Match Address block for the peers' range: seen with a peer's
	// address, which is where a mesh login comes from.
	asked = nil
	who, miss, err = overriddenDirectives(config("", "10.97.0.9"), want, users, "n.core.mesh.test", "10.96.0.5", []string{"10.96.1.2", "10.97.0.9"})
	if err != nil || who != "root from 10.97.0.9" || len(miss) != 1 {
		t.Fatalf("Match Address on a peer: %q %q %v", who, miss, err)
	}
	if !strings.Contains(asked[1], "addr=10.96.1.2,laddr=10.96.0.5,") {
		t.Fatalf("sshd was asked: %q", asked)
	}

	// Overridden for everyone (another file read first): no user to name.
	everyone := func(...string) (string, error) {
		return strings.Replace(global, "authorizedprincipalsfile none", "authorizedprincipalsfile .ssh/authorized_principals", 1), nil
	}
	if who, miss, err := overriddenDirectives(everyone, want, users, "n.core.mesh.test", "10.96.0.5", nil); err != nil || who != "" || len(miss) != 1 {
		t.Fatalf("overridden for all: %q %q %v", who, miss, err)
	}
	// The tunnel down: Match blocks are still evaluated, from loopback.
	asked = nil
	overriddenDirectives(config("", ""), want, []string{"root"}, "n.core.mesh.test", "", nil)
	if len(asked) != 2 || !strings.Contains(asked[1], "addr=127.0.0.1,") {
		t.Fatalf("without a mesh address sshd was asked: %q", asked)
	}
	// sshd can't say: an error, not "nothing overridden".
	broken := func(args ...string) (string, error) {
		if len(args) > 1 {
			return "", errors.New("exit status 255")
		}
		return global, nil
	}
	if _, _, err := overriddenDirectives(broken, want, users, "n.core.mesh.test", "10.96.0.5", nil); err == nil {
		t.Fatal("a failed sshd -T -C passed as a clean configuration")
	}
}

// --mesh-only only adds a ListenAddress. sshd adds up those of every file
// it reads, so one elsewhere (here the main sshd_config's 0.0.0.0) keeps
// sshd on the internet: setup-host says so, as it does for a socket that
// listens for sshd on addresses of its own, instead of assuming the
// hardening took effect.
func TestMeshOnlyGaps(t *testing.T) {
	want := sshd.SystemDirectives("/etc/ssh/ssh_host_ed25519_key-cert.pub", sshd.SystemCAFile, "host.mesh.example")
	sshdT := func(listen ...string) func(args ...string) (string, error) {
		return func(args ...string) (string, error) {
			return strings.Join(want, "\n") + "\n" + strings.Join(listen, "\n") + "\n", nil
		}
	}
	for _, c := range []struct {
		name, mesh string
		listen     []string
		gap        string // "" for none
	}{
		{"mesh only", "100.64.0.5", []string{"listenaddress 100.64.0.5:22"}, ""},
		{"mesh only, IPv6", "fd7a:115c:a1e0::5", []string{"listenaddress [fd7a:115c:a1e0::5]:22"}, ""},
		{"main config's 0.0.0.0", "100.64.0.5", []string{"listenaddress 0.0.0.0:22", "listenaddress 100.64.0.5:22"}, "0.0.0.0:22"},
		{"every IPv6 address", "100.64.0.5", []string{"listenaddress 100.64.0.5:22", "listenaddress [::]:22"}, "[::]:22"},
		{"a public address in an rdomain", "100.64.0.5", []string{"listenaddress 100.64.0.5:22", "listenaddress 192.0.2.7:22 rdomain public"}, "192.0.2.7:22"},
	} {
		gaps := meshOnlyGaps(sshdT(c.listen...), c.mesh, "")
		switch {
		case c.gap == "" && len(gaps) != 0:
			t.Errorf("%s: %q", c.name, gaps)
		case c.gap != "" && (len(gaps) != 1 || !strings.Contains(gaps[0], c.gap)):
			t.Errorf("%s: want a warning naming %s, got %q", c.name, c.gap, gaps)
		}
	}
	if gaps := meshOnlyGaps(sshdT("listenaddress 100.64.0.5:22"), "100.64.0.5", "socket listens elsewhere"); len(gaps) != 1 || gaps[0] != "socket listens elsewhere" {
		t.Errorf("a socket-activated sshd: %q", gaps)
	}
	failing := func(args ...string) (string, error) { return "", errors.New("sshd: not found") }
	if gaps := meshOnlyGaps(failing, "100.64.0.5", ""); len(gaps) != 1 || !strings.Contains(gaps[0], "could not check") {
		t.Errorf("sshd -T failing: %q", gaps)
	}
}
