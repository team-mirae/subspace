// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"slices"
	"strings"
	"testing"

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
	got := loginUsers(passwd, "alice")
	if want := []string{"root", "alice", "ec2-user"}; !slices.Equal(got, want) {
		t.Fatalf("login users %q, want %q", got, want)
	}
	if got := loginUsers("", ""); !slices.Equal(got, []string{"root"}) {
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

	who, miss, err := overriddenDirectives(config("", ""), want, users, "n.core.mesh.test", "10.96.0.5")
	if err != nil || who != "" || len(miss) != 0 {
		t.Fatalf("nothing overridden, yet: %q %q %v", who, miss, err)
	}
	if len(asked) != 4 || asked[0] != "-T" || asked[3] != "-T -C user=alice,host=n.core.mesh.test,addr=10.96.0.5,laddr=10.96.0.5,lport=22" {
		t.Fatalf("sshd was asked: %q", asked)
	}

	who, miss, err = overriddenDirectives(config("alice", ""), want, users, "n.core.mesh.test", "10.96.0.5")
	if err != nil || who != "alice" || len(miss) != 1 || miss[0] != "AuthorizedPrincipalsFile none" {
		t.Fatalf("Match User alice: %q %q %v", who, miss, err)
	}
	who, miss, err = overriddenDirectives(config("", "10.96.0.5"), want, users, "n.core.mesh.test", "10.96.0.5")
	if err != nil || who != "root" || len(miss) != 1 || miss[0] != "TrustedUserCAKeys /etc/ssh/ca.pub" {
		t.Fatalf("Match Address on the mesh: %q %q %v", who, miss, err)
	}

	// Overridden for everyone (another file read first): no user to name.
	everyone := func(...string) (string, error) {
		return strings.Replace(global, "authorizedprincipalsfile none", "authorizedprincipalsfile .ssh/authorized_principals", 1), nil
	}
	if who, miss, err := overriddenDirectives(everyone, want, users, "n.core.mesh.test", "10.96.0.5"); err != nil || who != "" || len(miss) != 1 {
		t.Fatalf("overridden for all: %q %q %v", who, miss, err)
	}
	// The tunnel down: Match blocks are still evaluated, from loopback.
	asked = nil
	overriddenDirectives(config("", ""), want, []string{"root"}, "n.core.mesh.test", "")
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
	if _, _, err := overriddenDirectives(broken, want, users, "n.core.mesh.test", "10.96.0.5"); err == nil {
		t.Fatal("a failed sshd -T -C passed as a clean configuration")
	}
}
