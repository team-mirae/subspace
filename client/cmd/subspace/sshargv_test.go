// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"slices"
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
