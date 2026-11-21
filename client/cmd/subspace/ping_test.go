// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"testing"

	"github.com/team-mirae/subspace/client/daemon"
)

func TestFindPeer(t *testing.T) {
	peers := []daemon.PeerInfo{
		{Name: "web", FQDN: "web.cloud.mesh.test", MeshIP: "10.96.1.2"},
		{Name: "web", FQDN: "web.home.mesh.test", MeshIP: "10.96.1.3"},
		{Name: "db", FQDN: "db.cloud.mesh.test", MeshIP: "10.96.1.4"},
	}
	for target, want := range map[string]string{
		"db": "10.96.1.4", "DB": "10.96.1.4", "web.home": "10.96.1.3",
		"web.cloud.mesh.test.": "10.96.1.2", "10.96.1.3": "10.96.1.3",
	} {
		p, err := findPeer(peers, target)
		if err != nil || p.MeshIP != want {
			t.Errorf("%s: %v %v", target, p.MeshIP, err)
		}
	}
	for _, bad := range []string{"web", "nope", "10.96.1.9", "we"} {
		if _, err := findPeer(peers, bad); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}
