// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/client/daemon"
)

// A peer this node may not open connections to has no name or tranche in
// the map (v0.5.8): it is listed under its mesh address. A peer nothing is
// being sent to is idle, which is not the same as having no path.
func TestWritePeersReplyOnlyAndIdle(t *testing.T) {
	st := prettyStatus()
	st.Relays, st.NAT = nil, ""
	st.Peers = []daemon.PeerInfo{
		{Name: "10.98.0.7", MeshIP: "10.98.0.7", Path: "none", PathWhy: "idle", Endpoint: "relay"},
		{Name: "db", Tranche: "core", MeshIP: "10.96.0.9", MayOpen: true, Ports: "tcp/*", Path: "none", PathWhy: "no answer on any path"},
		{Name: "web", Tranche: "core", MeshIP: "10.96.0.10", MayOpen: true, Ports: "tcp/*", Path: "none", PathWhy: "idle"},
	}
	got := sgr.ReplaceAllString(render(func(b *bytes.Buffer) { writePeers(b, st, plainLook, prettyNow) }), "")
	for _, want := range []string{
		"○ 10.98.0.7  10.98.0.7   replies only  idle  relay",
		"○ db.core    10.96.0.9   tcp/*         none  -",
		"○ web.core   10.96.0.10  tcp/*         idle  -",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("peers table lacks the row %q:\n%s", want, got)
		}
	}
}

// A mesh range that isn't routed to the tunnel shows in the status.
func TestWriteStatusRouteErrors(t *testing.T) {
	st := prettyStatus()
	st.DNSAll = false
	st.RouteErrors = []string{"10.96.0.0/12 is not routed to utun0: file exists", "fd7a:5ab::/48 is not routed to utun0: no such process"}
	got := render(func(b *bytes.Buffer) { writeStatus(b, st, plainLook, prettyNow) })
	want := `  routes   ✗ 10.96.0.0/12 is not routed to utun0: file exists
           ✗ fd7a:5ab::/48 is not routed to utun0: no such process
`
	if !strings.HasSuffix(got, want) {
		t.Errorf("got:\n%s\nwant it to end with:\n%s", got, want)
	}
}
