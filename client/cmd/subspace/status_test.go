// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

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

// Keys that end soon are said in words, styled and plain: when, and what
// extends them (finding #94).
func TestStatusShowsKeyWarning(t *testing.T) {
	st := prettyStatus()
	st.KeyExpires = prettyNow.Add(12 * 24 * time.Hour)
	const warning = "this node's keys expire in 12 days, on 2026-12-06: extend them on the coordinator before then (hyperspace node reauthorize mini)"
	st.KeyWarning = warning
	got := render(func(b *bytes.Buffer) { writeStatus(b, st, plainLook, prettyNow) })
	keys := strings.Index(got, "\n  keys ")
	if keys < 0 || !strings.HasPrefix(got[keys+1+strings.Index(got[keys+1:], "\n"):], "\n           "+warning+"\n") {
		t.Errorf("styled status doesn't have the warning under the keys:\n%s", got)
	}
	if plain := captureStdout(t, func() { printStatus(st) }); !strings.Contains(plain, "\nwarning: "+warning+"\n") {
		t.Errorf("plain status lacks the warning:\n%s", plain)
	}
	st = prettyStatus()
	if out := render(func(b *bytes.Buffer) { writeStatus(b, st, plainLook, prettyNow) }) + captureStdout(t, func() { printStatus(st) }); strings.Contains(out, "reauthorize") {
		t.Errorf("a status with keys far from their end has the warning:\n%s", out)
	}
}

// A mesh address that the machine's other networks can reach shows in the
// status, styled and plain, with what it means for the ssh server.
func TestStatusShowsGuardError(t *testing.T) {
	st := prettyStatus()
	st.DNSAll = false
	const why = "the mesh address is reachable from other interfaces: IPv4 forwarding is on (net.inet.ip.forwarding=1: Internet Sharing, or a virtual machine's shared network)"
	st.GuardError = why
	got := render(func(b *bytes.Buffer) { writeStatus(b, st, plainLook, prettyNow) })
	if want := "  guard    ✗ " + why + "\n"; !strings.HasSuffix(got, want) {
		t.Errorf("styled status:\n%s\nwant it to end with:\n%s", got, want)
	}
	plain := captureStdout(t, func() { printStatus(st) })
	if !strings.Contains(plain, "\nwarning: "+why+"\n") {
		t.Errorf("plain status lacks the warning:\n%s", plain)
	}
	// On Linux the ssh server is not started then, and its line says why.
	st.SSHServer.State, st.SSHServer.Port, st.SSHServer.Error = "error", 0, "not started: "+why
	plain = captureStdout(t, func() { printStatus(st) })
	if !strings.Contains(plain, "\nssh server error: not started: "+why+"\n") {
		t.Errorf("plain status doesn't say why the ssh server is not started:\n%s", plain)
	}
	// Without one, nothing about it.
	st = prettyStatus()
	if out := render(func(b *bytes.Buffer) { writeStatus(b, st, plainLook, prettyNow) }) + captureStdout(t, func() { printStatus(st) }); strings.Contains(out, "guard") || strings.Contains(out, "warning:") {
		t.Errorf("a status with nothing wrong has a warning:\n%s", out)
	}
}
