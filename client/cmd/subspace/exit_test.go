// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"strings"
	"testing"

	"github.com/team-mirae/subspace/client/daemon"
)

// The exit line says where a node's internet traffic goes: through the
// exit, nowhere (and how to end that), or out directly, and never passes a
// problem off as none.
func TestExitLine(t *testing.T) {
	for name, c := range map[string]struct {
		st   daemon.Status
		want []string
		not  []string
		bad  bool
	}{
		"none": {st: daemon.Status{Running: true}},
		"in use": {st: daemon.Status{Running: true, Exit: "web1", ExitHold: true, ExitActive: true},
			want: []string{"internet traffic through exit node web1"}, not: []string{"BLOCKED", "directly"}},
		"in use, IPv6 not covered": {st: daemon.Status{Running: true, Exit: "web1", ExitHold: true, ExitActive: true, ExitWarning: "not everything is held to the exit node: ::/1 is not routed into the tunnel: no route"},
			want: []string{"internet traffic through exit node web1", "warning: not everything is held to the exit node"}, bad: true},
		"in use, not held": {st: daemon.Status{Running: true, Exit: "web1", ExitActive: true},
			want: []string{"internet traffic through exit node web1", "goes out directly whenever web1 is unavailable"}, not: []string{"BLOCKED"}},
		"unavailable, not held": {st: daemon.Status{Running: true, Exit: "web1", ExitError: "the map has no exit node web1 for this node (master node exit)"},
			want: []string{"NOT in use", "goes out directly", "the map has no exit node web1"}, not: []string{"through exit node", "BLOCKED"}, bad: true},
		"unavailable": {st: daemon.Status{Running: true, Exit: "web1", ExitHold: true, ExitBlocked: true, ExitError: "the map has no exit node web1 for this node (master node exit)"},
			want: []string{"exit node web1", "BLOCKED", "subspace exit off", "the map has no exit node web1"}, not: []string{"through exit node", "goes out directly"}, bad: true},
		"can't be put into effect": {st: daemon.Status{Running: true, Exit: "web1", ExitError: "internet traffic can't be routed into the tunnel: file exists"},
			want: []string{"NOT in use", "goes out directly", "can't be routed"}, not: []string{"through exit node", "BLOCKED"}, bad: true},
		"tunnel down": {st: daemon.Status{Exit: "web1"},
			want: []string{"exit node web1 chosen", "tunnel is down", "goes out directly"}, not: []string{"through exit node", "BLOCKED"}, bad: true},
		"turned off, routes still in": {st: daemon.Status{Running: true, ExitBlocked: true, ExitError: "internet traffic still goes into the tunnel: busy"},
			want: []string{"BLOCKED", "still goes into the tunnel"}, bad: true},
		"an exit node": {st: daemon.Status{Running: true, ExitClients: 3}, want: []string{"exit node for 3 nodes"}},
		"an exit node that is not forwarding": {st: daemon.Status{Running: true, ExitServeError: "turning on IPv4 forwarding: read-only file system"},
			want: []string{"NOT forwarding", "read-only file system"}, bad: true},
		"an exit node without its limits": {st: daemon.Status{Running: true, ExitClients: 2, ExitServeWarning: "this node's kernel can't limit how fast a client opens connections"},
			want: []string{"exit node for 2 nodes", "warning: this node's kernel can't limit"}, not: []string{"NOT forwarding"}, bad: true},
	} {
		line, bad := exitLine(c.st)
		if bad != c.bad || (len(c.want) == 0) != (line == "") {
			t.Errorf("%s: %q, a problem: %v", name, line, bad)
		}
		for _, w := range c.want {
			if !strings.Contains(line, w) {
				t.Errorf("%s: %q lacks %q", name, line, w)
			}
		}
		for _, n := range c.not {
			if strings.Contains(line, n) {
				t.Errorf("%s: %q says %q", name, line, n)
			}
		}
	}
}
