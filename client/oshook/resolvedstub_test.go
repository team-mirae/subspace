// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"slices"
	"strings"
	"testing"
)

// With systemd-resolved the stub listens where only a privileged process
// can (a port below 1024), and the link is pointed at that address on port
// 53: the link's settings can outlive the daemon, and any local user could
// listen on the old unprivileged port meanwhile and answer the host's DNS
// (finding #64). Both Linux methods use the same address.
func TestResolvedStubIsPrivileged(t *testing.T) {
	ran := recordCommands(t, nil)
	r := &resolved{}
	l := r.Listen()
	if l.Port() >= 1024 || !l.Addr().IsLoopback() {
		t.Fatalf("resolved stub on %v: want a loopback address on a privileged port", l)
	}
	if l.Port() != 53 {
		t.Fatalf("resolved stub on port %d: resolvectl is given an address without a port, so 53", l.Port())
	}
	if rc := newResolvConf(t.TempDir()); rc.Listen() != l {
		t.Fatalf("resolv.conf stub on %v, resolved stub on %v: want the same", rc.Listen(), l)
	}
	if err := r.Install("subspace0", "mesh.example", []string{"mesh.example"}, true); err != nil {
		t.Fatal(err)
	}
	want := SystemTool("resolvectl") + " dns subspace0 " + l.Addr().String()
	if !slices.Contains(*ran, want) {
		t.Fatalf("ran %q, want %q among them", *ran, want)
	}
	for _, c := range *ran {
		if strings.Contains(c, ":53530") {
			t.Fatalf("the link was pointed at the old unprivileged port: %q", c)
		}
	}
}
