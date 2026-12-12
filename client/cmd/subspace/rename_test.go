// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"strings"
	"testing"

	"github.com/team-mirae/subspace/client/daemon"
)

// subspace rename takes one new name, checked as the coordinator checks it
// before anything is sent.
func TestRenameRequest(t *testing.T) {
	socket, req, err := renameRequest([]string{"studio-1"})
	if err != nil || socket != daemon.DefaultSocket || req.Cmd != "rename" || req.Name != "studio-1" {
		t.Fatalf("rename studio-1: %q %+v %v", socket, req, err)
	}
	socket, req, err = renameRequest([]string{"--socket", "/tmp/s.sock", "studio-1"})
	if err != nil || socket != "/tmp/s.sock" || req.Name != "studio-1" {
		t.Fatalf("rename --socket: %q %+v %v", socket, req, err)
	}
	for _, args := range [][]string{nil, {"a", "b"}, {"--bogus", "a"}} {
		if _, _, err := renameRequest(args); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("rename %q: %v, want usage", args, err)
		}
	}
	for _, name := range []string{"Studio", "-x", "wpad", "com", strings.Repeat("a", 64), "a.b"} {
		if _, _, err := renameRequest([]string{name}); err == nil {
			t.Errorf("rename %q accepted", name)
		}
	}
}
