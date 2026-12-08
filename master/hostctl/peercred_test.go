// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/team-mirae/subspace/master/store"
)

// The audit entry of a command sent over the control socket names the
// process that sent it, as the kernel reports it, not the name in the
// request (finding #86: any host user who could reach the socket could make
// the log name another admin).
func TestAuditActorFromPeerCredentials(t *testing.T) {
	c, _ := relayWorld(t)
	dir, err := os.MkdirTemp("", "hc") // short: a Unix socket path is at most ~100 bytes
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	l, err := Serve(sock, c)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	resp, err := Call(sock, Request{Cmd: "tranche add", Args: []string{"lab", "-level", "5"}, Caller: "mallory@elsewhere"})
	if err != nil || resp.Error != "" {
		t.Fatalf("tranche add over the socket: %v %s", err, resp.Error)
	}
	host, _ := os.Hostname()
	want := "host:" + uidName(os.Getuid()) + "@" + host
	var got string
	if err := store.ReadJournal(c.Store, store.Audit, 0, func(a store.AuditEntry) bool {
		if a.Action == "tranche.add" {
			got = a.Actor.Host
			return false
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("audit actor %q, want %q (the caller's own uid, whatever the request claims)", got, want)
	}
	// Run in-process (no server: the CLI holds the store itself), the
	// caller is the process's own.
	Execute(c, Request{Cmd: "tranche add", Args: []string{"lab2", "-level", "6"}, Caller: "root@here"})
	store.ReadJournal(c.Store, store.Audit, 1, func(a store.AuditEntry) bool { got = a.Actor.Host; return false })
	if got != "host:root@here" {
		t.Fatalf("in-process audit actor %q", got)
	}
}
