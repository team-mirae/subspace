// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/sshd"
	"github.com/team-mirae/subspace/core/api"
)

// A new map with another name for this node brings the system sshd that
// setup-host configured along (round-6 #185): the drop-in it wrote names
// the map's FQDN after the next reconcile. When that fails, the user CA is
// emptied, the error logged, and it is retried only after a pause.
func TestSystemSSHFollowsMap(t *testing.T) {
	_, ts := enrolledSession(t)
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	dropIn, ca, key, cert := filepath.Join(dir, "50-subspace.conf"), filepath.Join(dir, "ca.pub"), filepath.Join(dir, "host.pub"), filepath.Join(dir, "host-cert.pub")
	for p, c := range map[string]string{
		dropIn: sshd.SystemDropInContent(cert, ca, "old.core."+meshDomain, ""),
		ca:     "ssh-ed25519 OLDCA\n", key: "ssh-ed25519 KEY\n", cert: "OLDCERT\n",
	} {
		os.WriteFile(p, []byte(c), 0o644)
		os.Chmod(p, 0o644)
	}
	var calls int
	var fail error
	ts.sysSSH = &sshd.SystemSync{DropIn: dropIn, Owner: os.Getuid(),
		HostCert: func(context.Context, string) (*api.SSHHostResponse, error) {
			calls++
			if fail != nil {
				return nil, fail
			}
			return &api.SSHHostResponse{Certificate: "NEWCERT", UserCA: "ssh-ed25519 NEWCA", FQDN: "laptop.core." + meshDomain}, nil
		},
		Check: func() error { return nil }, Reload: func() {}}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }

	fail = errors.New("coordinator unreachable")
	ts.apply(testMap(1))
	ctx := context.Background()
	ts.reconcileSSH(ctx)
	if calls != 1 || strings.TrimSpace(read(ca)) != "" || strings.Contains(read(dropIn), "old.core.") {
		t.Fatalf("after a failed refresh: calls %d, CA %q, drop-in:\n%s", calls, read(ca), read(dropIn))
	}
	ts.reconcileSSH(ctx)
	if calls != 1 {
		t.Fatal("retried at once after a failure")
	}
	fail = nil
	ts.sysSSHRetry = time.Time{}
	ts.reconcileSSH(ctx)
	if calls != 2 || !strings.Contains(read(ca), "NEWCA") || !strings.Contains(read(dropIn), "%u@laptop.core."+meshDomain+"\n") {
		t.Fatalf("after the retry: calls %d, CA %q, drop-in:\n%s", calls, read(ca), read(dropIn))
	}
	ts.reconcileSSH(ctx)
	if calls != 2 {
		t.Fatal("refreshed again with nothing changed")
	}
}
