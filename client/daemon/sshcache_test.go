// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// What the managed sshd trusts belongs to one enrollment: logout removes
// its files, and the name its cache is kept under differs for every
// enrollment, also one with the same coordinator, tranche and node name.
func TestSSHCacheEndsWithTheEnrollment(t *testing.T) {
	d := testDaemon(t)
	if got := d.sshEnrollment(); got != "" {
		t.Fatalf("a node that isn't enrolled has an enrollment name: %q", got)
	}
	pki := newMeshPKI(t)
	pki.enroll(d, "https://control.test", "web", time.Now().Add(time.Hour))
	d.mu.Lock()
	first := d.sshEnrollment()
	d.mu.Unlock()
	if len(first) != 64 {
		t.Fatalf("enrollment name %q", first)
	}

	// The files a session's sshd.Manager keeps.
	dir := filepath.Join(d.cfg.StateDir, "sshd")
	if dir != d.sshDir() {
		t.Fatalf("the sshd directory is %s, logout clears %s", dir, d.sshDir())
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"user_ca.pub", "ssh_host_ed25519_key-cert.pub", "fqdn", "tranche", "enrollment", "ssh_host_ed25519_key", "sshd_config"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d.Logout()
	if left, err := os.ReadDir(dir); err == nil {
		t.Fatalf("after logout the sshd directory still holds %d files", len(left))
	}
	d.mu.Lock()
	gone := d.sshEnrollment()
	d.mu.Unlock()
	if gone != "" {
		t.Fatalf("enrollment name after logout: %q", gone)
	}

	// The same coordinator, tranche and node name again; the coordinator
	// makes a new node of it.
	pki.enroll(d, "https://control.test", "web", time.Now().Add(time.Hour))
	d.mu.Lock()
	d.st.NodeID = "node-web-2"
	second := d.sshEnrollment()
	d.mu.Unlock()
	if second == "" || second == first {
		t.Fatalf("a second enrollment has the name of the first: %q", second)
	}
	// Another coordinator, even one that hands out the same node id.
	other := newMeshPKI(t)
	other.enroll(d, "https://control.test", "web", time.Now().Add(time.Hour))
	d.mu.Lock()
	d.st.NodeID = "node-web-2"
	third := d.sshEnrollment()
	d.mu.Unlock()
	if third == "" || third == second || third == first {
		t.Fatalf("an enrollment with another coordinator has an earlier one's name: %q", third)
	}
}
