// SPDX-License-Identifier: BSD-2-Clause

package sshd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A file in Dir that a full disk or a power cut left empty neither keeps the
// managed sshd from starting for good nor is served: a host key file without a
// key makes room for a new one, and stored trust counts only when it is whole
// and for the host key.
func TestManagerFilesCutShort(t *testing.T) {
	for _, name := range []string{"ssh_host_ed25519_key", "ssh_host_ed25519_key-cert.pub", "user_ca.pub"} {
		for _, down := range []bool{false, true} {
			fakeSSHD(t)
			co := &coordinator{t: t, fqdn: "n.core.mesh.test"}
			dir := filepath.Join(t.TempDir(), "sshd")
			start := func() (*Manager, Info) {
				m := &Manager{Dir: dir, Log: quietLog(), HostCert: co.hostCert, Enrollment: "e1"}
				m.Reconcile(context.Background(), Want{On: true, Addr: loopback, Tranche: "core", FQDN: co.fqdn})
				t.Cleanup(m.Stop)
				return m, m.Info()
			}
			m, in := start()
			if in.State != "running" {
				t.Fatalf("first start: %+v", in)
			}
			m.Stop()
			if err := os.Truncate(filepath.Join(dir, name), 0); err != nil {
				t.Fatal(err)
			}

			co.down = down
			m, in = start()
			if down {
				if in.State == "running" {
					t.Errorf("%s empty, the coordinator away: sshd runs on what is left", name)
				}
				co.down = false
				m, in = start()
			}
			if in.State != "running" {
				t.Errorf("%s empty (coordinator away at first: %v): %+v", name, down, in)
				continue
			}
			read := func(f string) string {
				b, err := os.ReadFile(filepath.Join(dir, f))
				if err != nil {
					t.Fatal(err)
				}
				return strings.TrimSpace(string(b))
			}
			if err := CheckHostAnswer(read("ssh_host_ed25519_key.pub"), read("ssh_host_ed25519_key-cert.pub"), read("user_ca.pub")); err != nil {
				t.Errorf("%s empty (coordinator away at first: %v): sshd runs with files that don't belong together: %v", name, down, err)
			}
			m.Stop()
		}
	}
}

// What the managed sshd keeps in Dir is on the disk before it has its name.
func TestManagerFilesSynced(t *testing.T) {
	fakeSSHD(t)
	old := syncFile
	t.Cleanup(func() { syncFile = old })
	synced := map[string]string{}
	syncFile = func(f *os.File) error {
		b, err := os.ReadFile(f.Name())
		if err != nil {
			t.Error(err)
		}
		synced[strings.TrimSuffix(filepath.Base(f.Name()), ".tmp")] = string(b)
		return old(f)
	}
	co := &coordinator{t: t, fqdn: "n.core.mesh.test"}
	m := &Manager{Dir: filepath.Join(t.TempDir(), "sshd"), Log: quietLog(), HostCert: co.hostCert, Enrollment: "e1"}
	m.Reconcile(context.Background(), Want{On: true, Addr: loopback, Tranche: "core", FQDN: co.fqdn})
	defer m.Stop()
	for _, f := range append([]string{"ssh_host_ed25519_key"}, trustFiles...) {
		b, err := os.ReadFile(filepath.Join(m.Dir, f))
		if err != nil || len(b) == 0 || synced[f] != string(b) {
			t.Errorf("%s: %d bytes (%v), synced before the rename: %d", f, len(b), err, len(synced[f]))
		}
	}
	if left, _ := filepath.Glob(filepath.Join(m.Dir, "*.tmp")); len(left) > 0 {
		t.Errorf("temporary files left: %v", left)
	}
}
