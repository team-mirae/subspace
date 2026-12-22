// SPDX-License-Identifier: BSD-2-Clause

package sshd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/sshcert"
)

// coordinator is a stand-in for one coordinator's host certificate call:
// its own user CA (a new one per answer), a count of the calls, and a
// switch to make them fail.
type coordinator struct {
	t     *testing.T
	fqdn  string
	asked int
	down  bool
	ca    string // the user CA of the last answer, as written to user_ca.pub
}

func (c *coordinator) hostCert(_ context.Context, pub string) (*api.SSHHostResponse, error) {
	c.asked++
	if c.down {
		return nil, errors.New("coordinator unreachable")
	}
	r := hostCert(c.t, pub, time.Now().Add(30*24*time.Hour))
	r.FQDN = c.fqdn
	c.ca = r.UserCA + "\n"
	return r, nil
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// What the managed sshd trusts is kept on disk for the enrollment it was
// received under and for no other: a later enrollment under the same
// tranche and node name asks its own coordinator, and never starts sshd
// on the earlier one's user CA.
func TestCachedTrustIsPerEnrollment(t *testing.T) {
	log := fakeSSHD(t)
	dir := filepath.Join(t.TempDir(), "sshd")
	want := Want{On: true, Addr: loopback, Tranche: "core", FQDN: "web.core.mesh.test"}
	ctx := context.Background()
	read := func(n string) string { b, _ := os.ReadFile(filepath.Join(dir, n)); return string(b) }

	first := &coordinator{t: t, fqdn: want.FQDN}
	a := &Manager{Dir: dir, Log: quietLog(), HostCert: first.hostCert, Enrollment: "first"}
	t.Cleanup(a.Stop)
	a.Reconcile(ctx, want)
	waitFor(t, "sshd to start", func() bool { return runs(t, log) == 1 })
	firstCA := read("user_ca.pub")
	if firstCA == "" || firstCA != first.ca || strings.TrimSpace(read("enrollment")) != "first" {
		t.Fatalf("first enrollment: user CA %q, stored under %q", firstCA, read("enrollment"))
	}
	a.Stop()

	// The same enrollment, a new daemon process, the coordinator away:
	// the cached certificate and CA serve, as before.
	first.down = true
	again := &Manager{Dir: dir, Log: quietLog(), HostCert: first.hostCert, Enrollment: "first"}
	t.Cleanup(again.Stop)
	again.Reconcile(ctx, want)
	if in := again.Info(); in.State != "running" || read("user_ca.pub") != firstCA {
		t.Fatalf("restart within one enrollment: %+v", in)
	}
	again.Stop()

	// Another enrollment whose coordinator can't be reached: sshd doesn't
	// start, and the earlier user CA is gone from where sshd reads it.
	second := &coordinator{t: t, fqdn: want.FQDN, down: true}
	before := runs(t, log)
	b := &Manager{Dir: dir, Log: quietLog(), HostCert: second.hostCert, Enrollment: "second"}
	t.Cleanup(b.Stop)
	b.Reconcile(ctx, want)
	if in := b.Info(); in.State != "error" || in.Port != 0 || runs(t, log) != before || second.asked != 1 {
		t.Fatalf("another enrollment, coordinator away: %+v, %d starts, asked %d times", in, runs(t, log)-before, second.asked)
	}
	for _, f := range trustFiles {
		if fileExists(filepath.Join(dir, f)) {
			t.Errorf("%s of the earlier enrollment is still there", f)
		}
	}

	// Once it answers, sshd runs on what the second coordinator sent.
	second.down = false
	b.mu.Lock()
	b.nextTry = time.Time{}
	b.mu.Unlock()
	b.Reconcile(ctx, want)
	if in := b.Info(); in.State != "running" || read("user_ca.pub") != second.ca || read("user_ca.pub") == firstCA ||
		strings.TrimSpace(read("enrollment")) != "second" {
		t.Fatalf("second enrollment: %+v, user CA is the first one's: %v", in, read("user_ca.pub") == firstCA)
	}
	b.Stop()

	// A cache that doesn't say which enrollment it is from (written by a
	// version that kept no record) is not taken for the current one's.
	os.Remove(filepath.Join(dir, "enrollment"))
	asked := second.asked
	c := &Manager{Dir: dir, Log: quietLog(), HostCert: second.hostCert, Enrollment: "second"}
	t.Cleanup(c.Stop)
	c.Reconcile(ctx, want)
	if in := c.Info(); in.State != "running" || second.asked != asked+1 || read("user_ca.pub") != second.ca {
		t.Fatalf("a cache under no enrollment: %+v, asked %d times", in, second.asked-asked)
	}
	c.Stop()

	// A manager given no enrollment reuses nothing.
	asked = second.asked
	d := &Manager{Dir: dir, Log: quietLog(), HostCert: second.hostCert}
	t.Cleanup(d.Stop)
	d.Reconcile(ctx, want)
	if in := d.Info(); in.State != "running" || second.asked != asked+1 || fileExists(filepath.Join(dir, "enrollment")) {
		t.Fatalf("no enrollment named: %+v, asked %d times", in, second.asked-asked)
	}
	d.Stop()

	// The end of an enrollment takes the whole directory.
	if err := Forget(dir); err != nil || fileExists(dir) {
		t.Fatalf("Forget: %v", err)
	}
	if err := Forget(dir); err != nil {
		t.Fatalf("Forget, nothing there: %v", err)
	}
}

// A running sshd trusts one tranche's user CA and takes certificates
// issued for one node name. When the map names another tranche or another
// name and the coordinator can't be asked for the new ones, it stops
// rather than serve on the old: it is not reported running, its port is
// gone, and the user CA file is removed. A renewal that fails under the
// same tranche and name keeps it serving.
func TestRebindFailureStopsSSHD(t *testing.T) {
	const name = "web.core.mesh.test"
	for _, tc := range []struct {
		name string
		next Want
	}{
		{"tranche move", Want{On: true, Addr: loopback, Tranche: "edge", FQDN: "web.edge.mesh.test"}},
		{"rename", Want{On: true, Addr: loopback, Tranche: "core", FQDN: "old-web.core.mesh.test"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := fakeSSHD(t)
			co := &coordinator{t: t, fqdn: name}
			m := &Manager{Dir: filepath.Join(t.TempDir(), "sshd"), Log: quietLog(), HostCert: co.hostCert, Enrollment: "e1"}
			defer m.Stop()
			ctx := context.Background()
			was := Want{On: true, Addr: loopback, Tranche: "core", FQDN: name}
			m.Reconcile(ctx, was)
			waitFor(t, "sshd to start", func() bool { return runs(t, log) == 1 })
			m.mu.Lock()
			proc, port := m.proc, m.port
			m.mu.Unlock()
			if port == 0 || proc == nil {
				t.Fatal("not started")
			}

			// A renewal that fails, same tranche and name: still serving.
			// It leaves a retry backoff behind.
			co.down = true
			m.mu.Lock()
			until := m.certUntil
			m.certUntil = time.Now().Add(time.Hour)
			m.mu.Unlock()
			m.Reconcile(ctx, was)
			if in := m.Info(); m.Port() != port || in.State != "running" || !strings.Contains(in.Error, "still serving") {
				t.Fatalf("failed renewal: %+v, port %d", in, m.Port())
			}
			m.mu.Lock()
			m.certUntil = until
			waiting := time.Now().Before(m.nextTry)
			m.mu.Unlock()
			if !waiting || !fileExists(filepath.Join(m.Dir, "user_ca.pub")) {
				t.Fatal("setup: no backoff after the failed renewal, or the user CA is gone")
			}

			// The map now names another tranche or name. The backoff
			// doesn't put that off.
			m.Reconcile(ctx, tc.next)
			in := m.Info()
			if in.State == "running" || in.Port != 0 || m.Port() != 0 {
				t.Fatalf("still reported running on the old tranche and name: %+v, port %d", in, m.Port())
			}
			if proc.Signal(syscall.Signal(0)) == nil {
				t.Fatal("the sshd process is still alive")
			}
			if fileExists(filepath.Join(m.Dir, "user_ca.pub")) {
				t.Fatal("the old tranche's user CA is still where sshd reads it")
			}
			if runs(t, log) != 1 {
				t.Fatalf("sshd was started %d times", runs(t, log))
			}

			// The coordinator answers again: sshd comes back under the
			// new name.
			co.down, co.fqdn = false, tc.next.FQDN
			m.mu.Lock()
			m.nextTry = time.Time{}
			m.mu.Unlock()
			m.Reconcile(ctx, tc.next)
			cfg, _ := os.ReadFile(filepath.Join(m.Dir, "sshd_config"))
			if in := m.Info(); in.State != "running" || !strings.Contains(string(cfg), " %u@"+tc.next.FQDN+"\n") {
				t.Fatalf("after the coordinator answered: %+v\n%s", in, cfg)
			}
		})
	}
}

// The managed sshd starts only on an answer that is one host certificate for
// its key and one user CA key; the files it reads never hold anything else.
// While an sshd runs on a current answer, a malformed one changes nothing.
func TestManagerRefusesMalformedAnswer(t *testing.T) {
	other := hostCert(t, func() string {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		l, _ := sshcert.MarshalAuthorizedKey(pub, "")
		return l
	}(), time.Now().Add(time.Hour))
	for name, mangle := range map[string]func(r *api.SSHHostResponse){
		"no certificate":             func(r *api.SSHHostResponse) { r.Certificate = "" },
		"another host's certificate": func(r *api.SSHHostResponse) { r.Certificate = other.Certificate },
		"no user CA":                 func(r *api.SSHHostResponse) { r.UserCA = "" },
		"two user CAs":               func(r *api.SSHHostResponse) { r.UserCA += "\n" + other.UserCA },
		"a certificate as the CA":    func(r *api.SSHHostResponse) { r.UserCA = r.Certificate },
	} {
		t.Run(name, func(t *testing.T) {
			log := fakeSSHD(t)
			co := &coordinator{t: t, fqdn: "web.core.mesh.test"}
			bad := true
			m := &Manager{Dir: filepath.Join(t.TempDir(), "sshd"), Log: quietLog(), Enrollment: "e1",
				HostCert: func(ctx context.Context, pub string) (*api.SSHHostResponse, error) {
					r, err := co.hostCert(ctx, pub)
					if err == nil && bad {
						mangle(r)
					}
					return r, err
				}}
			defer m.Stop()
			ctx := context.Background()
			want := Want{On: true, Addr: loopback, Tranche: "core", FQDN: co.fqdn}
			m.Reconcile(ctx, want)
			if in := m.Info(); in.State != "error" || in.Port != 0 || runs(t, log) != 0 || fileExists(filepath.Join(m.Dir, "user_ca.pub")) {
				t.Fatalf("on a malformed answer: %+v, %d starts", in, runs(t, log))
			}

			bad = false
			m.mu.Lock()
			m.nextTry = time.Time{}
			m.mu.Unlock()
			m.Reconcile(ctx, want)
			waitFor(t, "sshd to start", func() bool { return runs(t, log) == 1 })
			ca := co.ca

			bad = true
			m.mu.Lock()
			m.certUntil = time.Now().Add(time.Hour) // due for renewal
			m.mu.Unlock()
			m.Reconcile(ctx, want)
			got, _ := os.ReadFile(filepath.Join(m.Dir, "user_ca.pub"))
			if in := m.Info(); in.State != "running" || !strings.Contains(in.Error, "still serving") || string(got) != ca || runs(t, log) != 1 {
				t.Fatalf("a malformed renewal: %+v, user CA %q", in, got)
			}
		})
	}
}

// A new daemon process may find the sshd of the one before it still
// running as a systemd unit. If what that sshd trusts can't be taken over
// (it is from another enrollment) and the coordinator doesn't answer, the
// unit is stopped, not left serving.
func TestLeftoverUnitStoppedWhenTrustIsNotCurrent(t *testing.T) {
	fakeSSHD(t)
	bin := t.TempDir()
	pid := filepath.Join(bin, "unit.pid")
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("systemd-run", `while [ $# -gt 0 ]; do case "$1" in --*) shift;; *) break;; esac; done
"$@" >/dev/null 2>&1 &
echo $! > `+pid+"\n")
	write("systemctl", `case "$1" in
is-active) [ -f `+pid+` ] && kill -0 $(cat `+pid+`) 2>/dev/null;;
stop) [ -f `+pid+` ] && kill $(cat `+pid+`) 2>/dev/null; rm -f `+pid+`; exit 0;;
*) exit 0;;
esac
`)
	oldTool := tool
	tool = func(name string) string { return filepath.Join(bin, name) }
	t.Cleanup(func() { tool = oldTool })
	t.Cleanup(func() { exec.Command(filepath.Join(bin, "systemctl"), "stop").Run() })

	want := Want{On: true, Addr: loopback, Tranche: "core", FQDN: "web.core.mesh.test"}
	first := &coordinator{t: t, fqdn: want.FQDN}
	m := &Manager{Dir: filepath.Join(t.TempDir(), "sshd"), Log: quietLog(), Systemd: true, HostCert: first.hostCert, Enrollment: "first"}
	m.Reconcile(context.Background(), want)
	if in := m.Info(); in.State != "running" || !unitActive() {
		t.Fatalf("unit start: %+v", in)
	}

	// The daemon is replaced (m is simply dropped: the unit runs on), and
	// the node is under another enrollment whose coordinator is away.
	second := &coordinator{t: t, fqdn: want.FQDN, down: true}
	m2 := &Manager{Dir: m.Dir, Log: quietLog(), Systemd: true, HostCert: second.hostCert, Enrollment: "second"}
	m2.Reconcile(context.Background(), want)
	if in := m2.Info(); in.State != "error" || in.Port != 0 {
		t.Fatalf("second enrollment, coordinator away: %+v", in)
	}
	if unitActive() {
		t.Fatal("the unit of the earlier enrollment is still running")
	}
	if fileExists(filepath.Join(m.Dir, "user_ca.pub")) {
		t.Fatal("the earlier enrollment's user CA is still where sshd reads it")
	}
}

// sshd is run as root: it is looked for only in the system's own program
// directories.
func TestSSHDCandidatesAreSystemPaths(t *testing.T) {
	if len(binaries) == 0 {
		t.Fatal("no candidates")
	}
	for _, b := range binaries {
		if dir := filepath.Dir(b); dir != "/usr/sbin" && dir != "/usr/local/sbin" {
			t.Errorf("%s: not a directory only root installs into", b)
		}
	}
}
