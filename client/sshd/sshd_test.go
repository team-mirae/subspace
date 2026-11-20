// SPDX-License-Identifier: BSD-2-Clause

package sshd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/sshcert"
)

var loopback = netip.MustParseAddr("127.0.0.1")

func TestConfig(t *testing.T) {
	got := Config(ConfigOptions{Dir: "/var/lib/subspace/sshd", Addr: netip.MustParseAddr("10.96.0.2"), Port: 41822})
	for _, want := range []string{
		"ListenAddress 10.96.0.2:41822\n",
		"HostKey /var/lib/subspace/sshd/ssh_host_ed25519_key\n",
		"HostCertificate /var/lib/subspace/sshd/ssh_host_ed25519_key-cert.pub\n",
		"TrustedUserCAKeys /var/lib/subspace/sshd/user_ca.pub\n",
		"AuthorizedKeysFile none\n",
		"PasswordAuthentication no\n",
		"KbdInteractiveAuthentication no\n",
		"Subsystem sftp internal-sftp\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("config lacks %q:\n%s", want, got)
		}
	}
	// No directive may be repeated (sshd takes the first, silently).
	seen := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(got), "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		k, _, _ := strings.Cut(l, " ")
		if seen[k] {
			t.Errorf("directive %s repeated", k)
		}
		seen[k] = true
	}
}

func TestPickPortSkipsBusy(t *testing.T) {
	l, err := net.Listen("tcp", netip.AddrPortFrom(loopback, DefaultPort).String())
	if err != nil {
		t.Skipf("port %d busy on this machine: %v", DefaultPort, err)
	}
	defer l.Close()
	p, err := pickPort(loopback, 0)
	if err != nil || p == DefaultPort || p < DefaultPort || p >= DefaultPort+portTries {
		t.Fatalf("pickPort = %d, %v", p, err)
	}
}

// fakeSSHD installs a stand-in sshd: -t succeeds, -D runs until signalled.
// It records its arguments so the test can see restarts.
func fakeSSHD(t *testing.T) (log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "runs")
	script := "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = -t ] && exit 0; done\necho \"$@\" >> " + log + "\ntrap 'exit 0' INT TERM\nwhile :; do sleep 0.05; done\n"
	bin := filepath.Join(dir, "sshd")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	old := binaries
	binaries = []string{bin}
	t.Cleanup(func() { binaries = old })
	return log
}

func runs(t *testing.T, log string) int {
	b, _ := os.ReadFile(log)
	return strings.Count(string(b), "\n")
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestManager(t *testing.T) {
	log := fakeSSHD(t)
	fetches := 0
	var failFetch bool
	m := &Manager{Dir: filepath.Join(t.TempDir(), "sshd"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		HostCert: func(_ context.Context, pub string) (*api.SSHHostResponse, error) {
			if failFetch {
				return nil, errors.New("coordinator unreachable")
			}
			fetches++
			if !strings.HasPrefix(pub, "ssh-ed25519 ") {
				t.Errorf("host key line %q", pub)
			}
			return hostCert(t, pub, time.Now().Add(30*24*time.Hour)), nil
		}}
	ctx := context.Background()
	want := Want{On: true, Addr: loopback, Tranche: "core"}

	m.Reconcile(ctx, want)
	if in := m.Info(); in.State != "running" || in.Port < DefaultPort || fetches != 1 {
		t.Fatalf("after start: %+v, %d fetches", in, fetches)
	}
	waitFor(t, "sshd to start", func() bool { return runs(t, log) == 1 })
	if fi, err := os.Stat(filepath.Join(m.Dir, "ssh_host_ed25519_key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("host key: %v %v", fi, err)
	}
	if fi, _ := os.Stat(m.Dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %v", fi.Mode())
	}

	// Steady state: nothing restarts, nothing is fetched.
	m.Reconcile(ctx, want)
	if fetches != 1 || runs(t, log) != 1 {
		t.Fatalf("steady state restarted: %d fetches, %d runs", fetches, runs(t, log))
	}

	// A tranche change (demotion) needs a certificate from the new CA.
	want.Tranche = "cloud"
	m.Reconcile(ctx, want)
	waitFor(t, "restart", func() bool { return runs(t, log) == 2 })
	if fetches != 2 || m.Port() == 0 {
		t.Fatalf("after tranche change: %d fetches, port %d", fetches, m.Port())
	}

	// Off (setting, quarantine or expired lease) stops it.
	m.Reconcile(ctx, Want{On: false, Addr: loopback})
	if in := m.Info(); in.State != "off" || in.Port != 0 {
		t.Fatalf("after off: %+v", in)
	}

	// A restarted daemon with the coordinator down serves the cached cert.
	failFetch = true
	m2 := &Manager{Dir: m.Dir, Log: m.Log, HostCert: m.HostCert}
	m2.Reconcile(ctx, want)
	if in := m2.Info(); in.State != "running" {
		t.Fatalf("cached cert start: %+v", in)
	}
	// ...but not for another tranche, whose CA it doesn't have.
	m2.Stop()
	m3 := &Manager{Dir: m.Dir, Log: m.Log, HostCert: m.HostCert}
	m3.Reconcile(ctx, Want{On: true, Addr: loopback, Tranche: "edge"})
	if in := m3.Info(); in.State != "error" || !strings.Contains(in.Error, "unreachable") {
		t.Fatalf("other tranche without coordinator: %+v", in)
	}

	// An sshd that dies is restarted, after a backoff.
	failFetch = false
	m4 := &Manager{Dir: m.Dir, Log: m.Log, HostCert: m.HostCert}
	m4.Reconcile(ctx, want)
	m4.mu.Lock()
	m4.proc.Kill()
	m4.mu.Unlock()
	waitFor(t, "exit", func() bool { return m4.Port() == 0 })
	m4.Reconcile(ctx, want)
	if m4.Info().State == "running" {
		t.Fatal("restarted without backoff")
	}
	m4.mu.Lock()
	m4.nextTry = time.Time{}
	m4.mu.Unlock()
	m4.Reconcile(ctx, want)
	if m4.Info().State != "running" {
		t.Fatalf("not restarted: %+v", m4.Info())
	}
	m4.Stop()
}

// hostCert signs a real host certificate for pubLine with a throwaway CA.
func hostCert(t *testing.T, pubLine string, until time.Time) *api.SSHHostResponse {
	t.Helper()
	pub, _, err := sshcert.ParseAuthorizedKey([]byte(pubLine))
	if err != nil {
		t.Fatal(err)
	}
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	c := &sshcert.Certificate{Key: pub, Serial: 1, Type: sshcert.HostCert, KeyID: "test", ValidPrincipals: []string{"n.core.mesh.test"},
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(until.Unix())}
	if err := sshcert.Sign(c, ca); err != nil {
		t.Fatal(err)
	}
	line, _ := c.Marshal()
	caLine, _ := sshcert.MarshalAuthorizedKey(ca.Public(), "ca")
	return &api.SSHHostResponse{Certificate: strings.TrimSpace(string(line)), UserCA: caLine, ValidBefore: until}
}

func TestUnavailableWithoutSSHD(t *testing.T) {
	old := binaries
	binaries = []string{filepath.Join(t.TempDir(), "missing")}
	defer func() { binaries = old }()
	m := &Manager{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	m.Reconcile(context.Background(), Want{On: true, Addr: loopback, Tranche: "core"})
	if in := m.Info(); in.State != "unavailable" || in.Port != 0 {
		t.Fatalf("%+v", in)
	}
}
