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
	"os/exec"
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

// With every port from DefaultPort held (by a local user, say), the
// fallback port is used rather than not starting at all.
func TestPickPortFallback(t *testing.T) {
	var held []net.Listener
	defer func() {
		for _, l := range held {
			l.Close()
		}
	}()
	for p := uint16(DefaultPort); p < DefaultPort+portTries; p++ {
		l, err := net.Listen("tcp", netip.AddrPortFrom(loopback, p).String())
		if err != nil {
			t.Skipf("port %d busy on this machine: %v", p, err)
		}
		held = append(held, l)
	}
	free, err := net.Listen("tcp", netip.AddrPortFrom(loopback, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	fb := uint16(free.Addr().(*net.TCPAddr).Port)
	free.Close()
	old := FallbackPort
	FallbackPort = fb // a privileged port can't be bound in a test
	t.Cleanup(func() { FallbackPort = old })
	if p, err := pickPort(loopback, 0); err != nil || p != fb {
		t.Fatalf("pickPort = %d, %v; want the fallback %d", p, err, fb)
	}
	l, err := net.Listen("tcp", netip.AddrPortFrom(loopback, fb).String())
	if err != nil {
		t.Fatal(err)
	}
	held = append(held, l)
	if _, err := pickPort(loopback, 0); err == nil {
		t.Fatal("a port was picked with all of them held")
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
	m := &Manager{Dir: filepath.Join(t.TempDir(), "sshd"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Enrollment: "e1",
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
	want := Want{On: true, Addr: loopback, Tranche: "core", FQDN: "n.core.mesh.test"}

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
	m2 := &Manager{Dir: m.Dir, Log: m.Log, HostCert: m.HostCert, Enrollment: m.Enrollment}
	m2.Reconcile(ctx, want)
	if in := m2.Info(); in.State != "running" {
		t.Fatalf("cached cert start: %+v", in)
	}
	// ...but not for another tranche, whose CA it doesn't have.
	m2.Stop()
	m3 := &Manager{Dir: m.Dir, Log: m.Log, HostCert: m.HostCert, Enrollment: m.Enrollment}
	m3.Reconcile(ctx, Want{On: true, Addr: loopback, Tranche: "edge"})
	if in := m3.Info(); in.State != "error" || !strings.Contains(in.Error, "unreachable") {
		t.Fatalf("other tranche without coordinator: %+v", in)
	}

	// An sshd that dies is restarted, after a backoff.
	failFetch = false
	m4 := &Manager{Dir: m.Dir, Log: m.Log, HostCert: m.HostCert, Enrollment: m.Enrollment}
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
	return &api.SSHHostResponse{Certificate: strings.TrimSpace(string(line)), UserCA: caLine, ValidBefore: until, FQDN: "n.core.mesh.test"}
}

// The managed sshd never runs without the name its certificates are bound
// to (finding #31): not with a host certificate response that names none,
// and not from a cached certificate without its name file.
func TestManagerNeedsFQDN(t *testing.T) {
	log := fakeSSHD(t)
	var noName, fail bool
	m := &Manager{Dir: filepath.Join(t.TempDir(), "sshd"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Enrollment: "e1",
		HostCert: func(_ context.Context, pub string) (*api.SSHHostResponse, error) {
			if fail {
				return nil, errors.New("coordinator unreachable")
			}
			r := hostCert(t, pub, time.Now().Add(30*24*time.Hour))
			if noName {
				r.FQDN = ""
			}
			return r, nil
		}}
	ctx := context.Background()
	want := Want{On: true, Addr: loopback, Tranche: "core", FQDN: "n.core.mesh.test"}
	noName = true
	m.Reconcile(ctx, want)
	if in := m.Info(); in.State == "running" || runs(t, log) != 0 {
		t.Fatalf("sshd started on a host certificate response without a name: %+v", in)
	}
	noName = false
	m = &Manager{Dir: m.Dir, Log: m.Log, HostCert: m.HostCert, Enrollment: m.Enrollment} // no retry backoff
	m.Reconcile(ctx, want)
	if in := m.Info(); in.State != "running" {
		t.Fatalf("with a name: %+v", in)
	}
	cfg, _ := os.ReadFile(filepath.Join(m.Dir, "sshd_config"))
	if !strings.Contains(string(cfg), " %u@n.core.mesh.test\n") || !strings.Contains(string(cfg), "AuthorizedPrincipalsFile none\n") {
		t.Fatalf("config doesn't bind principals to the host:\n%s", cfg)
	}
	m.Stop()

	// A new daemon process, the name file gone, the coordinator away: the
	// cached certificate alone starts nothing.
	os.Remove(filepath.Join(m.Dir, "fqdn"))
	before := runs(t, log)
	fail = true
	m2 := &Manager{Dir: m.Dir, Log: m.Log, HostCert: m.HostCert, Enrollment: m.Enrollment}
	m2.Reconcile(ctx, want)
	if in := m2.Info(); in.State == "running" || runs(t, log) != before {
		t.Fatalf("sshd started from a cached certificate without its name: %+v", in)
	}
}

func TestSystemDirectives(t *testing.T) {
	want := SystemDirectives("/etc/ssh/k-cert.pub", "/etc/ssh/ca.pub", "n.core.mesh.test")
	joined := strings.Join(want, "\n")
	for _, l := range []string{"AuthorizedPrincipalsFile none", "TrustedUserCAKeys /etc/ssh/ca.pub", " %u@n.core.mesh.test", "AuthorizedPrincipalsCommandUser nobody"} {
		if !strings.Contains(joined, l) {
			t.Errorf("directives lack %q:\n%s", l, joined)
		}
	}
	// sshd -T as it prints: lowercase keywords, other settings around.
	effective := func(principalsFile string) string {
		out := "port 22\nhostcertificate /etc/ssh/other-cert.pub\nhostcertificate /etc/ssh/k-cert.pub\ntrustedusercakeys /etc/ssh/ca.pub\n" +
			"authorizedprincipalsfile " + principalsFile + "\n"
		for _, l := range PrincipalsDirectives("n.core.mesh.test") {
			k, v, _ := strings.Cut(l, " ")
			out += strings.ToLower(k) + " " + v + "\n"
		}
		return out
	}
	if miss := MissingDirectives(effective("none"), want); len(miss) != 0 {
		t.Fatalf("all in effect, yet missing: %v", miss)
	}
	// An earlier file set a principals file: plain logins would pass.
	if miss := MissingDirectives(effective("/etc/ssh/auth_principals/%u"), want); len(miss) != 1 || miss[0] != "AuthorizedPrincipalsFile none" {
		t.Fatalf("overridden principals file: missing %v", miss)
	}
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

// Under systemd, sshd runs as a transient unit: started with systemd-run,
// checked and stopped with systemctl (fakes here, keyed by a pid file).
func TestManagerSystemdUnit(t *testing.T) {
	fakeSSHD(t)
	bin := t.TempDir()
	pid := filepath.Join(bin, "unit.pid")
	calls := filepath.Join(bin, "calls")
	write := func(name, body string) {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\necho \""+name+" $*\" >> "+calls+"\n"+body), 0o755)
	}
	// systemd-run --unit=... [flags] <sshd> -D -e -f <cfg>: run the command in the background.
	write("systemd-run", `while [ $# -gt 0 ]; do case "$1" in --*) shift;; *) break;; esac; done
"$@" >/dev/null 2>&1 &
echo $! > `+pid+"\n")
	write("systemctl", `case "$1" in
is-active) [ -f `+pid+` ] && kill -0 $(cat `+pid+`) 2>/dev/null;;
stop) [ -f `+pid+` ] && kill $(cat `+pid+`) 2>/dev/null; rm -f `+pid+`; exit 0;;
*) exit 0;;
esac
`)
	// The tools are run by their path in a system directory, not found
	// through PATH: here that directory is bin.
	oldTool := tool
	tool = func(name string) string { return filepath.Join(bin, name) }
	t.Cleanup(func() { tool = oldTool })
	asked := func() int {
		b, _ := os.ReadFile(calls)
		return strings.Count(string(b), "systemctl is-active")
	}

	m := &Manager{Dir: filepath.Join(t.TempDir(), "sshd"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Systemd: true, Enrollment: "e1",
		HostCert: func(_ context.Context, pub string) (*api.SSHHostResponse, error) {
			return hostCert(t, pub, time.Now().Add(30*24*time.Hour)), nil
		}}
	want := Want{On: true, Addr: loopback, Tranche: "core", FQDN: "n.core.mesh.test"}
	m.Reconcile(context.Background(), want)
	if in := m.Info(); in.State != "running" || in.Port == 0 {
		t.Fatalf("unit start: %+v", in)
	}
	b, _ := os.ReadFile(calls)
	if !strings.Contains(string(b), "systemd-run --unit=subspace-sshd") || !strings.Contains(string(b), "--property=KillMode=process") || !strings.Contains(string(b), " -D -e -f ") {
		t.Fatalf("systemd-run call:\n%s", b)
	}

	// A minute in the daemon's life: the port for two syncs and the ssh
	// loop, a status, a reconcile. systemd is not asked again for any of it
	// (it was asked every time: four processes a minute).
	before := asked()
	for range 5 {
		if m.Port() == 0 || m.Info().State != "running" {
			t.Fatal("not running")
		}
		m.Reconcile(context.Background(), want)
	}
	if n := asked() - before; n != 0 {
		t.Fatalf("systemctl is-active ran %d times within one poll interval", n)
	}
	if next := time.Until(m.Next()); next <= 0 || next > unitPoll {
		t.Fatalf("next look at the unit in %v, want within %v", next, unitPoll)
	}

	// A unit that dies is noticed at the next look and restarted after the
	// backoff.
	exec.Command(filepath.Join(bin, "systemctl"), "stop").Run()
	m.mu.Lock()
	m.unitAt = time.Now().Add(-unitPoll)
	m.mu.Unlock()
	if m.Port() != 0 {
		t.Fatal("dead unit still reported running after the poll interval")
	}
	if n := asked() - before; n != 1 {
		t.Fatalf("systemctl is-active ran %d times for one look", n)
	}
	m.Reconcile(context.Background(), want)
	if in := m.Info(); in.State == "running" || in.Port != 0 {
		t.Fatalf("restarted without a backoff: %+v", in)
	}
	if next := time.Until(m.Next()); next <= 0 || next > backoff(1) {
		t.Fatalf("retry in %v, want within %v", next, backoff(1))
	}
	m.mu.Lock()
	m.nextTry = time.Time{}
	m.mu.Unlock()
	m.Reconcile(context.Background(), want)
	if in := m.Info(); in.State != "running" {
		t.Fatalf("not restarted after the backoff: %+v", in)
	}

	m.Reconcile(context.Background(), Want{On: false})
	if unitActive() {
		t.Fatal("unit left running after off")
	}
	if !m.Next().IsZero() {
		t.Fatal("something is due although sshd is not wanted")
	}
	// Off stays quiet: systemd is not asked on every reconcile.
	before = asked()
	for range 5 {
		m.Reconcile(context.Background(), Want{On: false})
	}
	if n := asked() - before; n != 0 {
		t.Fatalf("systemctl is-active ran %d times while sshd is off", n)
	}
	// A daemon restart finds a unit left behind and replaces it.
	m.Reconcile(context.Background(), want)
	m2 := &Manager{Dir: m.Dir, Log: m.Log, Systemd: true, HostCert: m.HostCert, Enrollment: m.Enrollment}
	m2.Reconcile(context.Background(), want)
	if in := m2.Info(); in.State != "running" {
		t.Fatalf("restart over a leftover unit: %+v", in)
	}
	if b, _ := os.ReadFile(calls); strings.Count(string(b), "systemctl stop") < 2 {
		t.Fatalf("the leftover unit was not stopped first:\n%s", b)
	}
	m2.Stop()
}

// The daemon needs no ticker to keep sshd running: an exit is announced,
// and Next says when else to look (a retry, the certificate's renewal).
func TestManagerExitedAndNext(t *testing.T) {
	fakeSSHD(t)
	m := &Manager{Dir: filepath.Join(t.TempDir(), "sshd"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		HostCert: func(_ context.Context, pub string) (*api.SSHHostResponse, error) {
			return hostCert(t, pub, time.Now().Add(30*24*time.Hour)), nil
		}}
	ctx := context.Background()
	want := Want{On: true, Addr: loopback, Tranche: "core"}
	if !m.Next().IsZero() {
		t.Fatal("something is due before the first reconcile")
	}
	m.Reconcile(ctx, want)
	if m.Info().State != "running" {
		t.Fatalf("not running: %+v", m.Info())
	}
	// Running: the next thing is the certificate's renewal, 7 days before
	// it runs out.
	if next := time.Until(m.Next()); next < 22*24*time.Hour || next > 23*24*time.Hour {
		t.Fatalf("next reconcile in %v, want at the renewal in about 23 days", next)
	}
	select {
	case <-m.Exited():
		t.Fatal("an exit was announced while sshd runs")
	default:
	}
	// sshd dies: announced at once.
	m.mu.Lock()
	m.proc.Kill()
	m.mu.Unlock()
	select {
	case <-m.Exited():
	case <-time.After(5 * time.Second):
		t.Fatal("sshd's exit was not announced")
	}
	m.Reconcile(ctx, want) // notes the failure and backs off
	if next := time.Until(m.Next()); next <= 0 || next > backoff(1) {
		t.Fatalf("retry in %v, want within %v", next, backoff(1))
	}
	m.mu.Lock()
	m.nextTry = time.Time{}
	m.mu.Unlock()
	m.Reconcile(ctx, want)
	if m.Info().State != "running" {
		t.Fatalf("not restarted: %+v", m.Info())
	}
	// Stopping it on purpose is not an exit to react to.
	m.Reconcile(ctx, Want{On: false, Addr: loopback})
	select {
	case <-m.Exited():
		t.Fatal("a stop was announced as an exit")
	case <-time.After(100 * time.Millisecond):
	}
	if !m.Next().IsZero() {
		t.Fatal("something is due although sshd is off")
	}
	// A certificate that is always due doesn't make the caller spin.
	short := &Manager{Dir: filepath.Join(t.TempDir(), "sshd"), Log: m.Log,
		HostCert: func(_ context.Context, pub string) (*api.SSHHostResponse, error) {
			return hostCert(t, pub, time.Now().Add(24*time.Hour)), nil
		}}
	short.Reconcile(ctx, want)
	if next := time.Until(short.Next()); next < 50*time.Second {
		t.Fatalf("next reconcile in %v for a certificate that is already due", next)
	}
	short.Stop()
	// No sshd binary: look again now and then.
	old := binaries
	binaries = []string{filepath.Join(t.TempDir(), "missing")}
	defer func() { binaries = old }()
	none := &Manager{Dir: t.TempDir(), Log: m.Log}
	none.Reconcile(ctx, want)
	if next := time.Until(none.Next()); next < time.Minute || next > 5*time.Minute {
		t.Fatalf("without an sshd binary the next look is in %v", next)
	}
}

// Stopping sshd must not wait for its sessions: each session process
// inherits sshd's stderr and keeps it open while the session lives. The
// daemon used to treat "stderr reached EOF" as "sshd exited", so with a
// session open, Stop (and with it down, quarantine and the re-exec of
// subspace update) hung forever.
func TestStopWithOpenSession(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "session.pid")
	// The "session" outlives the listener and holds stderr open.
	script := "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = -t ] && exit 0; done\n" +
		"(echo session >&2; sleep 30) & echo $! > " + pidFile + "\n" +
		"trap 'exit 0' INT TERM\nwhile :; do sleep 0.05; done\n"
	bin := filepath.Join(dir, "sshd")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	old := binaries
	binaries = []string{bin}
	t.Cleanup(func() { binaries = old })
	t.Cleanup(func() {
		if b, err := os.ReadFile(pidFile); err == nil {
			exec.Command("kill", strings.TrimSpace(string(b))).Run()
		}
	})
	m := &Manager{Dir: filepath.Join(dir, "state"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		HostCert: func(_ context.Context, pub string) (*api.SSHHostResponse, error) {
			return hostCert(t, pub, time.Now().Add(30*24*time.Hour)), nil
		}}
	m.Reconcile(context.Background(), Want{On: true, Addr: loopback, Tranche: "core"})
	if in := m.Info(); in.State != "running" {
		t.Fatalf("not running: %+v", in)
	}
	waitFor(t, "the session to start", func() bool { _, err := os.Stat(pidFile); return err == nil })
	done := make(chan struct{})
	go func() { m.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("Stop hung while a session held sshd's stderr open")
	}
}
