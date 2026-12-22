// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/sshd"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/sshcert"
)

// systemHostKey is a host key line for the tests below, and hostAnswer what
// a coordinator answers for it: a host certificate and a user CA line with
// NEWCA in its comment.
func systemHostKey(t *testing.T) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	line, err := sshcert.MarshalAuthorizedKey(pub, "root@laptop")
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func hostAnswer(t *testing.T, hostKey, fqdn string) *api.SSHHostResponse {
	t.Helper()
	pub, _, err := sshcert.ParseAuthorizedKey([]byte(hostKey))
	if err != nil {
		t.Error(err)
		return nil
	}
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	c := &sshcert.Certificate{Key: pub, Serial: 1, Type: sshcert.HostCert, KeyID: "test", ValidPrincipals: []string{fqdn},
		ValidAfter: uint64(time.Now().Unix()), ValidBefore: uint64(time.Now().Add(30 * 24 * time.Hour).Unix())}
	if err := sshcert.Sign(c, ca); err != nil {
		t.Error(err)
		return nil
	}
	line, _ := c.Marshal()
	caLine, _ := sshcert.MarshalAuthorizedKey(ca.Public(), "NEWCA")
	return &api.SSHHostResponse{Certificate: strings.TrimSpace(string(line)), UserCA: caLine, FQDN: fqdn}
}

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
		ca:     "ssh-ed25519 OLDCA\n", key: systemHostKey(t) + "\n", cert: "OLDCERT\n",
	} {
		os.WriteFile(p, []byte(c), 0o644)
		os.Chmod(p, 0o644)
	}
	var calls int
	var fail error
	ts.sysSSH = &sshd.SystemSync{DropIn: dropIn, Owner: os.Getuid(),
		HostCert: func(_ context.Context, pub string) (*api.SSHHostResponse, error) {
			calls++
			if fail != nil {
				return nil, fail
			}
			return hostAnswer(t, pub, "laptop.core."+meshDomain), nil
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

// systemSSHWorld is a setup-host configuration in a temporary directory,
// bound to the node's old name, --mesh-only on 10.96.0.4 if listen.
type systemSSHWorld struct {
	dropIn, ca string
	mu         sync.Mutex
	calls      int
	fail       error
	asked      []netip.Addr // what HasAddr was asked
}

func newSystemSSHWorld(t *testing.T, ts *testSession, listen bool) *systemSSHWorld {
	t.Helper()
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	w := &systemSSHWorld{dropIn: filepath.Join(dir, "50-subspace.conf"), ca: filepath.Join(dir, "ca.pub")}
	key, cert := filepath.Join(dir, "host.pub"), filepath.Join(dir, "host-cert.pub")
	la := ""
	if listen {
		la = "10.96.0.4"
	}
	for p, c := range map[string]string{
		w.dropIn: sshd.SystemDropInContent(cert, w.ca, "old.core."+meshDomain, la),
		w.ca:     "ssh-ed25519 OLDCA\n", key: systemHostKey(t) + "\n", cert: "OLDCERT\n",
	} {
		os.WriteFile(p, []byte(c), 0o644)
		os.Chmod(p, 0o644)
	}
	ts.sysSSH = &sshd.SystemSync{DropIn: w.dropIn, Owner: os.Getuid(),
		HostCert: func(_ context.Context, pub string) (*api.SSHHostResponse, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.calls++
			if w.fail != nil {
				return nil, w.fail
			}
			return hostAnswer(t, pub, "laptop.core."+meshDomain), nil
		},
		Check: func() error { return nil }, Reload: func() {},
		HasAddr: func(a netip.Addr) bool {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.asked = append(w.asked, a)
			return true
		}}
	return w
}

func (w *systemSSHWorld) state() (calls int, ca string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	b, _ := os.ReadFile(w.ca)
	return w.calls, string(b)
}

// With the managed sshd off (the setup-host case), a failed refresh of the
// system sshd is tried again by the clock, not only at the next change of
// the map (round-7 #204): a quiet mesh left it trusting no CA.
func TestSystemSSHRetriesWithoutMapChange(t *testing.T) {
	_, ts := enrolledSession(t)
	w := newSystemSSHWorld(t, ts, false)
	w.fail = errors.New("coordinator unreachable")
	ts.sysSSHWait = 300 * time.Millisecond
	ts.apply(testMap(1))
	<-ts.sshPoke
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ts.sshLoop(ctx)
	eventually(t, 5*time.Second, "the failed refresh", func() bool {
		calls, ca := w.state()
		return calls == 1 && strings.TrimSpace(ca) == ""
	})
	w.mu.Lock()
	w.fail = nil
	w.mu.Unlock()
	eventually(t, 5*time.Second, "the retry, with nothing poked", func() bool {
		calls, ca := w.state()
		return calls == 2 && strings.Contains(ca, "NEWCA")
	})
	never(t, 500*time.Millisecond, "refreshed again with nothing changed", func() bool { calls, _ := w.state(); return calls > 2 })
}

// The system sshd is made to listen on the address configured on the
// interface, not on the map's (round-7 #202): setting the map's may have
// failed, and sshd exits at its reload on an address the host lacks.
func TestSystemSSHListensOnConfiguredAddress(t *testing.T) {
	_, ts := enrolledSession(t)
	w := newSystemSSHWorld(t, ts, true)
	ts.dp.setFail("address", errors.New("no such device"))
	m := testMap(1)
	ts.apply(m)
	ts.mu.Lock()
	addr := ts.addr
	ts.mu.Unlock()
	if addr == m.Self.MeshIP4 {
		t.Fatalf("test setup: the map's address %v was set", addr)
	}
	ts.reconcileSSH(context.Background())
	b, _ := os.ReadFile(w.dropIn)
	w.mu.Lock()
	asked := w.asked
	w.mu.Unlock()
	if strings.Contains(string(b), m.Self.MeshIP4.String()) {
		t.Fatalf("drop-in names the map's address %v, which the interface doesn't have:\n%s", m.Self.MeshIP4, b)
	}
	for _, a := range asked {
		if a == m.Self.MeshIP4 {
			t.Fatalf("asked about the map's address: %v", asked)
		}
	}
}

// When the old user CA can't be removed, the log says so loudly, at every
// try, rather than that it trusts no CA (round-7 #202).
func TestSystemSSHStillTrustedLog(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	d, ts := enrolledSession(t)
	var logged lockedBuffer
	d.log = slog.New(slog.NewTextHandler(&logged, nil))
	w := newSystemSSHWorld(t, ts, false)
	w.fail = errors.New("coordinator unreachable")
	dir := filepath.Dir(w.ca)
	os.Chmod(dir, 0o555)
	t.Cleanup(func() { os.Chmod(dir, 0o755) })
	ts.apply(testMap(1))
	ctx := context.Background()
	ts.reconcileSSH(ctx)
	if logged.count("trusts no subspace user CA now") != 0 || logged.count("STILL TRUSTS") != 1 {
		t.Fatalf("log:\n%s", logged.b.String())
	}
	ts.sysSSHRetry = time.Time{}
	ts.reconcileSSH(ctx)
	if logged.count("STILL TRUSTS") != 2 {
		t.Fatalf("logged once only:\n%s", logged.b.String())
	}
}
