// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package sshd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/sshcert"
)

// systemWorld is a setup-host configuration in a temporary directory, as
// written for oldFQDN with --mesh-only on 100.64.0.5.
type systemWorld struct {
	dir, dropIn, ca, key, cert string
	calls, checks, reloads     int
	hostErr, checkErr          error
	noAddr                     bool   // the host has no address at all
	fqdn                       string // what the coordinator answers
	hostKey, newCert           string // this host's key line, and the last certificate answered
	mangle                     func(r *api.SSHHostResponse)
	sync                       *SystemSync
}

const oldFQDN, newFQDN = "web.cloud.mesh.example", "renamed.cloud.mesh.example"

func newSystemWorld(t *testing.T) *systemWorld {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, err := sshcert.MarshalAuthorizedKey(pub, "root@web")
	if err != nil {
		t.Fatal(err)
	}
	w := &systemWorld{dir: t.TempDir(), fqdn: newFQDN, hostKey: hostKey}
	os.Chmod(w.dir, 0o755)
	os.Mkdir(filepath.Join(w.dir, "sshd_config.d"), 0o755)
	w.dropIn = filepath.Join(w.dir, "sshd_config.d", "50-subspace.conf")
	w.ca, w.key, w.cert = filepath.Join(w.dir, "subspace_user_ca.pub"), filepath.Join(w.dir, "ssh_host_ed25519_key.pub"), filepath.Join(w.dir, "ssh_host_ed25519_key-cert.pub")
	for p, c := range map[string]string{
		w.dropIn: SystemDropInContent(w.cert, w.ca, oldFQDN, "100.64.0.5"),
		w.ca:     "ssh-ed25519 OLDCA subspace cloud user CA\n",
		w.key:    hostKey + "\n",
		w.cert:   "ssh-ed25519-cert-v01@openssh.com OLDCERT\n",
	} {
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, 0o644)
	}
	w.sync = &SystemSync{DropIn: w.dropIn, Owner: os.Getuid(),
		HostCert: func(_ context.Context, pub string) (*api.SSHHostResponse, error) {
			w.calls++
			if pub != hostKey {
				t.Errorf("host certificate asked for %q", pub)
			}
			if w.hostErr != nil {
				return nil, w.hostErr
			}
			r := hostCert(t, pub, time.Now().Add(30*24*time.Hour))
			r.FQDN, r.UserCA, w.newCert = w.fqdn, r.UserCA+" NEWCA", r.Certificate
			if w.mangle != nil {
				w.mangle(r)
			}
			return r, nil
		},
		Check:   func() error { w.checks++; return w.checkErr },
		Reload:  func() { w.reloads++ },
		HasAddr: func(a netip.Addr) bool { return !w.noAddr },
	}
	return w
}

func (w *systemWorld) read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (w *systemWorld) boundTo(t *testing.T) string {
	t.Helper()
	s, ok := parseSystemDropIn([]byte(w.read(t, w.dropIn)))
	if !ok {
		t.Fatalf("drop-in no longer reads back:\n%s", w.read(t, w.dropIn))
	}
	return s.fqdn
}

var meshAddr = netip.MustParseAddr("100.64.0.9")

// The drop-in setup-host writes reads back as written.
func TestSystemDropInRoundTrip(t *testing.T) {
	for _, listen := range []string{"", "100.64.0.5"} {
		s, ok := parseSystemDropIn([]byte(SystemDropInContent("/etc/ssh/k-cert.pub", "/etc/ssh/ca.pub", oldFQDN, listen)))
		if !ok || s != (systemSetup{certFile: "/etc/ssh/k-cert.pub", caFile: "/etc/ssh/ca.pub", fqdn: oldFQDN, listen: listen}) {
			t.Fatalf("%+v %v", s, ok)
		}
	}
	for _, other := range []string{
		"HostCertificate /etc/ssh/k-cert.pub\n",                                                              // no marker: someone else's
		systemMarker + "\nHostCertificate /etc/ssh/k-cert.pub\nTrustedUserCAKeys /etc/ssh/ca.pub\n",          // before v0.3.0: legacy
		SystemDropInContent("/etc/ssh/k-cert.pub", "/etc/ssh/ca.pub", oldFQDN, "") + "PermitRootLogin yes\n", // edited by hand
		SystemDropInContent("etc/k-cert.pub", "/etc/ssh/ca.pub", oldFQDN, ""),
	} {
		if s, ok := parseSystemDropIn([]byte(other)); ok {
			t.Errorf("managed: %+v\n%s", s, other)
		}
	}
}

// A node that was renamed or moved to another tranche: the system sshd
// follows, with the new principals, host certificate, user CA and mesh
// address (round-6 #185). One whose name is unchanged is left alone.
func TestSystemSyncFollowsRename(t *testing.T) {
	w := newSystemWorld(t)
	ctx := context.Background()
	if res, err := w.sync.Sync(ctx, oldFQDN, meshAddr); res != SystemCurrent || err != nil || w.calls != 0 || w.reloads != 0 {
		t.Fatalf("unchanged name: %v %v (calls %d, reloads %d)", res, err, w.calls, w.reloads)
	}
	res, err := w.sync.Sync(ctx, newFQDN, meshAddr)
	if res != SystemRefreshed || err != nil {
		t.Fatalf("renamed: %v %v", res, err)
	}
	if got := w.boundTo(t); got != newFQDN {
		t.Fatalf("drop-in bound to %q", got)
	}
	conf := w.read(t, w.dropIn)
	if strings.Contains(conf, oldFQDN) || !strings.Contains(conf, "ListenAddress "+meshAddr.String()+"\n") {
		t.Fatalf("drop-in:\n%s", conf)
	}
	if ca, cert := w.read(t, w.ca), w.read(t, w.cert); !strings.Contains(ca, "NEWCA") || cert != w.newCert+"\n" {
		t.Fatalf("CA %q, certificate %q", ca, cert)
	}
	if w.checks == 0 || w.reloads == 0 {
		t.Fatalf("checks %d, reloads %d", w.checks, w.reloads)
	}
	// And then it is current.
	if res, err := w.sync.Sync(ctx, newFQDN, meshAddr); res != SystemCurrent || err != nil || w.calls != 1 {
		t.Fatalf("after the refresh: %v %v (calls %d)", res, err, w.calls)
	}
}

// When the refresh can't be done the old binding goes anyway: the user CA
// file is emptied, so sshd accepts no certificate, and the next Sync tries
// again.
func TestSystemSyncDisablesOnFailure(t *testing.T) {
	ctx := context.Background()
	for name, f := range map[string]func(w *systemWorld){
		"coordinator":  func(w *systemWorld) { w.hostErr = errors.New("node is not active") },
		"another name": func(w *systemWorld) { w.fqdn = "elsewhere.cloud.mesh.example" },
		"sshd -t":      func(w *systemWorld) { w.checkErr = errors.New("bad configuration") },
		"a certificate as the CA": func(w *systemWorld) {
			w.mangle = func(r *api.SSHHostResponse) { r.UserCA = r.Certificate }
		},
		"no certificate": func(w *systemWorld) { w.mangle = func(r *api.SSHHostResponse) { r.Certificate = "" } },
		"another host's certificate": func(w *systemWorld) {
			w.mangle = func(r *api.SSHHostResponse) {
				other, _, _ := ed25519.GenerateKey(rand.Reader)
				r.Certificate = signedHostCert(t, other, time.Now(), time.Now().Add(time.Hour))
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSystemWorld(t)
			f(w)
			res, err := w.sync.Sync(ctx, newFQDN, meshAddr)
			if res != SystemDisabled || err == nil {
				t.Fatalf("%v %v", res, err)
			}
			if ca := w.read(t, w.ca); strings.TrimSpace(ca) != "" {
				t.Fatalf("user CA still trusted: %q", ca)
			}
			if w.reloads == 0 {
				t.Fatal("sshd not reloaded")
			}
			// Fixed: the next Sync, with the same name, refreshes it.
			w.hostErr, w.checkErr, w.mangle, w.fqdn = nil, nil, nil, newFQDN
			if res, err := w.sync.Sync(ctx, newFQDN, meshAddr); res != SystemRefreshed || err != nil {
				t.Fatalf("retry: %v %v", res, err)
			}
			if w.boundTo(t) != newFQDN || !strings.Contains(w.read(t, w.ca), "NEWCA") {
				t.Fatalf("after the retry:\n%s", w.read(t, w.dropIn))
			}
		})
	}
}

// Nothing is read or written through a link, nor in a directory others
// may change, and a drop-in that isn't setup-host's is left alone.
func TestSystemSyncSafeFiles(t *testing.T) {
	ctx := context.Background()

	// A link at the CA file is replaced, not written through.
	w := newSystemWorld(t)
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("keep"), 0o644)
	os.Remove(w.ca)
	os.Symlink(victim, w.ca)
	if res, err := w.sync.Sync(ctx, newFQDN, meshAddr); res != SystemRefreshed || err != nil {
		t.Fatalf("%v %v", res, err)
	}
	if fi, _ := os.Lstat(w.ca); fi.Mode()&os.ModeSymlink != 0 || w.read(t, victim) != "keep" {
		t.Fatal("wrote through the link at the CA file")
	}

	// A link at the drop-in is not read.
	w = newSystemWorld(t)
	moved := filepath.Join(w.dir, "real.conf")
	os.Rename(w.dropIn, moved)
	os.Symlink(moved, w.dropIn)
	if res, err := w.sync.Sync(ctx, newFQDN, meshAddr); res != SystemNone || err == nil || w.calls != 0 {
		t.Fatalf("drop-in behind a link: %v %v", res, err)
	}

	// A directory others may write to is not written to.
	w = newSystemWorld(t)
	os.Chmod(filepath.Dir(w.dropIn), 0o777)
	if res, err := w.sync.Sync(ctx, newFQDN, meshAddr); res != SystemNone || err == nil || w.calls != 0 {
		t.Fatalf("world-writable directory: %v %v", res, err)
	}

	// Another owner: not ours to manage.
	w = newSystemWorld(t)
	w.sync.Owner = os.Getuid() + 1
	if res, err := w.sync.Sync(ctx, newFQDN, meshAddr); res != SystemNone || err == nil || w.calls != 0 {
		t.Fatalf("file of another owner: %v %v", res, err)
	}

	// Not setup-host's drop-in, or no drop-in: nothing happens.
	w = newSystemWorld(t)
	os.WriteFile(w.dropIn, []byte("PermitRootLogin no\n"), 0o644)
	if res, err := w.sync.Sync(ctx, newFQDN, meshAddr); res != SystemNone || err != nil || w.calls != 0 {
		t.Fatalf("someone else's drop-in: %v %v", res, err)
	}
	os.Remove(w.dropIn)
	if res, err := w.sync.Sync(ctx, newFQDN, meshAddr); res != SystemNone || err != nil {
		t.Fatalf("no drop-in: %v %v", res, err)
	}
}
