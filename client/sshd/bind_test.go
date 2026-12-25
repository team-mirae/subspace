// SPDX-License-Identifier: BSD-2-Clause

package sshd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/sshcert"
)

// Finding #12: the managed sshd accepts only certificates issued for this
// node (principal login@fqdn).
func TestConfigBindsPrincipals(t *testing.T) {
	o := ConfigOptions{Dir: "/var/lib/subspace/sshd", Addr: netip.MustParseAddr("10.96.0.2"), Port: 41822, FQDN: "web1.core.mesh.test"}
	got := Config(o)
	for _, want := range []string{
		"\nAuthorizedPrincipalsCommand " + echoBin() + " %u@web1.core.mesh.test\n",
		"\nAuthorizedPrincipalsCommandUser nobody\n",
		"\nTrustedUserCAKeys /var/lib/subspace/sshd/user_ca.pub\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("config lacks %q:\n%s", want, got)
		}
	}
	// A cert from an older coordinator (plain-login certificates): no binding.
	o.FQDN = ""
	if strings.Contains(Config(o), "AuthorizedPrincipalsCommand") {
		t.Fatal("binding without an FQDN")
	}
}

func TestEchoBin(t *testing.T) {
	b := echoBin()
	fi, err := os.Stat(b)
	if err != nil || fi.Mode()&0o022 != 0 {
		t.Fatalf("%s: %v %v", b, fi, err)
	}
}

func TestValidFQDN(t *testing.T) {
	for _, ok := range []string{"a.core.mesh", "web-1.core.subspace.example.com"} {
		if !validFQDN(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"", "A.core", "a b", "a\nAuthorizedKeysFile /tmp/x", "a..b", ".a", "a.", "a%u", "a/b"} {
		if validFQDN(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestDropInLegacy(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "50-subspace.conf")
	if dropInLegacy(p) {
		t.Fatal("missing drop-in reported legacy")
	}
	os.WriteFile(p, []byte("HostCertificate /x\nTrustedUserCAKeys /y\n"), 0o644)
	if !dropInLegacy(p) {
		t.Fatal("old drop-in not reported legacy")
	}
	os.WriteFile(p, []byte("HostCertificate /x\nTrustedUserCAKeys /y\n"+strings.Join(PrincipalsDirectives("a.core.mesh"), "\n")+"\n"), 0o644)
	if dropInLegacy(p) {
		t.Fatal("bound drop-in reported legacy")
	}
}

// The end of a cached certificate, of one that never ends too, is a time
// that can be compared and written as JSON, which the status is.
func TestCachedCertEnd(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	pubLine, _ := sshcert.MarshalAuthorizedKey(pub, "host")
	caLine, _ := sshcert.MarshalAuthorizedKey(ca.Public(), "ca")
	now := time.Now()
	for _, v := range []uint64{uint64(now.Add(time.Hour).Unix()), 253402300800, 1 << 40, 1<<63 - 1, 1 << 63, sshcert.Forever} {
		c := &sshcert.Certificate{Key: pub, Serial: 1, Type: sshcert.HostCert, KeyID: "test", ValidPrincipals: []string{"n.core.mesh.test"}, ValidBefore: v}
		if err := sshcert.Sign(c, ca); err != nil {
			t.Fatal(err)
		}
		line, err := c.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		m := &Manager{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Enrollment: "e1"}
		for name, b := range map[string]string{"enrollment": "e1", "tranche": "core", "user_ca.pub": caLine, "ssh_host_ed25519_key-cert.pub": string(line)} {
			if err := os.WriteFile(m.path(name), []byte(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		m.loadCachedCert(pubLine)
		if _, err := m.certUntil.MarshalJSON(); err != nil || !m.certUntil.After(now) {
			t.Errorf("a certificate valid before %d ends %v (%v)", v, m.certUntil, err)
		}
	}
}

// The binding name comes from the host certificate response, is cached
// with the certificate, and a rename fetches a new certificate.
func TestManagerFQDN(t *testing.T) {
	fakeSSHD(t)
	fqdn := "n.core.mesh.test"
	fetches := 0
	m := &Manager{Dir: filepath.Join(t.TempDir(), "sshd"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Enrollment: "e1",
		HostCert: func(_ context.Context, pub string) (*api.SSHHostResponse, error) {
			fetches++
			r := hostCert(t, pub, time.Now().Add(30*24*time.Hour))
			r.FQDN = fqdn
			return r, nil
		}}
	ctx := context.Background()
	want := Want{On: true, Addr: loopback, Tranche: "core", FQDN: fqdn}
	cfg := func() string { b, _ := os.ReadFile(filepath.Join(m.Dir, "sshd_config")); return string(b) }
	m.Reconcile(ctx, want)
	if !strings.Contains(cfg(), " %u@n.core.mesh.test\n") || fetches != 1 {
		t.Fatalf("%d fetches, config:\n%s", fetches, cfg())
	}
	m.Reconcile(ctx, want)
	if fetches != 1 {
		t.Fatal("steady state refetched")
	}
	fqdn = "renamed.core.mesh.test"
	want.FQDN = fqdn
	m.Reconcile(ctx, want)
	if !strings.Contains(cfg(), " %u@renamed.core.mesh.test\n") || fetches != 2 {
		t.Fatalf("after rename: %d fetches, config:\n%s", fetches, cfg())
	}
	m.Stop()
	// A restarted daemon keeps the binding of its cached certificate.
	m2 := &Manager{Dir: m.Dir, Log: m.Log, HostCert: m.HostCert, Enrollment: m.Enrollment}
	pubLine, err := m2.hostKey()
	if err != nil {
		t.Fatal(err)
	}
	m2.loadCachedCert(pubLine)
	if m2.bindFQDN != "renamed.core.mesh.test" || m2.certFQDN != m2.bindFQDN {
		t.Fatalf("cached binding %q/%q", m2.bindFQDN, m2.certFQDN)
	}
	// A bad name from the coordinator counts as a failed fetch and never
	// reaches sshd_config. At a renewal the cached certificate serves on,
	// under the name it has.
	fqdn = "x\nAuthorizedKeysFile /tmp/keys"
	m2.certUntil = time.Now().Add(time.Hour) // due
	m2.Reconcile(ctx, want)
	if in := m2.Info(); in.State != "running" || strings.Contains(cfg(), "/tmp/keys") || !strings.Contains(cfg(), " %u@renamed.core.mesh.test\n") {
		t.Fatalf("bad FQDN at a renewal: %+v\n%s", in, cfg())
	}
	// With the node under another name by now, there is nothing to serve
	// on: the certificate at hand binds logins to the old name.
	m2.Reconcile(ctx, Want{On: true, Addr: loopback, Tranche: "core", FQDN: "other.core.mesh.test"})
	if in := m2.Info(); in.State != "error" || in.Port != 0 || !strings.Contains(in.Error, "bad host name") || fileExists(filepath.Join(m.Dir, "user_ca.pub")) {
		t.Fatalf("bad FQDN after a rename: %+v", in)
	}
	m2.Stop()
	m3 := &Manager{Dir: filepath.Join(t.TempDir(), "sshd"), Log: m.Log, HostCert: m.HostCert}
	m3.Reconcile(ctx, want)
	if in := m3.Info(); in.State != "error" || !strings.Contains(in.Error, "bad host name") {
		t.Fatalf("bad FQDN without a cached cert: %+v", in)
	}
}
