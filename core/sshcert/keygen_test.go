// SPDX-License-Identifier: BSD-2-Clause

package sshcert

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Interop with the system OpenSSH ssh-keygen (an OS hook, docs/spec.md §1).
// Skipped when ssh-keygen is not installed.

func keygen(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	return p
}

func runKeygen(t *testing.T, bin string, args ...string) string {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "TZ=UTC")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestKeygenDisplaysOurCert: ssh-keygen -L parses our certificate and shows
// the fields we set.
func TestKeygenDisplaysOurCert(t *testing.T) {
	bin := keygen(t)
	dir := t.TempDir()
	_, caKey, _ := ed25519.GenerateKey(rand.Reader)
	_, userKey, _ := ed25519.GenerateKey(rand.Reader)
	after := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	c := &Certificate{
		Key:             userKey.Public(),
		Serial:          1234567890123,
		Type:            UserCert,
		KeyID:           "user=alice node=laptop tranche=core req=r-1",
		ValidPrincipals: []string{"alice", "deploy"},
		ValidAfter:      uint64(after.Unix()),
		ValidBefore:     uint64(after.Add(5 * time.Minute).Unix()),
		CriticalOptions: map[string]string{
			OptionForceCommand:  "/usr/bin/uptime -p",
			OptionSourceAddress: "10.96.0.0/16,10.97.1.2/32",
		},
		Extensions: map[string]string{ExtPermitPTY: "", ExtPermitPortForwarding: "", ExtPermitAgentForwarding: ""},
	}
	if err := Sign(c, caKey); err != nil {
		t.Fatal(err)
	}
	line, _ := c.Marshal()
	path := filepath.Join(dir, "user-cert.pub")
	writeFile(t, path, line)
	out := runKeygen(t, bin, "-L", "-f", path)
	t.Logf("ssh-keygen -L:\n%s", out)
	caFP := Fingerprint(mustBlob(caKey.Public()))
	for _, want := range []string{
		"Type: ssh-ed25519-cert-v01@openssh.com user certificate",
		"Signing CA: ED25519 " + caFP + " (using ssh-ed25519)",
		`Key ID: "user=alice node=laptop tranche=core req=r-1"`,
		"Serial: 1234567890123",
		"Valid: from 2026-11-20T10:00:00 to 2026-11-20T10:05:00",
		"\n                alice\n                deploy\n",
		"force-command /usr/bin/uptime -p",
		"source-address 10.96.0.0/16,10.97.1.2/32",
		"Extensions: \n                permit-agent-forwarding\n                permit-port-forwarding\n                permit-pty\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("ssh-keygen -L output lacks %q", want)
		}
	}

	// Host certificate, forever validity.
	h := &Certificate{Key: userKey.Public(), Type: HostCert, KeyID: "host web1",
		ValidPrincipals: []string{"web1.core.subspace.teammirae.dev"}, ValidBefore: Forever}
	if err := Sign(h, caKey); err != nil {
		t.Fatal(err)
	}
	hl, _ := h.Marshal()
	writeFile(t, path, hl)
	out = runKeygen(t, bin, "-L", "-f", path)
	for _, want := range []string{"host certificate", "Valid: forever", "web1.core.subspace.teammirae.dev", "Critical Options: (none)", "Extensions: (none)"} {
		if !strings.Contains(out, want) {
			t.Errorf("host cert: ssh-keygen -L output lacks %q:\n%s", want, out)
		}
	}

	// ECDSA P-256 subject key.
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e := &Certificate{Key: &ek.PublicKey, Type: UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: Forever}
	if err := Sign(e, caKey); err != nil {
		t.Fatal(err)
	}
	el, _ := e.Marshal()
	writeFile(t, path, el)
	out = runKeygen(t, bin, "-L", "-f", path)
	if !strings.Contains(out, "Type: ecdsa-sha2-nistp256-cert-v01@openssh.com user certificate") {
		t.Errorf("ecdsa cert: ssh-keygen -L output:\n%s", out)
	}
}

// TestKeygenSignedCertVerifies: certificates made by ssh-keygen -s parse,
// re-marshal byte-identically and verify against the CA's .pub file.
func TestKeygenSignedCertVerifies(t *testing.T) {
	bin := keygen(t)
	// Older ssh-keygen (OpenSSH < 8.6) rejects the explicit "Z" suffix and
	// reads -V times as local time; pin the zone so both read UTC.
	t.Setenv("TZ", "UTC")
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca")
	runKeygen(t, bin, "-q", "-t", "ed25519", "-N", "", "-C", "test ca", "-f", ca)
	for _, kt := range []string{"ed25519", "ecdsa"} {
		user := filepath.Join(dir, "user-"+kt)
		runKeygen(t, bin, "-q", "-t", kt, "-b", map[string]string{"ed25519": "256", "ecdsa": "256"}[kt], "-N", "", "-f", user)
		runKeygen(t, bin, "-q", "-s", ca, "-I", "made by ssh-keygen", "-n", "alice,bob", "-z", "99",
			"-V", "20260101000000:20270101000000", "-O", "force-command=/bin/echo hi",
			"-O", "source-address=10.0.0.0/8", "-O", "no-x11-forwarding", user+".pub")
		raw, err := os.ReadFile(user + "-cert.pub")
		if err != nil {
			t.Fatal(err)
		}
		c, err := Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", kt, err)
		}
		caLine, _ := os.ReadFile(ca + ".pub")
		caPub, comment, err := ParseAuthorizedKey(caLine)
		if err != nil || comment != "test ca" {
			t.Fatal(err, comment)
		}
		now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		if err := c.Verify(caPub.(ed25519.PublicKey), now, "bob", UserCert); err != nil {
			t.Fatalf("%s: %v", kt, err)
		}
		if c.Serial != 99 || c.KeyID != "made by ssh-keygen" || c.CriticalOptions[OptionForceCommand] != "/bin/echo hi" ||
			c.CriticalOptions[OptionSourceAddress] != "10.0.0.0/8" {
			t.Fatalf("%s: fields: %+v", kt, c)
		}
		if _, ok := c.Extensions[ExtPermitX11Forwarding]; ok || len(c.Extensions) != 4 {
			t.Fatalf("%s: extensions %v", kt, c.Extensions)
		}
		if err := c.Verify(caPub.(ed25519.PublicKey), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "bob", UserCert); err == nil {
			t.Fatal("expired ssh-keygen cert verified")
		}
		// Byte-identical re-marshal (ssh-keygen appends the key comment).
		out, _ := c.Marshal()
		if strings.Fields(string(raw))[1] != strings.Fields(string(out))[1] {
			t.Fatalf("%s: re-marshal differs", kt)
		}
		// ssh-keygen and we agree on the subject key fingerprint.
		pubLine, _ := os.ReadFile(user + ".pub")
		pub, _, err := ParseAuthorizedKey(pubLine)
		if err != nil {
			t.Fatal(err)
		}
		fp := runKeygen(t, bin, "-l", "-E", "sha256", "-f", user+".pub")
		if !strings.Contains(fp, Fingerprint(mustBlob(pub))) {
			t.Fatalf("fingerprint mismatch: %s vs %s", fp, Fingerprint(mustBlob(pub)))
		}
	}

	// ssh-keygen's unencrypted private key parses and matches its .pub.
	pemBytes, _ := os.ReadFile(ca)
	k, comment, err := ParsePrivateKey(pemBytes)
	if err != nil || comment != "test ca" {
		t.Fatal(err, comment)
	}
	caLine, _ := os.ReadFile(ca + ".pub")
	caPub, _, _ := ParseAuthorizedKey(caLine)
	if !caPub.(ed25519.PublicKey).Equal(k.Public()) {
		t.Fatal("private key does not match ca.pub")
	}
}

// TestKeygenAcceptsOurPrivateKey: ssh-keygen -y derives the right public key
// from our private key file, and ssh-keygen -s can sign with it as a CA.
func TestKeygenAcceptsOurPrivateKey(t *testing.T) {
	bin := keygen(t)
	dir := t.TempDir()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	pemBytes, err := MarshalPrivateKey(k, "ephemeral subspace key")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "key")
	writeFile(t, path, pemBytes)
	out := strings.TrimSpace(runKeygen(t, bin, "-y", "-f", path))
	want, _ := MarshalAuthorizedKey(k.Public(), "ephemeral subspace key")
	// OpenSSH < 8.x prints no comment with -y; the key itself must match.
	if f, w := strings.Fields(out), strings.Fields(want); len(f) < 2 || f[0] != w[0] || f[1] != w[1] {
		t.Fatalf("ssh-keygen -y: %q, want %q", out, want)
	}
	// Use it as a CA in ssh-keygen and verify the result here.
	_, subj, _ := ed25519.GenerateKey(rand.Reader)
	subjLine, _ := MarshalAuthorizedKey(subj.Public(), "")
	writeFile(t, filepath.Join(dir, "subj.pub"), []byte(subjLine+"\n"))
	runKeygen(t, bin, "-q", "-s", path, "-h", "-I", "h", "-n", "web1.core.subspace.test", filepath.Join(dir, "subj.pub"))
	raw, _ := os.ReadFile(filepath.Join(dir, "subj-cert.pub"))
	c, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(k.Public().(ed25519.PublicKey), time.Now(), "web1.core.subspace.test", HostCert); err != nil {
		t.Fatal(err)
	}
}
