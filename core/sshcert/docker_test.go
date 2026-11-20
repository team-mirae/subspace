// SPDX-License-Identifier: BSD-2-Clause

package sshcert

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestDockerLogin is the end-to-end check of docs/spec.md §7: a real sshd
// (Debian, in Docker) that trusts only our user CA and presents a host cert
// from our host CA, and the system ssh client logging in with our user cert
// and an @cert-authority known_hosts line under StrictHostKeyChecking=yes.
//
// It needs Docker and network access for the first image build, so it runs
// only when SUBSPACE_SSHCERT_DOCKER=1; use testdata/interop.sh.
func TestDockerLogin(t *testing.T) {
	if os.Getenv("SUBSPACE_SSHCERT_DOCKER") != "1" {
		t.Skip("set SUBSPACE_SSHCERT_DOCKER=1 (or run testdata/interop.sh)")
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal("ssh client not installed")
	}
	name := os.Getenv("SUBSPACE_SSHCERT_CONTAINER")
	if name == "" {
		name = "subspace-sshcert-interop"
	}
	const image = "subspace-sshcert-interop"
	const hostName = "web1.core.subspace.test"
	const hostPattern = "*.core.subspace.test"

	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	docker("build", "-q", "-t", image, "testdata")

	newKey := func() ed25519.PrivateKey { _, k, _ := ed25519.GenerateKey(rand.Reader); return k }
	coreUserCA, coreHostCA := newKey(), newKey()
	edgeUserCA, edgeHostCA := newKey(), newKey()

	// Server side: host key, host cert from the core host CA, core user CA.
	srv := t.TempDir()
	hostKey := newKey()
	hostPEM, err := MarshalPrivateKey(hostKey, "web1 host key")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(srv, "host_ed25519"), hostPEM)
	hc := &Certificate{Key: hostKey.Public(), Serial: 1, Type: HostCert, KeyID: "host=web1 tranche=core",
		ValidPrincipals: []string{hostName}, ValidAfter: uint64(time.Now().Add(-time.Hour).Unix()),
		ValidBefore: uint64(time.Now().Add(24 * time.Hour).Unix())}
	if err := Sign(hc, coreHostCA); err != nil {
		t.Fatal(err)
	}
	hcLine, _ := hc.Marshal()
	writeFile(t, filepath.Join(srv, "host_ed25519-cert.pub"), hcLine)
	caLine, _ := TrustedUserCAKeysLine(coreUserCA.Public().(ed25519.PublicKey), "subspace core user CA")
	writeFile(t, filepath.Join(srv, "user_ca.pub"), []byte(caLine+"\n"))

	exec.Command("docker", "rm", "-f", name).Run()
	docker("create", "--name", name, "-p", "127.0.0.1::22", image)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Logf("sshd log:\n%s", out)
		}
		exec.Command("docker", "rm", "-f", name).Run()
	})
	docker("cp", srv+"/.", name+":/etc/ssh/subspace/")
	docker("start", name)
	addr := docker("port", name, "22/tcp")
	addr = strings.Split(addr, "\n")[0]
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("docker port: %q", addr)
	}
	waitBanner(t, "127.0.0.1:"+port)

	// Client side.
	cli := t.TempDir()
	knownHosts := func(ca ed25519.PrivateKey) string {
		p := filepath.Join(cli, "known_hosts")
		l, err := KnownHostsCALine(hostPattern, ca.Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, p, []byte(l+"\n"))
		return p
	}
	userKey := newKey()
	keyPEM, _ := MarshalPrivateKey(userKey, "ephemeral")
	keyPath := filepath.Join(cli, "id")
	writeFile(t, keyPath, keyPEM)
	var critical map[string]string // critical options of the next userCert
	userCert := func(ca ed25519.PrivateKey, principal string, after, before time.Time) string {
		c := &Certificate{Key: userKey.Public(), Serial: 7, Type: UserCert,
			KeyID:           "user=alice node=mac tranche=core req=test",
			ValidPrincipals: []string{principal}, ValidAfter: uint64(after.Unix()), ValidBefore: uint64(before.Unix()),
			CriticalOptions: critical, Extensions: DefaultUserExtensions()}
		if err := Sign(c, ca); err != nil {
			t.Fatal(err)
		}
		line, _ := c.Marshal()
		p := filepath.Join(cli, "id-cert.pub")
		writeFile(t, p, line)
		return p
	}
	ssh := func(certPath, khPath, alias string) (string, error) {
		before, _ := os.ReadFile(khPath)
		cmd := exec.Command(sshBin, "-F", "/dev/null", "-p", port,
			"-i", keyPath, "-o", "CertificateFile="+certPath,
			"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
			"-o", "UserKnownHostsFile="+khPath, "-o", "GlobalKnownHostsFile=/dev/null",
			"-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias="+alias, "-o", "CheckHostIP=no",
			"-o", "BatchMode=yes", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
			"-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
			"alice@127.0.0.1", "echo ok $(id -un)")
		out, err := cmd.CombinedOutput()
		after, _ := os.ReadFile(khPath)
		if !bytes.Equal(before, after) {
			t.Errorf("ssh modified known_hosts")
		}
		if strings.Contains(string(out), "authenticity of host") {
			t.Errorf("TOFU prompt: %s", out)
		}
		return strings.TrimSpace(string(out)), err
	}

	now := time.Now()
	fiveMin := func(ca ed25519.PrivateKey, principal string) string {
		return userCert(ca, principal, now.Add(-time.Minute), now.Add(5*time.Minute))
	}

	alice := TargetPrincipal("alice", hostName) // the only principal sshd accepts for alice
	out, err := ssh(fiveMin(coreUserCA, alice), knownHosts(coreHostCA), hostName)
	if err != nil || out != "ok alice" {
		t.Fatalf("login failed: %v: %s", err, out)
	}
	t.Logf("PASS login with 5-minute user cert (principal %s) + @cert-authority host cert: %q", alice, out)
	critical = map[string]string{OptionSourceAddress: "0.0.0.0/0,::/0"}
	if out, err := ssh(fiveMin(coreUserCA, alice), knownHosts(coreHostCA), hostName); err != nil || out != "ok alice" {
		t.Fatalf("login with a matching source-address failed: %v: %s", err, out)
	}
	critical = nil

	fail := func(what, certPath, khPath, alias, wantErr string) {
		t.Helper()
		out, err := ssh(certPath, khPath, alias)
		if err == nil {
			t.Errorf("%s: login succeeded: %s", what, out)
			return
		}
		if !strings.Contains(out, wantErr) {
			t.Errorf("%s: unexpected error output: %s", what, out)
			return
		}
		t.Logf("PASS %s rejected: %s", what, lastLine(out))
	}
	fail("expired user cert", userCert(coreUserCA, alice, now.Add(-20*time.Minute), now.Add(-10*time.Minute)),
		knownHosts(coreHostCA), hostName, "Permission denied")
	fail("not-yet-valid user cert", userCert(coreUserCA, alice, now.Add(10*time.Minute), now.Add(20*time.Minute)),
		knownHosts(coreHostCA), hostName, "Permission denied")
	fail("wrong principal", fiveMin(coreUserCA, TargetPrincipal("bob", hostName)), knownHosts(coreHostCA), hostName, "Permission denied")
	fail("principal for another host (target binding)", fiveMin(coreUserCA, TargetPrincipal("alice", "web2.core.subspace.test")), knownHosts(coreHostCA), hostName, "Permission denied")
	fail("plain login principal (target binding)", fiveMin(coreUserCA, "alice"), knownHosts(coreHostCA), hostName, "Permission denied")
	critical = map[string]string{OptionSourceAddress: "192.0.2.1/32"}
	fail("source-address excluding the client", fiveMin(coreUserCA, alice), knownHosts(coreHostCA), hostName, "Permission denied")
	critical = nil
	fail("user cert from another tranche's CA", fiveMin(edgeUserCA, alice), knownHosts(coreHostCA), hostName, "Permission denied")
	fail("host cert not from the pinned host CA", fiveMin(coreUserCA, alice), knownHosts(edgeHostCA), hostName, "Host key verification failed")
	fail("host cert for a different host name", fiveMin(coreUserCA, alice), knownHosts(coreHostCA), "web2.core.subspace.test", "Host key verification failed")

	logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
	for _, l := range strings.Split(string(logs), "\n") {
		if strings.Contains(l, "Accepted publickey") {
			t.Logf("sshd: %s", strings.TrimSpace(l))
		}
	}
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

func waitBanner(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 8)
			n, _ := c.Read(buf)
			c.Close()
			if strings.HasPrefix(string(buf[:n]), "SSH-2.0") {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("sshd at %s did not come up", addr)
}
