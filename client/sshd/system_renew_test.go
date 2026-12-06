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
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/sshcert"
)

// signedHostCert is a host certificate line for pub, valid from after to
// before.
func signedHostCert(t *testing.T, pub ed25519.PublicKey, after, before time.Time) string {
	t.Helper()
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	c := &sshcert.Certificate{Key: pub, Serial: 1, Type: sshcert.HostCert, KeyID: "test", ValidPrincipals: []string{oldFQDN},
		ValidAfter: uint64(after.Unix()), ValidBefore: uint64(before.Unix())}
	if err := sshcert.Sign(c, ca); err != nil {
		t.Fatal(err)
	}
	line, _ := c.Marshal()
	return strings.TrimSpace(string(line))
}

// renewWorld is a systemWorld bound to oldFQDN already, with a real host
// key and a host certificate of 30 days, issued ago before now; the
// coordinator answers with a certificate of 30 days from now for that key.
func renewWorld(t *testing.T, ago time.Duration) (*systemWorld, ed25519.PublicKey, string) {
	t.Helper()
	w := newSystemWorld(t)
	w.fqdn = oldFQDN
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	keyLine, _ := sshcert.MarshalAuthorizedKey(pub, "root@web")
	issued := time.Now().Add(-ago)
	old := signedHostCert(t, pub, issued, issued.Add(30*24*time.Hour))
	os.WriteFile(w.key, []byte(keyLine), 0o644)
	os.WriteFile(w.cert, []byte(old+"\n"), 0o644)
	certFor := pub
	w.sync.HostCert = func(_ context.Context, got string) (*api.SSHHostResponse, error) {
		w.calls++
		if got != strings.TrimSpace(keyLine) {
			t.Errorf("host certificate asked for %q", got)
		}
		if w.hostErr != nil {
			return nil, w.hostErr
		}
		return &api.SSHHostResponse{Certificate: signedHostCert(t, certFor, time.Now(), time.Now().Add(30*24*time.Hour)),
			UserCA: "ssh-ed25519 NEWCA subspace cloud user CA", FQDN: w.fqdn}, nil
	}
	return w, pub, old
}

var oldListen = netip.MustParseAddr("100.64.0.5")

// The system sshd's host certificate is renewed before it ends, not only
// on a rename (round-7 #202): Next says when, and a Sync then renews it,
// leaving the binding and the user CA as they are.
func TestSystemSyncRenewsHostCert(t *testing.T) {
	ctx := context.Background()

	// Issued a day ago: not due; Next is 7 days before its end.
	w, _, old := renewWorld(t, 24*time.Hour)
	if res, err := w.sync.Sync(ctx, oldFQDN, oldListen); res != SystemCurrent || err != nil || w.calls != 0 {
		t.Fatalf("fresh certificate: %v %v (calls %d)", res, err, w.calls)
	}
	want := time.Now().Add(-24*time.Hour + 23*24*time.Hour)
	if d := w.sync.Next().Sub(want); d < -time.Minute || d > time.Minute {
		t.Fatalf("Next %v, want about %v", w.sync.Next(), want)
	}
	if w.read(t, w.cert) != old+"\n" {
		t.Fatal("a certificate that isn't due was replaced")
	}

	// Issued 25 days ago: due (5 days left).
	w, _, old = renewWorld(t, 25*24*time.Hour)
	caBefore, confBefore := w.read(t, w.ca), w.read(t, w.dropIn)
	res, err := w.sync.Sync(ctx, oldFQDN, oldListen)
	if res != SystemCertRenewed || err != nil || w.calls != 1 {
		t.Fatalf("due certificate: %v %v (calls %d)", res, err, w.calls)
	}
	if got := w.read(t, w.cert); got == old+"\n" || !strings.HasPrefix(got, "ssh-ed25519-cert-v01@openssh.com ") {
		t.Fatalf("certificate after the renewal: %q", got)
	}
	if w.read(t, w.ca) != caBefore || w.read(t, w.dropIn) != confBefore {
		t.Fatal("a renewal changed the user CA or the drop-in")
	}
	if w.checks != 1 || w.reloads != 1 {
		t.Fatalf("checks %d, reloads %d", w.checks, w.reloads)
	}
	if next := w.sync.Next(); time.Until(next) < 22*24*time.Hour {
		t.Fatalf("Next after the renewal %v", next)
	}
	if res, err := w.sync.Sync(ctx, oldFQDN, oldListen); res != SystemCurrent || err != nil || w.calls != 1 {
		t.Fatalf("after the renewal: %v %v (calls %d)", res, err, w.calls)
	}
}

// A renewal that fails, or brings a certificate that won't do, leaves
// everything as it is: the certificate in place serves until it ends.
func TestSystemSyncRenewalFailure(t *testing.T) {
	ctx := context.Background()
	for name, f := range map[string]func(w *systemWorld){
		"coordinator":  func(w *systemWorld) { w.hostErr = errors.New("coordinator unreachable") },
		"another name": func(w *systemWorld) { w.fqdn = newFQDN },
		"sshd -t":      func(w *systemWorld) { w.checkErr = errors.New("bad certificate") },
		"another key": func(w *systemWorld) {
			other, _, _ := ed25519.GenerateKey(rand.Reader)
			hc := w.sync.HostCert
			w.sync.HostCert = func(ctx context.Context, pub string) (*api.SSHHostResponse, error) {
				r, err := hc(ctx, pub)
				if err == nil {
					r.Certificate = signedHostCert(t, other, time.Now(), time.Now().Add(30*24*time.Hour))
				}
				return r, err
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, _, old := renewWorld(t, 25*24*time.Hour)
			ca := w.read(t, w.ca)
			f(w)
			res, err := w.sync.Sync(ctx, oldFQDN, oldListen)
			if res != SystemCurrent || err == nil {
				t.Fatalf("%v %v", res, err)
			}
			if w.read(t, w.cert) != old+"\n" || w.read(t, w.ca) != ca {
				t.Fatal("a failed renewal changed the certificate or the user CA")
			}
		})
	}
}

// A --mesh-only drop-in is not pointed at an address this host lacks
// (round-7 #202): sshd would exit at the reload. The old binding goes all
// the same (the user CA is emptied), without a rewrite or a reload.
func TestSystemSyncListenAddressMissing(t *testing.T) {
	w := newSystemWorld(t)
	w.noAddr = true
	conf := w.read(t, w.dropIn)
	res, err := w.sync.Sync(context.Background(), newFQDN, meshAddr)
	if res != SystemDisabled || err == nil || !strings.Contains(err.Error(), "not configured on this host") {
		t.Fatalf("%v %v", res, err)
	}
	if strings.TrimSpace(w.read(t, w.ca)) != "" {
		t.Fatal("the old user CA is still trusted")
	}
	if w.read(t, w.dropIn) != conf || w.reloads != 0 || w.calls != 0 {
		t.Fatalf("drop-in rewritten or sshd reloaded (reloads %d, calls %d):\n%s", w.reloads, w.calls, w.read(t, w.dropIn))
	}

	// No address configured yet (invalid): the one in the drop-in is kept,
	// if the host has it.
	w = newSystemWorld(t)
	var asked []string
	w.sync.HasAddr = func(a netip.Addr) bool { asked = append(asked, a.String()); return true }
	if res, err := w.sync.Sync(context.Background(), newFQDN, netip.Addr{}); res != SystemRefreshed || err != nil {
		t.Fatalf("no address: %v %v", res, err)
	}
	if !strings.Contains(w.read(t, w.dropIn), "ListenAddress 100.64.0.5\n") || len(asked) != 1 || asked[0] != "100.64.0.5" {
		t.Fatalf("asked about %v; drop-in:\n%s", asked, w.read(t, w.dropIn))
	}
}

// When the user CA file can't be emptied, the result says the old CA is
// still trusted, not that it is disabled (round-7 #202).
func TestSystemSyncStillTrusted(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	w := newSystemWorld(t)
	w.hostErr = errors.New("coordinator unreachable")
	os.Chmod(w.dir, 0o555) // where the user CA file is
	t.Cleanup(func() { os.Chmod(w.dir, 0o755) })
	res, err := w.sync.Sync(context.Background(), newFQDN, meshAddr)
	if res != SystemStillTrusted || err == nil || !strings.Contains(err.Error(), "could not be emptied") {
		t.Fatalf("%v %v", res, err)
	}
	if !strings.Contains(w.read(t, w.ca), "OLDCA") {
		t.Fatal("test setup: the CA was emptied after all")
	}

	// Already empty and still not writable: disabled, as it is.
	os.Chmod(w.dir, 0o755)
	os.WriteFile(w.ca, nil, 0o644)
	os.Chmod(w.dir, 0o555)
	if res, err := w.sync.Sync(context.Background(), newFQDN, meshAddr); res != SystemDisabled || err == nil {
		t.Fatalf("empty CA: %v %v", res, err)
	}
}
