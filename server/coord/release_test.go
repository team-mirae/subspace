// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/release"
)

type testSigner struct {
	ed   ed25519.PrivateKey
	ml   *mldsa.PrivateKey
	keys release.Keys
}

func newTestSigner(t *testing.T) *testSigner {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	e, _ := x509.MarshalPKIXPublicKey(ed.Public())
	m, _ := x509.MarshalPKIXPublicKey(ml.PublicKey())
	return &testSigner{ed: ed, ml: ml, keys: release.Keys{Ed25519: e, MLDSA: m}}
}

// writeRelease lays out a signed release directory with one linux/arm64 binary.
func (s *testSigner) writeRelease(t *testing.T, version string, bin []byte) string {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "linux-arm64"), 0o755)
	os.WriteFile(filepath.Join(dir, "linux-arm64", "subspace"), bin, 0o755)
	sum := sha256.Sum256(bin)
	m, _ := json.Marshal(release.Manifest{Version: version, Created: time.Now().UTC(),
		Files: []release.File{{OS: "linux", Arch: "arm64", Name: "subspace", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(bin))}}})
	ms, _ := s.ml.Sign(rand.Reader, m, &mldsa.Options{})
	os.WriteFile(filepath.Join(dir, "manifest.json"), m, 0o644)
	os.WriteFile(filepath.Join(dir, "manifest.sig.ed25519"), ed25519.Sign(s.ed, m), 0o644)
	os.WriteFile(filepath.Join(dir, "manifest.sig.mldsa65"), ms, 0o644)
	return dir
}

func TestReleasePublishAndServe(t *testing.T) {
	w := setup(t)
	s, other := newTestSigner(t), newTestSigner(t)
	w.c.ReleaseDir, w.c.ReleaseKeys = t.TempDir(), &s.keys
	n := w.enroll("mac", "core")

	// Nothing published yet.
	if code := post(t, n.client, w.srv.URL+api.PathRelease, struct{}{}, nil); code != http.StatusNotFound {
		t.Fatalf("no release: %d", code)
	}

	// Refused: signed by the wrong key, or a binary that doesn't match.
	if _, err := w.c.PublishRelease(other.writeRelease(t, "v0.2.0", []byte("bin"))); err == nil {
		t.Fatal("published a release signed by another key")
	}
	bad := s.writeRelease(t, "v0.2.0", []byte("bin"))
	os.WriteFile(filepath.Join(bad, "linux-arm64", "subspace"), []byte("evil"), 0o755)
	if _, err := w.c.PublishRelease(bad); err == nil {
		t.Fatal("published a release whose binary doesn't match")
	}
	if v, cur := w.c.Releases(); len(v) != 0 || cur != "" {
		t.Fatalf("a refused release left files: %v %q", v, cur)
	}

	bin := bytes.Repeat([]byte("subspace v0.2.0 "), 1000)
	if _, err := w.c.PublishRelease(s.writeRelease(t, "v0.2.0", bin)); err != nil {
		t.Fatal(err)
	}
	var rr api.ReleaseResponse
	if code := post(t, n.client, w.srv.URL+api.PathRelease, struct{}{}, &rr); code != 200 {
		t.Fatalf("release: %d", code)
	}
	m, err := release.Verify(rr.Signed, s.keys)
	if err != nil || m.Version != "v0.2.0" {
		t.Fatalf("served release: %v %v", m, err)
	}
	get := func(c *http.Client, path string) (int, []byte) {
		resp, err := c.Get(w.srv.URL + api.PathReleaseFiles + path)
		if err != nil {
			return 0, nil
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	if code, b := get(n.client, "v0.2.0/linux-arm64/subspace"); code != 200 || !bytes.Equal(b, bin) {
		t.Fatalf("download: %d, %d bytes", code, len(b))
	}
	for _, p := range []string{"v0.2.0/linux-arm64/manifest.json", "v0.2.0/..%2f..%2fcurrent/subspace", "dev/linux-arm64/subspace", "v0.2.0/linux-amd64/subspace"} {
		if code, _ := get(n.client, p); code == 200 {
			t.Errorf("served %s", p)
		}
	}
	// Only enrolled nodes may download.
	if code, _ := get(w.srv.Client(), "v0.2.0/linux-arm64/subspace"); code != http.StatusUnauthorized {
		t.Fatalf("anonymous download: %d", code)
	}

	// A newer release becomes current; the old one can be offered again.
	if _, err := w.c.PublishRelease(s.writeRelease(t, "v0.2.1", []byte("bin2"))); err != nil {
		t.Fatal(err)
	}
	if v, cur := w.c.Releases(); len(v) != 2 || v[0] != "v0.2.1" || cur != "v0.2.1" {
		t.Fatalf("releases %v current %s", v, cur)
	}
	if err := w.c.SetCurrentRelease("v0.2.0"); err != nil {
		t.Fatal(err)
	}
	if err := w.c.SetCurrentRelease("v9.9.9"); err == nil {
		t.Fatal("offered an unpublished release")
	}
}
