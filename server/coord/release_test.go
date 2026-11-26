// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"compress/gzip"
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
	"slices"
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

// Release binaries are served gzip-compressed to clients that take it
// (finding G3): the copy is made, and checked against the manifest, when
// the release is published. What the node verifies is always the decoded
// file.
func TestReleaseServedCompressed(t *testing.T) {
	w := setup(t)
	s := newTestSigner(t)
	w.c.ReleaseDir, w.c.ReleaseKeys = t.TempDir(), &s.keys
	n := w.enroll("mac", "core")
	bin := bytes.Repeat([]byte("subspace v0.5.8 release binary "), 4000) // 124 kB, compressible like a binary's text
	if _, err := w.c.PublishRelease(s.writeRelease(t, "v0.5.8", bin)); err != nil {
		t.Fatal(err)
	}
	url := w.srv.URL + api.PathReleaseFiles + "v0.5.8/linux-arm64/subspace"
	// fetch sends exactly these headers and returns the answer as it came:
	// its transport neither asks for gzip nor decodes it.
	raw := n.client.Transport.(*http.Transport).Clone()
	raw.DisableCompression = true
	fetch := func(hdr map[string]string) (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest("GET", url, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := (&http.Client{Transport: raw}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	// A client that takes gzip: the compressed copy, far smaller.
	resp, body := fetch(map[string]string{"Accept-Encoding": "gzip"})
	if resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "gzip" || len(body) > len(bin)/10 {
		t.Fatalf("gzip download: %d, encoding %q, %d bytes for a %d-byte file", resp.StatusCode, resp.Header.Get("Content-Encoding"), len(body), len(bin))
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(zr); !bytes.Equal(got, bin) {
		t.Fatal("the compressed download doesn't decode to the published binary")
	}
	// The ordinary client (the node's) asks for gzip by itself and gets
	// the file.
	r2, err := n.client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if !r2.Uncompressed || !bytes.Equal(got, bin) {
		t.Fatalf("the node's download: decoded in transit %v, %d bytes", r2.Uncompressed, len(got))
	}
	// A client that doesn't take it, or refuses it, gets the file itself;
	// so does a range request, which is a range of the file.
	for _, hdr := range []map[string]string{nil, {"Accept-Encoding": "identity"}, {"Accept-Encoding": "br, gzip;q=0"}} {
		if resp, body := fetch(hdr); resp.Header.Get("Content-Encoding") != "" || !bytes.Equal(body, bin) {
			t.Fatalf("download with %v: encoding %q, %d bytes", hdr, resp.Header.Get("Content-Encoding"), len(body))
		}
	}
	if resp, body := fetch(map[string]string{"Accept-Encoding": "gzip", "Range": "bytes=10-19"}); resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, bin[10:20]) {
		t.Fatalf("range request: %d, %q", resp.StatusCode, body)
	}
	// (Downloads are limited to a few per node per half hour: move on.)
	w.c.Now = func() time.Time { return time.Now().Add(6 * time.Hour) }
	// A release published before copies were made has none: served as is.
	if err := os.Remove(filepath.Join(w.c.ReleaseDir, "v0.5.8", "linux-arm64", "subspace.gz")); err != nil {
		t.Fatalf("no gzip copy was made at publish: %v", err)
	}
	if resp, body := fetch(map[string]string{"Accept-Encoding": "gzip"}); resp.Header.Get("Content-Encoding") != "" || !bytes.Equal(body, bin) {
		t.Fatalf("download of a release without a gzip copy: encoding %q, %d bytes", resp.Header.Get("Content-Encoding"), len(body))
	}
	// Nothing else is served from the directory.
	if resp, _ := n.client.Get(url + ".gz"); resp.StatusCode == 200 {
		t.Fatal("the gzip copy is served by name")
	}
}

// Finding #123: published versions stay on disk only while they can be
// offered again: the newest three, and always the current one.
func TestOldReleasesAreRemoved(t *testing.T) {
	w := setup(t)
	s := newTestSigner(t)
	w.c.ReleaseDir, w.c.ReleaseKeys = t.TempDir(), &s.keys
	for _, v := range []string{"v0.6.0", "v0.6.1", "v0.6.2", "v0.6.3", "v0.6.4"} {
		if _, err := w.c.PublishRelease(s.writeRelease(t, v, []byte("bin "+v))); err != nil {
			t.Fatal(err)
		}
	}
	versions, current := w.c.Releases()
	if current != "v0.6.4" || !slices.Equal(versions, []string{"v0.6.4", "v0.6.3", "v0.6.2"}) {
		t.Fatalf("after five releases: %v, current %s", versions, current)
	}
	// Offering an older one again keeps it across the next publish.
	if err := w.c.SetCurrentRelease("v0.6.2"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.c.PublishRelease(s.writeRelease(t, "v0.6.5", []byte("bin v0.6.5"))); err != nil {
		t.Fatal(err)
	}
	if versions, current = w.c.Releases(); current != "v0.6.5" || !slices.Equal(versions, []string{"v0.6.5", "v0.6.4", "v0.6.3"}) {
		t.Fatalf("after a sixth: %v, current %s", versions, current)
	}
}
