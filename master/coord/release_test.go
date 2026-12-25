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
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/release"
	"github.com/team-mirae/subspace/master/coord"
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
	w.setNow(func() time.Time { return time.Now().Add(6 * time.Hour) })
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
// offered again: the newest four, and always the current one.
func TestOldReleasesAreRemoved(t *testing.T) {
	w := setup(t)
	s := newTestSigner(t)
	w.c.ReleaseDir, w.c.ReleaseKeys = t.TempDir(), &s.keys
	for _, v := range []string{"v0.6.0", "v0.6.1", "v0.6.2", "v0.6.3", "v0.6.4", "v0.6.5"} {
		if _, err := w.c.PublishRelease(s.writeRelease(t, v, []byte("bin "+v))); err != nil {
			t.Fatal(err)
		}
	}
	versions, current := w.c.Releases()
	if current != "v0.6.5" || !slices.Equal(versions, []string{"v0.6.5", "v0.6.4", "v0.6.3", "v0.6.2"}) {
		t.Fatalf("after six releases: %v, current %s", versions, current)
	}
	// Offering an older one again keeps it across the next publish.
	if err := w.c.SetCurrentRelease("v0.6.2"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.c.PublishRelease(s.writeRelease(t, "v0.6.6", []byte("bin v0.6.6"))); err != nil {
		t.Fatal(err)
	}
	if versions, current = w.c.Releases(); current != "v0.6.6" || !slices.Equal(versions, []string{"v0.6.6", "v0.6.5", "v0.6.4", "v0.6.3"}) {
		t.Fatalf("after a seventh: %v, current %s", versions, current)
	}
}

// What is published is what was verified: a source changed after its
// check doesn't get through, and nothing is read through a link out of
// the source directory.
func TestPublishCopiesWhatItVerified(t *testing.T) {
	w := setup(t)
	s := newTestSigner(t)
	w.c.ReleaseDir, w.c.ReleaseKeys = t.TempDir(), &s.keys

	// The manifest and signatures swapped after the check: the verified
	// ones are published.
	src := s.writeRelease(t, "v0.3.0", []byte("bin"))
	verified, _ := os.ReadFile(filepath.Join(src, "manifest.json"))
	restore := coord.SetPublishHook(func() {
		for _, f := range []string{"manifest.json", "manifest.sig.ed25519", "manifest.sig.mldsa65"} {
			os.WriteFile(filepath.Join(src, f), []byte("swapped"), 0o644)
		}
	})
	_, err := w.c.PublishRelease(src)
	restore()
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(w.c.ReleaseDir, "v0.3.0", "manifest.json")); !bytes.Equal(got, verified) {
		t.Fatalf("published manifest %q, not the one verified", got)
	}
	if _, _, err := w.c.CurrentRelease(); err != nil {
		t.Fatalf("the published release doesn't verify: %v", err)
	}

	// A binary swapped after the check: refused, nothing left behind.
	src = s.writeRelease(t, "v0.3.1", []byte("bin2"))
	restore = coord.SetPublishHook(func() {
		os.WriteFile(filepath.Join(src, "linux-arm64", "subspace"), []byte("evil"), 0o755)
	})
	_, err = w.c.PublishRelease(src)
	restore()
	if err == nil {
		t.Fatal("published a binary changed after its check")
	}

	// A binary that is a link to a file outside the source directory, with
	// the right content: refused all the same.
	src = s.writeRelease(t, "v0.3.2", []byte("bin3"))
	outside := filepath.Join(t.TempDir(), "elsewhere")
	os.WriteFile(outside, []byte("bin3"), 0o644)
	os.Remove(filepath.Join(src, "linux-arm64", "subspace"))
	if err := os.Symlink(outside, filepath.Join(src, "linux-arm64", "subspace")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.c.PublishRelease(src); err == nil {
		t.Fatal("published a binary read through a link out of the source")
	}
	if v, cur := w.c.Releases(); len(v) != 1 || cur != "v0.3.0" {
		t.Fatalf("releases %v, current %q", v, cur)
	}
	ents, _ := os.ReadDir(w.c.ReleaseDir)
	for _, e := range ents {
		if e.Name() != "v0.3.0" && e.Name() != "current" {
			t.Errorf("left behind in the release directory: %s", e.Name())
		}
	}
}

// The first release on a fresh coordinator creates the release directory.
func TestPublishCreatesReleaseDir(t *testing.T) {
	w := setup(t)
	s := newTestSigner(t)
	w.c.ReleaseDir, w.c.ReleaseKeys = filepath.Join(t.TempDir(), "releases"), &s.keys
	if _, err := w.c.PublishRelease(s.writeRelease(t, "v0.3.0", []byte("bin"))); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.c.CurrentRelease(); err != nil {
		t.Fatal(err)
	}
}

// A node that says which binary it has is sent a delta from it, if that is
// the binary of an earlier release that is still here; every other request
// gets the whole file, as before.
func TestReleaseDeltas(t *testing.T) {
	w := setup(t)
	s := newTestSigner(t)
	w.c.ReleaseDir, w.c.ReleaseKeys = t.TempDir(), &s.keys
	n := w.enroll("mac", "core")
	rng := mrand.New(mrand.NewPCG(1, 2))
	noise := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		return b
	}
	v1 := noise(200 << 10)
	v2 := slices.Concat(v1[:50<<10], noise(700), v1[50<<10:])
	v3 := slices.Concat(v2[:120<<10], noise(300), v2[121<<10:])
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	publish := func(v string, bin []byte) {
		t.Helper()
		if _, err := w.c.PublishRelease(s.writeRelease(t, v, bin)); err != nil {
			t.Fatal(err)
		}
	}
	asked := 0
	get := func(c *http.Client, v string, hdr map[string]string) (*http.Response, []byte) {
		t.Helper()
		// (Downloads are limited to a few per node per half hour.)
		asked++
		w.setNow(func() time.Time { return time.Now().Add(time.Duration(asked) * time.Hour) })
		req, _ := http.NewRequest("GET", w.srv.URL+api.PathReleaseFiles+v+"/linux-arm64/subspace", nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	// wantDelta asks for v as a node with the binary have does.
	wantDelta := func(v string, have, want []byte) {
		t.Helper()
		resp, b := get(n.client, v, map[string]string{api.HeaderDeltaFrom: sum(have)})
		if resp.StatusCode != 200 || resp.Header.Get(api.HeaderDeltaFrom) != sum(have) || resp.Header.Get("Content-Encoding") != "" || len(b) > 4<<10 {
			t.Fatalf("%s: %d, a delta from %q, %d bytes", v, resp.StatusCode, resp.Header.Get(api.HeaderDeltaFrom), len(b))
		}
		var made bytes.Buffer
		if err := release.ApplyDelta(&made, bytes.NewReader(have), int64(len(have)), b, int64(len(want))); err != nil || !bytes.Equal(made.Bytes(), want) {
			t.Fatalf("%s: the delta doesn't give the published binary: %v", v, err)
		}
	}
	wantWhole := func(v string, hdr map[string]string, want []byte) {
		t.Helper()
		if resp, b := get(n.client, v, hdr); resp.StatusCode != 200 || resp.Header.Get(api.HeaderDeltaFrom) != "" || !bytes.Equal(b, want) {
			t.Fatalf("%s with %v: %d, a delta from %q, %d bytes; want the whole file", v, hdr, resp.StatusCode, resp.Header.Get(api.HeaderDeltaFrom), len(b))
		}
	}

	publish("v0.6.0", v1)
	publish("v0.6.1", v2)
	// On offer at once, without waiting for the delta.
	wantWhole("v0.6.1", map[string]string{api.HeaderDeltaFrom: sum(v1)}, v2)
	w.c.MakeDeltas()
	wantDelta("v0.6.1", v1, v2)
	publish("v0.6.2", v3)
	w.c.MakeDeltas()
	wantDelta("v0.6.2", v2, v3)
	wantDelta("v0.6.2", v1, v3)

	// A node that doesn't say, has another binary, or says something that
	// is no hash.
	for _, from := range []string{"", sum(v3), sum([]byte("a build of its own")), strings.ToUpper(sum(v2)), "../subspace." + sum(v2), "x"} {
		wantWhole("v0.6.2", map[string]string{api.HeaderDeltaFrom: from}, v3)
	}
	if resp, b := get(n.client, "v0.6.2", map[string]string{api.HeaderDeltaFrom: sum(v2), "Range": "bytes=10-19"}); resp.StatusCode != http.StatusPartialContent || !bytes.Equal(b, v3[10:20]) {
		t.Fatalf("a range of the file: %d, %d bytes", resp.StatusCode, len(b))
	}
	// Enrolled nodes only, and not by the name of its file.
	if resp, _ := get(w.srv.Client(), "v0.6.2", map[string]string{api.HeaderDeltaFrom: sum(v2)}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", resp.StatusCode)
	}
	dir := filepath.Join(w.c.ReleaseDir, "v0.6.2", "linux-arm64")
	names, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(names) != 4 { // the binary, its gzip copy, two deltas
		t.Fatalf("files of the release: %q", names)
	}
	for _, p := range names {
		if name := filepath.Base(p); name != "subspace" {
			if resp, err := n.client.Get(w.srv.URL + api.PathReleaseFiles + "v0.6.2/linux-arm64/" + name); err != nil || resp.StatusCode == 200 {
				t.Errorf("%s is served by name (%v)", name, err)
			}
		}
	}

	// Nothing in common with the release before: the whole file is
	// smaller, and that is only found out once.
	v4 := bytes.Repeat([]byte("another program "), 1000)
	publish("v0.6.3", v4)
	w.c.MakeDeltas()
	wantWhole("v0.6.3", map[string]string{api.HeaderDeltaFrom: sum(v3)}, v4)
	tried := filepath.Join(w.c.ReleaseDir, "v0.6.3", "linux-arm64", "subspace."+sum(v3)+".delta")
	before, err := os.Stat(tried)
	if err != nil || before.Size() != 0 {
		t.Fatalf("no note of the delta that wasn't worth it: %v", err)
	}
	w.c.MakeDeltas()
	if after, err := os.Stat(tried); err != nil || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("a delta that is there was made again (%v)", err)
	}

	// An older binary that is no longer what its release signed gives no
	// delta, and one whose release is gone (four are kept) none either.
	os.WriteFile(filepath.Join(w.c.ReleaseDir, "v0.6.2", "linux-arm64", "subspace"), v1, 0o644)
	publish("v0.6.4", slices.Concat(v3, v4))
	w.c.MakeDeltas()
	wantWhole("v0.6.4", map[string]string{api.HeaderDeltaFrom: sum(v3)}, slices.Concat(v3, v4))
	wantWhole("v0.6.4", map[string]string{api.HeaderDeltaFrom: sum(v1)}, slices.Concat(v3, v4))
	wantDelta("v0.6.4", v2, slices.Concat(v3, v4))
}

// One owner's nodes together download only so many whole binaries: past
// that every node of the owner is told to wait, another owner's is not, and
// neither is one that asks for the difference to the binary it has.
func TestReleaseFilesAreLimitedPerOwner(t *testing.T) {
	w := setup(t)
	s := newTestSigner(t)
	w.c.ReleaseDir, w.c.ReleaseKeys = t.TempDir(), &s.keys
	mac, mac2 := w.enroll("mac", "core"), w.enroll("mac2", "core") // alice's
	bob1 := w.enrollWith("bob1", "cloud", w.asBob())
	v1 := make([]byte, 64<<10)
	mrand.NewChaCha8([32]byte{1}).Read(v1)
	v2 := append(bytes.Clone(v1), "and a little more"...)
	for i, bin := range [][]byte{v1, v2} {
		if _, err := w.c.PublishRelease(s.writeRelease(t, fmt.Sprintf("v0.6.%d", i), bin)); err != nil {
			t.Fatal(err)
		}
	}
	w.c.MakeDeltas()
	have := sha256.Sum256(v1)
	get := func(n *node, from string) int {
		t.Helper()
		req, _ := http.NewRequest("GET", w.srv.URL+api.PathReleaseFiles+"v0.6.1/linux-arm64/subspace", nil)
		if from != "" {
			req.Header.Set(api.HeaderDeltaFrom, from)
		}
		resp, err := n.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK && resp.Header.Get(api.HeaderDeltaFrom) != from {
			t.Fatalf("a delta from %q, want one from %q", resp.Header.Get(api.HeaderDeltaFrom), from)
		}
		return resp.StatusCode
	}
	if code := get(mac, ""); code != http.StatusOK {
		t.Fatalf("a download within the limit: %d", code)
	}
	if left := w.c.SpendReleaseFilesOf(w.alice.ID); left != 2*model.MaxNodesPerUser-1 {
		t.Fatalf("%d downloads were left to the owner after one, want two for each node one may have, less one", left)
	}
	for _, n := range []*node{mac, mac2} {
		if code := get(n, ""); code != http.StatusTooManyRequests {
			t.Errorf("%s asks after the owner's downloads are used up: %d, want 429", n.name, code)
		}
	}
	if code := get(mac2, hex.EncodeToString(have[:])); code != http.StatusOK {
		t.Errorf("an update by the difference, while whole downloads wait: %d", code)
	}
	if code := get(bob1, ""); code != http.StatusOK {
		t.Errorf("another owner's node, while alice's wait: %d", code)
	}
}

// The deltas are made while the coordinator runs: at its start for the
// release on offer then, and for each one offered later.
func TestReleaseDeltasAreMade(t *testing.T) {
	w := setup(t)
	s := newTestSigner(t)
	w.c.ReleaseDir, w.c.ReleaseKeys = t.TempDir(), &s.keys
	bins := map[string][]byte{}
	for i, v := range []string{"v0.7.0", "v0.7.1", "v0.7.2"} {
		bins[v] = append(bytes.Repeat([]byte("the same in every release "), 100), byte(i))
	}
	publish := func(v string) {
		t.Helper()
		if _, err := w.c.PublishRelease(s.writeRelease(t, v, bins[v])); err != nil {
			t.Fatal(err)
		}
	}
	made := func(from, to string) {
		t.Helper()
		sum := sha256.Sum256(bins[from])
		p := filepath.Join(w.c.ReleaseDir, to, "linux-arm64", "subspace."+hex.EncodeToString(sum[:])+".delta")
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if _, err := os.Stat(p); err == nil {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("no delta from %s to %s", from, to)
			}
		}
	}
	publish("v0.7.0")
	publish("v0.7.1")
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { w.c.RunReleaseDeltas(stop); close(done) }()
	made("v0.7.0", "v0.7.1")
	publish("v0.7.2")
	made("v0.7.1", "v0.7.2")
	made("v0.7.0", "v0.7.2")
	close(stop)
	<-done
}
