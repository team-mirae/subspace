// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/release"
)

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Finding #124: a client built elsewhere joins a release only as the file
// its builder named by hash.
func TestAddNeedsTheHash(t *testing.T) {
	dir := t.TempDir()
	rel := filepath.Join(dir, "rel")
	os.MkdirAll(filepath.Join(rel, "linux-amd64"), 0o755)
	os.WriteFile(filepath.Join(rel, "linux-amd64", "subspace"), []byte("built here"), 0o755)
	exe := filepath.Join(dir, "subspace@v1.exe") // an @ in the path is the path's
	body := []byte("built elsewhere")
	os.WriteFile(exe, body, 0o644)
	good := sum(body)

	for name, entry := range map[string]string{
		"no hash":                 "windows-amd64=" + exe,
		"empty hash":              "windows-amd64=" + filepath.Join(dir, "subspace") + "@",
		"short hash":              "windows-amd64=" + exe + "@" + good[:40],
		"not hex":                 "windows-amd64=" + exe + "@" + strings.Repeat("z", 64),
		"another file's hash":     "windows-amd64=" + exe + "@" + sum([]byte("something else")),
		"a platform built here":   "linux-amd64=" + exe + "@" + good,
		"no platform":             "=" + exe + "@" + good,
		"one word":                "windows=" + exe + "@" + good,
		"three words":             "windows-amd64-v2=" + exe + "@" + good,
		"path in the platform":    "../x-y=" + exe + "@" + good,
		"capitals":                "Windows-amd64=" + exe + "@" + good,
		"a file that isn't there": "windows-arm64=" + filepath.Join(dir, "missing") + "@" + good,
		"no equals sign":          "windows-amd64",
	} {
		if err := add(rel, entry); err == nil {
			t.Errorf("%s: %q was added", name, entry)
		}
	}
	// Nothing was left behind by the refusals, and what was there is intact.
	ents, _ := os.ReadDir(rel)
	if len(ents) != 1 || ents[0].Name() != "linux-amd64" {
		t.Fatalf("release directory after refusals: %v", ents)
	}
	if b, _ := os.ReadFile(filepath.Join(rel, "linux-amd64", "subspace")); string(b) != "built here" {
		t.Fatal("a platform built here was replaced")
	}

	if err := add(rel, "windows-amd64="+exe+"@"+strings.ToUpper(good)); err != nil {
		t.Fatalf("the file with its hash: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(rel, "windows-amd64", "subspace")); !bytes.Equal(b, body) {
		t.Fatal("the added client isn't the file that was named")
	}
	if err := add(rel, "windows-amd64="+exe+"@"+good); err == nil {
		t.Fatal("a platform was added twice")
	}
}

// What is shown before signing is what the manifest says and what the
// files are.
func TestShowListsWhatIsSigned(t *testing.T) {
	rel := t.TempDir()
	bins := map[string][]byte{"linux-amd64": []byte("one"), "darwin-arm64": []byte("two two"), "windows-amd64": []byte("three")}
	for plat, b := range bins {
		os.MkdirAll(filepath.Join(rel, plat), 0o755)
		os.WriteFile(filepath.Join(rel, plat, "subspace"), b, 0o755)
	}
	if err := show(&bytes.Buffer{}, rel); err == nil {
		t.Fatal("no manifest, no error")
	}
	// The commit it is built from is a full commit id, or the manifest is
	// not written.
	for _, bad := range []string{"363c891", "HEAD", strings.Repeat("g", 40), strings.Repeat("A", 40)} {
		if err := manifest("v1.2.3", rel, bad); err == nil {
			t.Fatalf("a manifest was written for commit %q", bad)
		}
	}
	commit := strings.Repeat("0123456789abcdef", 3)[:40]
	if err := manifest("v1.2.3", rel, commit); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := show(&out, rel); err != nil {
		t.Fatal(err)
	}
	// The commit and the toolchain are in what is signed, and shown.
	if !strings.Contains(out.String(), "built from commit "+commit+" with "+runtime.Version()) {
		t.Errorf("the commit and the Go version aren't shown:\n%s", &out)
	}
	if !strings.Contains(out.String(), "release v1.2.3 ") || !strings.Contains(out.String(), "sequence ") {
		t.Errorf("the version or sequence isn't shown:\n%s", &out)
	}
	// Every new manifest carries an expiry and a sequence.
	mb, _ := os.ReadFile(filepath.Join(rel, "manifest.json"))
	var m release.Manifest
	if json.Unmarshal(mb, &m) != nil || m.Sequence == 0 || !m.Expires.After(m.Created) {
		t.Errorf("manifest without expiry or sequence: %s", mb)
	}
	if m.Commit != commit || m.Go != runtime.Version() {
		t.Errorf("manifest's commit %q and Go version %q, want %q and %q", m.Commit, m.Go, commit, runtime.Version())
	}
	for plat, b := range bins {
		var line string
		for _, l := range strings.Split(out.String(), "\n") {
			if strings.Contains(l, " "+plat+" ") {
				line = l
			}
		}
		if !strings.Contains(line, sum(b)) {
			t.Errorf("%s: its whole hash isn't shown:\n%s", plat, &out)
		}
	}
	// A file changed after the manifest was written is not what it lists.
	os.WriteFile(filepath.Join(rel, "windows-amd64", "subspace"), []byte("swapped"), 0o755)
	if err := show(&bytes.Buffer{}, rel); err == nil {
		t.Fatal("a file that differs from the manifest was shown as if it matched")
	}
	os.WriteFile(filepath.Join(rel, "manifest.json"), []byte(`{"version":"v1.2.3","files":[{"os":"..","arch":"x","name":"subspace","sha256":"00","size":1}]}`), 0o644)
	if err := show(&bytes.Buffer{}, rel); err == nil {
		t.Fatal("a manifest naming a path was read")
	}
}
