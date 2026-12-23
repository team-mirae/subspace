// SPDX-License-Identifier: BSD-2-Clause

// Package contract checks this tree against the published contract: what
// clients, relays and coordinators built elsewhere rely on. The directories
// beside this file are the vectors of the subspace-compatible repository for
// the release named below, copied as they are there (without their go.mod
// files). Each program computes its vectors on its own, compares them with
// the packages of this tree, and prints them.
//
// A failure means that a peer built from the contract and this tree no longer
// understand each other. Don't edit the vectors to make it pass: undo the
// change, or make it one that old peers are not shown. When a release has a
// new contract, copy versions/<version>/vectors again and change version.
//
// The programs are built by the go command from here, which the test cache
// doesn't see: run this with -count=1.
package contract

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/team-mirae/subspace/core/release"
)

const version = "v0.5.21"

func TestVectors(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip("no go command here (a test binary copied to another host)")
	}
	wants, err := filepath.Glob("*/expected-output.txt")
	if err != nil || len(wants) == 0 {
		t.Fatalf("no vectors: %v", err)
	}
	for _, file := range wants {
		dir := filepath.Dir(file)
		t.Run(dir, func(t *testing.T) {
			t.Parallel()
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			cmd := exec.Command("go", "run", ".")
			cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &stdout, &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("this tree breaks the %s contract: %v\n%s", version, err, stderr.Bytes())
			}
			if n, got, was, differ := firstDifference(stdout.Bytes(), want); differ {
				t.Fatalf("this tree breaks the %s contract: line %d is\n  %s\nwant\n  %s", version, n, got, was)
			}
		})
	}
}

// firstDifference finds the first line in which got and want differ.
func firstDifference(got, want []byte) (n int, g, w []byte, differ bool) {
	if bytes.Equal(got, want) {
		return 0, nil, nil, false
	}
	gs, ws := bytes.Split(got, []byte("\n")), bytes.Split(want, []byte("\n"))
	for i := range min(len(gs), len(ws)) {
		if !bytes.Equal(gs[i], ws[i]) {
			return i + 1, gs[i], ws[i], true
		}
	}
	return min(len(gs), len(ws)) + 1, []byte("(one ends here)"), []byte("(the other goes on)"), true
}

// The release as it was signed verifies with the keys compiled in, so clients
// of that release and this tree take updates from the same signer.
func TestSignedRelease(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("release", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	keys, err := release.Trusted()
	if err != nil {
		t.Fatal(err)
	}
	s := release.Signed{Manifest: read("manifest.json"), Ed25519: read("manifest.sig.ed25519"), MLDSA: read("manifest.sig.mldsa65")}
	m, err := release.Verify(s, keys)
	if err != nil {
		t.Fatalf("the signed %s manifest: %v", version, err)
	}
	if m.Version != version {
		t.Fatalf("the manifest is of %s, the vectors of %s", m.Version, version)
	}
	s.Manifest = bytes.Replace(s.Manifest, []byte(version), []byte("v9.9.99"), 1)
	if _, err := release.Verify(s, keys); err == nil {
		t.Fatal("a changed manifest verifies")
	}
}
