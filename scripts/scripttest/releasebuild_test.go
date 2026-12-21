// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeToolchain is a directory that passes for a Go installation, whose go
// answers `go env` as the release build wants it and "builds" a file per
// binary: the same bytes every time, or (mode "cache") bytes that depend on
// the build cache in use, as a build that is not reproducible would. Mode
// "old" is a toolchain older than go.mod asks for.
func fakeToolchain(t *testing.T, mode string) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"bin", "src/runtime", "pkg/tool"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	root, _ = filepath.EvalSymlinks(root)
	script := `#!/bin/sh
case $1 in
env)
	case $2 in
	GOFLAGS) echo ;;
	GOENV | GOWORK | GOPROXY) echo off ;;
	GOTOOLCHAIN) echo local ;;
	CGO_ENABLED) echo 0 ;;
	GOCACHE) echo "$GOCACHE" ;;
	GOROOT) echo "` + root + `" ;;
	GOVERSION) echo go1.0.0 ;;
	esac
	;;
version) echo "go version go1.0.0 test/test" ;;
list) [ "` + mode + `" != old ] || { echo "go: go.mod requires a newer go" >&2; exit 1; } ;;
build)
	while [ $# -gt 2 ]; do
		[ "$1" != -o ] || out=$2
		shift
	done
	case "` + mode + `" in
	cache) echo "$GOOS/$GOARCH $2 built in $GOCACHE" > "$out" ;;
	*) echo "$GOOS/$GOARCH $2" > "$out" ;;
	esac
	;;
esac
`
	writeExec(t, filepath.Join(root, "bin/go"), script)
	return filepath.Join(root, "bin/go")
}

// runRelease runs a copy of release.sh in a tree of its own, with a go.mod.
// A copy, because the script works in the directory above its own: run
// from here it would empty this repository's dist.
func runRelease(t *testing.T, goBin string, args ...string) (dir, out string, err error) {
	t.Helper()
	dir = t.TempDir()
	script := filepath.Join(dir, "scripts/release.sh")
	writeExec(t, script, readFile(t, "../release.sh"))
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.test\n\ngo 1.99.9\n"), 0o644)
	cmd := exec.Command("/bin/sh", append([]string{script}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "SUBSPACE_RELEASE_GO=" + goBin, "SUBSPACE_RELEASE_GO_OWNER=self"}
	b, err := cmd.CombinedOutput()
	return dir, string(b), err
}

// Round 11: the release build runs twice, into two directories with two
// empty caches, and leaves binaries only when both gave the same bytes.
func TestReleaseBuildsTwiceAndCompares(t *testing.T) {
	dir, out, err := runRelease(t, fakeToolchain(t, "same"), "v0-test")
	if err != nil || !strings.Contains(out, "twice with the same result") {
		t.Fatalf("a build that gives the same bytes twice: %v\n%s", err, out)
	}
	sums, _ := os.ReadFile(filepath.Join(dir, "dist/SHA256SUMS"))
	if n := strings.Count(string(sums), "\n"); n != 9 {
		t.Errorf("SHA256SUMS lists %d files, want 9:\n%s", n, sums)
	}
	if _, err := os.Stat(filepath.Join(dir, "dist/linux_amd64/master")); err != nil {
		t.Error("the binaries are not in dist")
	}

	dir, out, err = runRelease(t, fakeToolchain(t, "cache"), "v0-test")
	if err == nil || !strings.Contains(out, "gave different binaries") {
		t.Fatalf("a build whose bytes differ from one run to the next: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "dist")); err == nil {
		t.Error("binaries of a build that did not repeat were left in dist")
	}
}

// A toolchain older than go.mod asks for is refused before anything is
// built, by the environment check too (deploy-next.sh and publish.sh run
// it first).
func TestReleaseRefusesAnOlderToolchain(t *testing.T) {
	for _, args := range [][]string{{"--check-env"}, {"v0-test"}} {
		dir, out, err := runRelease(t, fakeToolchain(t, "old"), args...)
		if err == nil || !strings.Contains(out, "go.mod asks for at least go 1.99.9") || !strings.Contains(out, "go1.0.0") {
			t.Errorf("%v with an older toolchain: %v\n%s", args, err, out)
		}
		if _, err := os.Stat(filepath.Join(dir, "dist")); err == nil {
			t.Errorf("%v: something was built", args)
		}
	}
	if _, out, err := runRelease(t, fakeToolchain(t, "same"), "--check-env"); err != nil || !strings.Contains(out, "build environment is clean") {
		t.Errorf("--check-env with a toolchain that is new enough: %v\n%s", err, out)
	}
}
