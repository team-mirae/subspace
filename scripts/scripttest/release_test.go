// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// realGo is the GOROOT/bin/go of the toolchain running the tests.
func realGo(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	out, err := exec.Command(goBin, "env", "GOROOT").Output()
	if err != nil {
		t.Skip("go env GOROOT: ", err)
	}
	root, err := filepath.EvalSymlinks(strings.TrimSpace(string(out)))
	if err != nil {
		t.Skip(err)
	}
	return filepath.Join(root, "bin", "go")
}

// releaseCheck runs scripts/release.sh --check-env with env added to a
// hostile environment: a go env file and GOFLAGS with -toolexec and
// -overlay, a go.work, a GOCACHE under HOME and a `go` first on PATH that
// leaves a mark when it runs.
func releaseCheck(t *testing.T, env ...string) (string, string, error) {
	t.Helper()
	home := t.TempDir()
	envFile := filepath.Join(home, "goenv")
	os.WriteFile(envFile, []byte("GOFLAGS=-toolexec=/bin/false\n"), 0o644)
	bin := filepath.Join(home, "bin")
	os.Mkdir(bin, 0o755)
	mark := filepath.Join(home, "path-go-ran")
	os.WriteFile(filepath.Join(bin, "go"), []byte("#!/bin/sh\ntouch '"+mark+"'\nexit 1\n"), 0o755)
	script, _ := filepath.Abs("../release.sh")
	cmd := exec.Command("/bin/sh", script, "--check-env")
	cmd.Env = append([]string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home,
		"GOFLAGS=-overlay=/tmp/overlay.json", "GOENV=" + envFile, "GOWORK=" + filepath.Join(home, "go.work"),
		"GOCACHE=" + filepath.Join(home, "cache"), "GOTOOLCHAIN=auto", "GOPROXY=https://proxy.example"}, env...)
	out, err := cmd.CombinedOutput()
	if _, serr := os.Stat(mark); serr == nil {
		t.Errorf("release.sh ran the go found on PATH")
	}
	return string(out), home, err
}

// The release build ignores GOFLAGS from the environment and from the
// user's go env file, any go.work, the GOCACHE under HOME and the go on
// PATH: it runs the named toolchain with a fresh, empty cache.
func TestReleaseBuildEnvironment(t *testing.T) {
	goBin := realGo(t)
	owner := "root"
	if fi, err := os.Stat(goBin); err == nil && !ownedByRoot(fi) {
		owner = "self" // a toolchain of the user's own, as on most development machines
	}
	out, home, err := releaseCheck(t, "SUBSPACE_RELEASE_GO="+goBin, "SUBSPACE_RELEASE_GO_OWNER="+owner)
	if err != nil || !strings.Contains(out, "build environment is clean") || !strings.Contains(out, "fresh GOCACHE") {
		t.Fatalf("release.sh --check-env: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(home, "cache")); err == nil {
		t.Error("the GOCACHE under HOME was used")
	}
}

// A toolchain the user can change is refused unless SUBSPACE_RELEASE_GO_OWNER=self
// says otherwise, and so is a go binary that is a symbolic link or outside a
// Go installation.
func TestReleaseRefusesUntrustedToolchain(t *testing.T) {
	goBin := realGo(t)
	if os.Geteuid() == 0 {
		t.Skip("as root, a fresh temporary directory belongs to root")
	}
	root := t.TempDir()
	for _, d := range []string{"bin", "src/runtime", "pkg/tool"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	fake := filepath.Join(root, "bin", "go")
	os.WriteFile(fake, []byte("#!/bin/sh\nexit 1\n"), 0o755)
	out, _, err := releaseCheck(t, "SUBSPACE_RELEASE_GO="+fake)
	if err == nil || !strings.Contains(out, "can be changed by someone other than root") {
		t.Errorf("user-owned toolchain: %v\n%s", err, out)
	}
	link := filepath.Join(t.TempDir(), "go")
	os.Symlink(goBin, link)
	out, _, err = releaseCheck(t, "SUBSPACE_RELEASE_GO="+link, "SUBSPACE_RELEASE_GO_OWNER=self")
	if err == nil || !strings.Contains(out, "symbolic link") {
		t.Errorf("symlinked go: %v\n%s", err, out)
	}
	out, _, err = releaseCheck(t, "SUBSPACE_RELEASE_GO=go")
	if err == nil || !strings.Contains(out, "absolute path") {
		t.Errorf("relative go: %v\n%s", err, out)
	}
	out, _, err = releaseCheck(t, "SUBSPACE_RELEASE_GO="+goBin, "SUBSPACE_RELEASE_GO_OWNER=nobody")
	if err == nil || !strings.Contains(out, "root or self") {
		t.Errorf("bad owner setting: %v\n%s", err, out)
	}
}
