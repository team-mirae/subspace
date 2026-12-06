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

// plantedTools are the tools release.sh runs that a process of the same user
// could put first on PATH (scripts/release.sh header).
var plantedTools = []string{"env", "mktemp", "rm", "find", "dirname", "basename", "readlink", "chmod",
	"head", "sed", "ls", "id", "sort", "xargs", "shasum", "git", "mkdir"}

// releaseCheck runs scripts/release.sh --check-env with env added to a
// hostile environment: a go env file and GOFLAGS with -toolexec and
// -overlay, a go.work, a GOCACHE under HOME, a `go` first on PATH that
// leaves a mark when it runs, and every other tool the script uses first on
// PATH too, each leaving a mark and then doing its job.
func releaseCheck(t *testing.T, env ...string) (string, string, error) {
	t.Helper()
	home := t.TempDir()
	envFile := filepath.Join(home, "goenv")
	os.WriteFile(envFile, []byte("GOFLAGS=-toolexec=/bin/false\n"), 0o644)
	bin := filepath.Join(home, "bin")
	os.Mkdir(bin, 0o755)
	marks := filepath.Join(home, "ran")
	os.Mkdir(marks, 0o755)
	os.WriteFile(filepath.Join(bin, "go"), []byte("#!/bin/sh\ntouch '"+marks+"/go'\nexit 1\n"), 0o755)
	for _, tool := range plantedTools {
		os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\n/usr/bin/touch '"+marks+"/"+tool+"'\n"+
			"for d in /usr/bin /bin; do [ -x $d/"+tool+" ] && exec $d/"+tool+" \"$@\"; done\nexit 127\n"), 0o755)
	}
	script, _ := filepath.Abs("../release.sh")
	cmd := exec.Command("/bin/sh", script, "--check-env")
	cmd.Env = append([]string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home,
		"GOFLAGS=-overlay=/tmp/overlay.json", "GOENV=" + envFile, "GOWORK=" + filepath.Join(home, "go.work"),
		"GOCACHE=" + filepath.Join(home, "cache"), "GOTOOLCHAIN=auto", "GOPROXY=https://proxy.example"}, env...)
	out, err := cmd.CombinedOutput()
	if ran, _ := os.ReadDir(marks); len(ran) > 0 {
		var names []string
		for _, e := range ran {
			names = append(names, e.Name())
		}
		t.Errorf("release.sh ran tools found on PATH: %v", names)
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

// SUBSPACE_RELEASE_ENV=clean from outside doesn't skip emptying the
// environment: a variable the emptied one wouldn't hold is refused.
func TestReleaseRefusesPresetCleanEnv(t *testing.T) {
	goBin := realGo(t)
	out, _, err := releaseCheck(t, "SUBSPACE_RELEASE_ENV=clean", "SUBSPACE_RELEASE_GO="+goBin,
		"SUBSPACE_RELEASE_GO_OWNER=self", "GOEXPERIMENT=nosuchexperiment")
	if err == nil || !strings.Contains(out, "without SUBSPACE_RELEASE_ENV") {
		t.Errorf("preset SUBSPACE_RELEASE_ENV=clean: %v\n%s", err, out)
	}
}

// A sticky directory above the toolchain may be writable by everyone, as /tmp
// is, but it must still belong to root: its owner could rename the toolchain
// away and put another in its place. Needs root, to make a root-owned
// toolchain under a directory of someone else's (in Docker: as root in a
// golang image, whose /usr/local/go belongs to root).
func TestReleaseStickyParentMustBeRoots(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	goBin := realGo(t)
	goroot := filepath.Dir(filepath.Dir(goBin))
	if fi, err := os.Stat(goBin); err != nil || !ownedByRoot(fi) {
		t.Skip("the toolchain running the tests doesn't belong to root")
	}
	top := t.TempDir()
	os.Chmod(top, 0o755)
	sticky := filepath.Join(top, "sticky")
	os.Mkdir(sticky, 0o755)
	copied := filepath.Join(sticky, "go")
	if out, err := exec.Command("cp", "-a", goroot, copied).CombinedOutput(); err != nil {
		t.Skipf("copy the toolchain: %v %s", err, out)
	}
	for _, mode := range []os.FileMode{0o755 | os.ModeSticky, 0o777 | os.ModeSticky} {
		os.Chown(sticky, 0, 0)
		os.Chmod(sticky, mode)
		out, _, err := releaseCheck(t, "SUBSPACE_RELEASE_GO="+filepath.Join(copied, "bin", "go"))
		if err != nil {
			t.Errorf("root-owned sticky directory (%v): %v\n%s", mode, err, out)
		}
		os.Chown(sticky, 4242, 4242)
		out, _, err = releaseCheck(t, "SUBSPACE_RELEASE_GO="+filepath.Join(copied, "bin", "go"))
		if err == nil || !strings.Contains(out, "can be changed by someone other than root") {
			t.Errorf("sticky directory (%v) of another user: %v\n%s", mode, err, out)
		}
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
