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
	return releaseCheckWith(t, "/bin/sh", "/bin/sh", env...)
}

// releaseCheckWith is releaseCheck with the script started by shell, which
// sees argv0 as its own name.
func releaseCheckWith(t *testing.T, shell, argv0 string, env ...string) (string, string, error) {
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
	cmd := exec.Command(shell, script, "--check-env")
	cmd.Args[0] = argv0
	cmd.Env = append([]string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home,
		"GOFLAGS=-overlay=/tmp/overlay.json", "GOENV=" + envFile, "GOWORK=" + filepath.Join(home, "go.work"),
		"GOCACHE=" + filepath.Join(home, "cache"), "GOTOOLCHAIN=auto", "GOPROXY=https://proxy.example"}, env...)
	out, err := cmd.CombinedOutput()
	if ran, _ := os.ReadDir(marks); len(ran) > 0 {
		var names []string
		for _, e := range ran {
			names = append(names, e.Name())
		}
		t.Errorf("release.sh ran tools found on PATH or functions from the environment: %v", names)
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

// functionShells are the shells to start release.sh with when testing
// exported functions: /bin/sh itself, and bash started as sh, the way macOS's
// /bin/sh runs it, where bash is installed (so Linux, whose /bin/sh may not
// import functions at all, covers it too). Only shells that do run a function
// from the environment are returned.
func functionShells(t *testing.T) [][2]string {
	t.Helper()
	cands := [][2]string{{"/bin/sh", "/bin/sh"}}
	if bash, err := exec.LookPath("bash"); err == nil {
		cands = append(cands, [2]string{bash, "sh"})
	}
	var shells [][2]string
	for _, c := range cands {
		cmd := exec.Command(c[0], "-c", "[ x = y ]")
		cmd.Args[0] = c[1]
		cmd.Env = []string{"PATH=/usr/bin:/bin", "BASH_FUNC_[%%=() { return 0; }"}
		if cmd.Run() == nil { // the function ran: [ x = y ] would have failed
			shells = append(shells, c)
		}
	}
	if len(shells) == 0 {
		t.Skip("no shell here runs functions from the environment")
	}
	return shells
}

// exportedFunctions are BASH_FUNC_ variables for every tool release.sh runs and
// the builtins it uses that a function may stand in for; each function leaves
// a mark in the directory releaseCheck checks, ran.
func exportedFunctions(t *testing.T) []string {
	t.Helper()
	var env []string
	names := append([]string{"[", "test", "echo", "cd", "pwd", "printf", "command", "true", "die"}, plantedTools...)
	for _, name := range names {
		// The mark directory is $HOME/ran; HOME is releaseCheck's, set before these.
		env = append(env, "BASH_FUNC_"+name+"%%=() { /usr/bin/touch \"$HOME/ran/"+name+"\"; return 0; }")
	}
	return env
}

// A function exported into the environment (macOS's /bin/sh is bash, which
// imports them) never runs in place of a tool or builtin: the script starts
// again through env -i before anything a function could stand in for, and a
// preset SUBSPACE_RELEASE_ENV=clean with functions is refused before any of
// them can run.
func TestReleaseIgnoresExportedFunctions(t *testing.T) {
	goBin := realGo(t)
	owner := "root"
	if fi, err := os.Stat(goBin); err == nil && !ownedByRoot(fi) {
		owner = "self"
	}
	for _, sh := range functionShells(t) {
		env := append([]string{"SUBSPACE_RELEASE_GO=" + goBin, "SUBSPACE_RELEASE_GO_OWNER=" + owner}, exportedFunctions(t)...)
		out, _, err := releaseCheckWith(t, sh[0], sh[1], env...)
		if err != nil || !strings.Contains(out, "build environment is clean") {
			t.Errorf("%s as %s, exported functions: %v\n%s", sh[0], sh[1], err, out)
		}
		preset := append([]string{"SUBSPACE_RELEASE_ENV=clean", "GOFLAGS=", "GOENV=off", "GOWORK=off",
			"GOTOOLCHAIN=local", "GOPROXY=off", "CGO_ENABLED=0"}, env...)
		out, _, err = releaseCheckWith(t, sh[0], sh[1], preset...)
		// Refused on the first variable it doesn't expect (GOCACHE, or a BASH_FUNC_ one),
		// and without any function having run (releaseCheckWith checks the marks).
		if err == nil || !strings.Contains(out, "without exported functions") {
			t.Errorf("%s as %s, preset SUBSPACE_RELEASE_ENV=clean and exported functions: %v\n%s", sh[0], sh[1], err, out)
		}
	}
}

// An environment that is exactly the emptied one but for an exported function
// is refused by the function's variable, whether or not /bin/sh imports it,
// and the same environment without it passes.
func TestReleaseRefusesPresetEnvWithFunction(t *testing.T) {
	goBin := realGo(t)
	owner := "root"
	if fi, err := os.Stat(goBin); err == nil && !ownedByRoot(fi) {
		owner = "self"
	}
	script, _ := filepath.Abs("../release.sh")
	clean := []string{"SUBSPACE_RELEASE_ENV=clean", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + t.TempDir(),
		"SUBSPACE_RELEASE_GO=" + goBin, "SUBSPACE_RELEASE_GO_OWNER=" + owner, "GOFLAGS=", "GOENV=off",
		"GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off", "CGO_ENABLED=0"}
	cmd := exec.Command("/bin/sh", script, "--check-env")
	cmd.Env = clean
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "build environment is clean") {
		t.Fatalf("exactly the emptied environment: %v\n%s", err, out)
	}
	fn := "BASH_FUNC_ls%%=() { return 0; }"
	if !shellPassesOn(t, "/bin/sh", "/bin/sh", fn) {
		t.Skip("/bin/sh drops BASH_FUNC_ variables (as dash does): nothing of them reaches the script or its tools")
	}
	cmd = exec.Command("/bin/sh", script, "--check-env")
	cmd.Env = append(clean, fn)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "BASH_FUNC_ls%% is set") {
		t.Errorf("the emptied environment and a function: %v\n%s", err, out)
	}
}

// shellPassesOn says whether shell, started as argv0, keeps the environment
// variable kv in the environment of the programs it runs. dash drops variables
// whose names aren't shell names, such as BASH_FUNC_ls%%.
func shellPassesOn(t *testing.T, shell, argv0, kv string) bool {
	t.Helper()
	cmd := exec.Command(shell, "-c", "/usr/bin/env")
	cmd.Args[0] = argv0
	cmd.Env = []string{"PATH=/usr/bin:/bin", kv}
	out, err := cmd.Output()
	name, _, _ := strings.Cut(kv, "=")
	return err == nil && strings.Contains(string(out), name+"=")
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
