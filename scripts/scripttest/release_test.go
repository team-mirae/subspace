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

// The release build ignores GOFLAGS from the environment and from the
// user's go env file, and any go.work: none of them can put an -overlay or
// a -toolexec into it.
func TestReleaseBuildEnvironment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	home := t.TempDir()
	envFile := filepath.Join(home, "goenv")
	os.WriteFile(envFile, []byte("GOFLAGS=-toolexec=/bin/false\n"), 0o644)
	script, _ := filepath.Abs("../release.sh")
	cmd := exec.Command("/bin/sh", script, "--check-env")
	cmd.Env = []string{"PATH=" + filepath.Dir(goBin) + ":/usr/bin:/bin", "HOME=" + home,
		"GOFLAGS=-overlay=/tmp/overlay.json", "GOENV=" + envFile, "GOWORK=" + filepath.Join(home, "go.work"),
		"GOCACHE=" + filepath.Join(home, "cache"), "GOTOOLCHAIN=auto"}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "build environment is clean") {
		t.Fatalf("release.sh --check-env: %v\n%s", err, out)
	}
}
