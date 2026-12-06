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

// publish.sh runs the system's own tools, not ones put first on PATH, and
// finds the AWS CLI on PATH once and calls it by that path. Here the stack
// lookup of --instance-connect is the first AWS call; the stub answers with
// nothing, so publish stops there, before anything is built.
func TestPublishIgnoresToolsOnPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	marks := filepath.Join(home, "ran")
	os.Mkdir(bin, 0o755)
	os.Mkdir(marks, 0o755)
	for _, tool := range []string{"grep", "dirname", "cp", "tar", "git", "tr", "cut", "mktemp", "rm", "mkdir",
		"basename", "base64", "ssh", "ssh-keygen", "printf"} {
		os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\n/usr/bin/touch '"+marks+"/"+tool+"'\n"+
			"for d in /usr/bin /bin; do [ -x $d/"+tool+" ] && exec $d/"+tool+" \"$@\"; done\nexit 127\n"), 0o755)
	}
	calls := filepath.Join(home, "aws-calls")
	os.WriteFile(filepath.Join(bin, "aws"), []byte("#!/bin/sh\necho \"$*\" >> '"+calls+"'\n"), 0o755)
	script, _ := filepath.Abs("../publish.sh")
	cmd := exec.Command("/bin/sh", script, "v1.2.3", "--signed", "--instance-connect")
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home, "RELEASE_YUBIKEY=no"}
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "no coordinator instance id") {
		t.Fatalf("publish.sh: %v\n%s", err, out)
	}
	if b, err := os.ReadFile(calls); err != nil || !strings.Contains(string(b), "cloudformation describe-stacks") {
		t.Errorf("the aws CLI on PATH was not used for the stack lookup: %q %v", b, err)
	}
	if ran, _ := os.ReadDir(marks); len(ran) > 0 {
		var names []string
		for _, e := range ran {
			names = append(names, e.Name())
		}
		t.Errorf("publish.sh ran tools found on PATH: %v", names)
	}
}
