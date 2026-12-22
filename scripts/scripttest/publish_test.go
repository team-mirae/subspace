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
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home, "RELEASE_YUBIKEY=no", "AWS_REGION=us-west-2"}
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "no master instance id") {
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

// Without --mesh or --instance-connect the release goes through the base
// stack's bucket: a bucket that can't be found is said before anything is
// built or signed.
func TestPublishNeedsTheBucketBeforeBuilding(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	os.Mkdir(bin, 0o755)
	calls := filepath.Join(home, "aws-calls")
	os.WriteFile(filepath.Join(bin, "aws"), []byte("#!/bin/sh\necho \"$*\" >> '"+calls+"'\n"), 0o755)
	script, _ := filepath.Abs("../publish.sh")
	cmd := exec.Command("/bin/sh", script, "v1.2.3", "--signed")
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home, "RELEASE_YUBIKEY=no", "AWS_REGION=us-west-2", "BASE_STACK=net2-base"}
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "no artifact bucket") {
		t.Fatalf("publish.sh: %v\n%s", err, out)
	}
	if b, err := os.ReadFile(calls); err != nil || !strings.Contains(string(b), "--stack-name net2-base") {
		t.Errorf("BASE_STACK was not the stack asked for the bucket: %q %v", b, err)
	}
}

// The scripts that build, sign and deploy refuse exported shell functions
// (BASH_FUNC_..., which macOS's /bin/sh imports) before any of them can run
// in place of a tool or builtin.
func TestScriptsRefuseExportedFunctions(t *testing.T) {
	// Each with arguments it refuses for a reason of its own, for a shell
	// that drops the functions.
	for _, args := range [][]string{{"publish.sh", "v1.2.3", "--signed", "--instance-connect"}, {"release-docker.sh", "--compare"},
		{"deploy-next.sh", "status"}, {"release-mfa.sh"}} {
		t.Run(args[0], func(t *testing.T) { refusesExportedFunctions(t, args[0], args[1:]...) })
	}
}

func refusesExportedFunctions(t *testing.T, name string, args ...string) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	shells := [][2]string{{"/bin/sh", "/bin/sh"}}
	if bash, err := exec.LookPath("bash"); err == nil {
		shells = append(shells, [2]string{bash, "sh"})
	}
	script, _ := filepath.Abs("../" + name)
	for _, sh := range shells {
		home := t.TempDir()
		marks := filepath.Join(home, "ran")
		os.Mkdir(marks, 0o755)
		env := []string{"PATH=/usr/bin:/bin", "HOME=" + home, "RELEASE_YUBIKEY=no", "DEPLOY_ENV=" + filepath.Join(home, "none")}
		for _, name := range []string{"[", "test", "echo", "cd", "command", "eval", "printf", "dirname", "grep",
			"cp", "tar", "git", "aws", "mktemp", "rm", "env", "sed"} {
			env = append(env, "BASH_FUNC_"+name+"%%=() { /usr/bin/touch '"+marks+"/"+name+"'; return 0; }")
		}
		cmd := exec.Command(sh[0], append([]string{script}, args...)...)
		cmd.Args[0] = sh[1]
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		// A shell that drops such variables (dash) passes neither functions nor the
		// variables on; then the script goes on to its own first refusal, still
		// without running any of them.
		if shellPassesOn(t, sh[0], sh[1], env[len(env)-1]) {
			if err == nil || !strings.Contains(string(out), "exported shell functions") {
				t.Errorf("%s as %s: %v\n%s", sh[0], sh[1], err, out)
			}
		} else if err == nil || strings.Contains(string(out), "exported shell functions") {
			t.Errorf("%s as %s, which drops BASH_FUNC_ variables: %v\n%s", sh[0], sh[1], err, out)
		}
		if ran, _ := os.ReadDir(marks); len(ran) > 0 {
			var names []string
			for _, e := range ran {
				names = append(names, e.Name())
			}
			t.Errorf("%s as %s: %s ran functions from the environment: %v", sh[0], sh[1], name, names)
		}
	}
}
