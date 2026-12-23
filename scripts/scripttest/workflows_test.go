// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// uncommented returns the lines of a workflow without comments and blanks.
func uncommented(t *testing.T, name string) []string {
	t.Helper()
	var lines []string
	for line := range strings.Lines(readFile(t, name)) {
		line, _, _ = strings.Cut(line, " #")
		if line = strings.TrimRight(line, " \t\r\n"); line != "" && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			lines = append(lines, line)
		}
	}
	return lines
}

// The workflows run the code of anyone who opens a pull request: they hold no
// secret, can't write to the repository, and run no action that could change
// under them.
func TestWorkflowsHoldNothing(t *testing.T) {
	names, _ := filepath.Glob("../../.github/workflows/*")
	if len(names) == 0 {
		t.Fatal("no workflows")
	}
	pinned := regexp.MustCompile(`^\s*(- )?uses: [\w./-]+@[0-9a-f]{40}$`)
	for _, name := range names {
		lines := uncommented(t, name)
		at := slices.Index(lines, "permissions:")
		if at < 0 || at+2 >= len(lines) || lines[at+1] != "  contents: read" || strings.HasPrefix(lines[at+2], " ") {
			t.Errorf("%s: want permissions for the whole workflow, and contents: read alone", name)
		}
		for i, line := range lines {
			if i != at && strings.Contains(line, "permissions:") {
				t.Errorf("%s: permissions of its own: %s", name, line)
			}
			if strings.Contains(line, "uses:") && !pinned.MatchString(line) {
				t.Errorf("%s: an action that is not pinned to a commit: %s", name, line)
			}
			for _, no := range []string{"pull_request_target", "workflow_run", "secrets.", "github.token"} {
				if strings.Contains(line, no) {
					t.Errorf("%s: %s", name, line)
				}
			}
		}
	}
}

// The check that main requires is the job "basic". It runs on every pull
// request, runs all it is meant to, and is green only if each part passed: a
// job that is skipped counts as passed, so there is only this one, and
// nothing in it is allowed to fail.
func TestBasicWorkflowCannotPassWithoutItsParts(t *testing.T) {
	lines := uncommented(t, "../../.github/workflows/basic.yml")
	if at := slices.Index(lines, "  pull_request:"); at < 0 || strings.HasPrefix(lines[at+1], "   ") {
		t.Error("want the trigger pull_request, without a filter")
	}
	jobs := slices.Index(lines, "jobs:")
	if jobs < 0 {
		t.Fatal("no jobs")
	}
	var runs []string
	for _, line := range lines[jobs+1:] {
		key, value, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "- "), ": ")
		switch indent := len(line) - len(strings.TrimLeft(line, " ")); {
		case indent <= 2 && line != "  basic:":
			t.Errorf("a second job, or something after the jobs: %s", line)
		case key == "if" && (indent != 8 || value != "${{ !cancelled() }}"):
			t.Errorf("a condition that may skip a part: %s", line)
		case key == "needs" || key == "needs:" || key == "continue-on-error" || key == "strategy:" || key == "shell":
			t.Errorf("the job must not depend on another, or go on after a failure: %s", line)
		case key == "run":
			runs = append(runs, value)
		}
	}
	want := []string{"go test -count=1 -v ./test/contract", "./scripts/check.sh", "go vet ./...", "go test -count=1 ./..."}
	if !slices.Equal(runs, want) {
		t.Errorf("basic runs\n\t%s\nwant\n\t%s", strings.Join(runs, "\n\t"), strings.Join(want, "\n\t"))
	}
}
