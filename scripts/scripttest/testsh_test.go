// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

// Under the race detector client/pq takes minutes, and go test ends a
// package after ten unless told otherwise: the race runs say how long. The
// second one is for the code that only Linux builds, and part of test.sh.
func TestRaceRunHasTheTimeItNeeds(t *testing.T) {
	for _, name := range []string{"../test.sh", "../../test/race/run.sh"} {
		runs := 0
		for line := range strings.Lines(readFile(t, name)) {
			if strings.HasPrefix(strings.TrimSpace(line), "#") || !strings.Contains(line, "go test -") || !strings.Contains(line, " -race") {
				continue
			}
			runs++
			m := regexp.MustCompile(` -timeout (\S+)`).FindStringSubmatch(line)
			if m == nil {
				t.Fatalf("%s: no -timeout: %s", name, line)
			}
			if d, err := time.ParseDuration(m[1]); err != nil || d < 20*time.Minute {
				t.Errorf("%s: -timeout %s, want 20m at least", name, m[1])
			}
		}
		if runs == 0 {
			t.Fatalf("%s runs nothing with the race detector", name)
		}
	}
	if !regexp.MustCompile(`(?m)^\tfiltered .* test/race/run\.sh$`).MatchString(readFile(t, "../test.sh")) {
		t.Fatal("test.sh doesn't run test/race/run.sh")
	}
}

// Making inputs smaller takes up to a minute for each, out of the seconds a
// target has: the fuzz run leaves it out.
func TestFuzzRunSpendsItsTimeOnNewInputs(t *testing.T) {
	runs := 0
	for line := range strings.Lines(readFile(t, "../test.sh")) {
		if strings.HasPrefix(strings.TrimSpace(line), "#") || !strings.Contains(line, "go test") || !strings.Contains(line, " -fuzztime ") {
			continue
		}
		runs++
		if !strings.Contains(line, " -fuzzminimizetime 0 ") {
			t.Errorf("no -fuzzminimizetime 0: %s", line)
		}
	}
	if runs == 0 {
		t.Fatal("test.sh fuzzes nothing")
	}
}
