// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Under the race detector client/pq takes minutes, and go test ends a
// package after ten unless told otherwise: the race run says how long.
func TestRaceRunHasTheTimeItNeeds(t *testing.T) {
	b, err := os.ReadFile("../test.sh")
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	for line := range strings.Lines(string(b)) {
		if strings.HasPrefix(strings.TrimSpace(line), "#") || !strings.Contains(line, "go test") || !strings.Contains(line, " -race") {
			continue
		}
		runs++
		m := regexp.MustCompile(` -timeout (\S+)`).FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("no -timeout: %s", line)
		}
		if d, err := time.ParseDuration(m[1]); err != nil || d < 20*time.Minute {
			t.Errorf("-timeout %s, want 20m at least", m[1])
		}
	}
	if runs == 0 {
		t.Fatal("test.sh runs nothing with the race detector")
	}
}
