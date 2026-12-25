// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/master/store"
)

// A command whose change is not committed prints the error and nothing that
// reads as if it had been made.
func TestFailedCommitPrintsNoSuccess(t *testing.T) {
	c, _ := relayWorld(t)
	// The store refuses this one at the commit, after the command has
	// written its line.
	if out, err := run(t, c, "dns set", "files", "aws"); err == nil || out != "" {
		t.Errorf("dns set on a relay: %q, %v", out, err)
	}
	if out := mustRun(t, c, "dns list"); strings.Contains(out, "files") {
		t.Fatalf("test bug: the record was made:\n%s", out)
	}
	// What was printed before the change stays.
	e := &env{c: c, caller: "test", out: &bytes.Buffer{}}
	e.printf("before\n")
	err := e.update("test", func(*store.Tx) error { e.printf("done\n"); return errors.New("no") })
	if err == nil || e.out.String() != "before\n" {
		t.Errorf("after a change that failed: %q, %v", e.out, err)
	}
}
