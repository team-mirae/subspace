// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// A node that left peers out of its map because their keys changed says
// so with its report (round 11): the coordinator, which never changes a
// node's keys, logs it once for each set the node reports, and takes only
// what looks like node ids into its log.
func TestKeyChangesAreLogged(t *testing.T) {
	c := bareCoordinator(time.Now())
	logs := &bytes.Buffer{}
	c.Log = slog.New(slog.NewTextHandler(logs, nil))
	count := func() int { return strings.Count(logs.String(), "keys are not the ones") }

	c.noteKeyChanges("laptop", nil)
	if logs.Len() != 0 {
		t.Fatalf("a report without key changes was logged: %s", logs)
	}
	c.noteKeyChanges("laptop", []string{"db"})
	c.noteKeyChanges("laptop", []string{"db"})
	if count() != 1 || !strings.Contains(logs.String(), "node=laptop") || !strings.Contains(logs.String(), "db") {
		t.Fatalf("one set reported twice: logged %d times: %s", count(), logs)
	}
	c.noteKeyChanges("laptop", []string{"db", "web"})
	c.noteKeyChanges("desktop", []string{"db"})
	if count() != 3 {
		t.Fatalf("another set, and another node: logged %d times, want 3", count())
	}
	c.noteKeyChanges("laptop", nil)
	if !strings.Contains(logs.String(), "no longer reports") {
		t.Fatal("that it stopped is not logged")
	}
	// What a node sends is not written to the log as it is.
	logs.Reset()
	many := []string{"a b", "x\ny", "", strings.Repeat("z", 65)}
	for i := 0; i < 40; i++ {
		many = append(many, "n"+strings.Repeat("0", i))
	}
	c.noteKeyChanges("phone", many)
	out := logs.String()
	if strings.Contains(out, "a b") || strings.Contains(out, "x\\ny") || strings.Contains(out, strings.Repeat("z", 65)) || strings.Count(out, "n0") > 16 {
		t.Fatalf("ids that are no node ids, or too many of them, in the log: %s", out)
	}
}
