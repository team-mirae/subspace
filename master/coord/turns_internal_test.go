// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"fmt"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
)

// Past the burst an owner's nodes have their turns in the order they ask, keep
// them however often they ask again, and lose nobody's but their own. Another
// owner's node waits for nothing.
func TestWholeTurns(t *testing.T) {
	var turns wholeTurns
	s, now := limitSpecs[limitSyncWhole], time.Now()
	want := func(id, owner string, d time.Duration) {
		t.Helper()
		if got := turns.wait(id, owner, now); got != d {
			t.Errorf("%s of %s waits %v, want %v", id, owner, got, d)
		}
	}
	for i := range s.burst {
		want(fmt.Sprint("n", i%7), "alice", 0)
	}
	want("a", "alice", 1*s.every)
	want("b", "alice", 2*s.every)
	want("c", "alice", 3*s.every)
	want("x", "bob", 0)
	now = now.Add(s.every / 2)
	for range 100 {
		want("a", "alice", s.every/2)
	}
	now = now.Add(5 * s.every / 2) // c's turn; a and b haven't come for theirs
	want("c", "alice", 0)
	want("c", "alice", 1*s.every) // a new one
	want("a", "alice", 0)
	want("a", "alice", 2*s.every)
	turns.prune(map[string]model.Node{"a": {}, "c": {}})
	if _, ok := turns.due["b"]; ok || len(turns.due) != 2 {
		t.Errorf("turns are kept for %v, want a and c", turns.due)
	}
	now = now.Add(time.Duration(2*s.burst) * s.every)
	want("a", "alice", 0) // the one it had
	for i := range s.burst {
		want(fmt.Sprint("n", i%7), "alice", 0)
	}
	want("n0", "alice", s.every)
}
