// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// When the pending table is full, approved requests waiting for their
// devices are never the ones dropped.
func TestDropOldestKeepsApproved(t *testing.T) {
	now := time.Now()
	e := enrollments{pending: map[string]*pending{
		"approved-old": {created: now.Add(-time.Hour), result: &api.EnrollResult{}},
		"waiting-new":  {created: now},
		"waiting-old":  {created: now.Add(-time.Minute)},
	}}
	unapproved := func(p *pending) bool { return p.result == nil }
	if !e.dropOldest(unapproved) {
		t.Fatal("nothing dropped")
	}
	if _, ok := e.pending["waiting-old"]; ok {
		t.Fatal("oldest unapproved request kept")
	}
	if _, ok := e.pending["approved-old"]; !ok {
		t.Fatal("approved request dropped")
	}
	e.dropOldest(unapproved)
	if e.dropOldest(unapproved) {
		t.Fatal("dropped an approved request")
	}
	if len(e.pending) != 1 {
		t.Fatalf("left %d", len(e.pending))
	}
}
