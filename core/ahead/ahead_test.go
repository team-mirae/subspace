// SPDX-License-Identifier: BSD-2-Clause

package ahead

import (
	"math/rand/v2"
	"slices"
	"testing"
)

func TestTimes(t *testing.T) {
	var a Times[string]
	if a.Has("") || a.Last() != "" || a.Passed("z") != "" {
		t.Fatal("the zero value has times")
	}
	a.Remove("a")
	for _, x := range []string{"c", "a", "b", "a"} {
		a.Add(x)
	}
	if !a.Has("a") || !a.Has("b") || !a.Has("c") || a.Has("aa") || a.Last() != "c" || len(a.t) != 3 {
		t.Fatalf("%q", a.t)
	}
	if got := a.Passed("0"); got != "" {
		t.Fatalf("passed before the first: %q", got)
	}
	if got := a.Passed("b"); got != "b" || a.Has("a") || a.Has("b") || !a.Has("c") {
		t.Fatalf("passed: %q, left %q", got, a.t)
	}
	a.Remove("c")
	if a.Has("c") || a.Last() != "" {
		t.Fatal("still there")
	}
	a.Add("d")
	if got := a.Passed("e"); got != "d" || a.t != nil {
		t.Fatalf("passed: %q, left %q", got, a.t)
	}
}

// Too many: the latest are kept, for a far time is held against the last.
func TestTimesAreBounded(t *testing.T) {
	var a Times[int]
	all := rand.New(rand.NewPCG(1, 2)).Perm(3 * most)
	for _, x := range all {
		a.Add(x)
	}
	if len(a.t) != most || a.Last() != 3*most-1 || !slices.IsSorted(a.t) {
		t.Fatalf("%d kept, the last %d", len(a.t), a.Last())
	}
}
