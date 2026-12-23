// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A budget key can add about its budget to the journal in a day and no
// more; other keys and unbudgeted actors are not held up, a refused commit
// writes nothing, and the budget fills again with time.
func TestJournalBudget(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	const perDay = 64 << 10
	s, _, err := Open(dir, testSchema, Options{SnapshotEvery: 1 << 30, Now: func() time.Time { return now }, JournalBudgetBytes: perDay,
		JournalBudget: func(a Actor, action string) (string, int) {
			if action == "free" {
				return "", 0
			}
			return a.UserID, 1
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	jsize := func() int64 {
		fi, err := os.Stat(filepath.Join(dir, journalName))
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	n := 0
	write := func(user, action string) error {
		n++
		return s.Update(Actor{UserID: user}, action, func(tx *Tx) error {
			return Insert(tx, parents, parent{ID: fmt.Sprint("p", n), Name: fmt.Sprint(n, strings.Repeat("x", 1000))})
		})
	}
	start := jsize()
	var done int
	for done = 0; done < 1000; done++ {
		if err := write("u1", "add"); err != nil {
			if !errors.Is(err, ErrBudget) {
				t.Fatal(err)
			}
			break
		}
	}
	grew := jsize() - start
	if done == 0 || done == 1000 || grew > perDay+perDay/10 || grew < perDay/2 {
		t.Fatalf("%d commits and %d journal bytes on a budget of %d", done, grew, perDay)
	}
	// The refused commit left nothing behind, and its number is the next
	// commit's.
	seq, rows := s.Seq(), countParents(t, s)
	if err := write("u1", "add"); !errors.Is(err, ErrBudget) || s.Seq() != seq || countParents(t, s) != rows || jsize() != start+grew {
		t.Fatalf("refused commit: %v, seq %d -> %d", err, seq, s.Seq())
	}
	// Someone else, an action outside the budget, and an actor without a
	// key are not affected.
	for _, w := range [][2]string{{"u2", "add"}, {"u1", "free"}, {"", "add"}} {
		if err := s.Update(Actor{UserID: w[0], Host: map[bool]string{true: "host:test"}[w[0] == ""]}, w[1], func(tx *Tx) error {
			n++
			return Insert(tx, parents, parent{ID: fmt.Sprint("p", n), Name: fmt.Sprint(n)})
		}); err != nil {
			t.Fatalf("%q %q: %v", w[0], w[1], err)
		}
	}
	// An hour gives back a twenty-fourth: two commits of about 1.2 kB,
	// not the day's worth.
	now = now.Add(time.Hour)
	for done = 0; done < 1000; done++ {
		if err := write("u1", "add"); err != nil {
			break
		}
	}
	if done < 1 || done > 3 {
		t.Fatalf("%d commits after an hour", done)
	}
	now = now.Add(48 * time.Hour)
	before := jsize()
	for done = 0; done < 1000; done++ {
		if err := write("u1", "add"); err != nil {
			break
		}
	}
	if grew := jsize() - before; grew > perDay+perDay/10 || grew < perDay/2 {
		t.Fatalf("after two idle days: %d bytes; the budget holds one day's worth, not more", grew)
	}
}

// One commit bigger than a whole day's budget is let through when nothing
// was spent, so no change is impossible for good; the next one waits.
func TestJournalBudgetOversized(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	s, _, err := Open(t.TempDir(), testSchema, Options{Now: func() time.Time { return now }, JournalBudgetBytes: 512,
		JournalBudget: func(a Actor, _ string) (string, int) { return a.UserID, 1 }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	big := func(id string) error {
		return s.Update(Actor{UserID: "u"}, "add", func(tx *Tx) error {
			return Insert(tx, parents, parent{ID: id, Name: id + strings.Repeat("x", 4000)})
		})
	}
	if err := big("a"); err != nil {
		t.Fatal(err)
	}
	if err := big("b"); !errors.Is(err, ErrBudget) {
		t.Fatalf("second oversized commit: %v", err)
	}
	now = now.Add(24 * time.Hour)
	if err := big("b"); err != nil {
		t.Fatal(err)
	}
}

// A key with several shares has that many times the budget, and fills it
// again at that many times the rate.
func TestJournalBudgetShares(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	const share = 16 << 10
	s, _, err := Open(t.TempDir(), testSchema, Options{Now: func() time.Time { return now }, JournalBudgetBytes: share,
		JournalBudget: func(a Actor, _ string) (string, int) { return a.UserID, len(a.UserID) }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	n := 0
	spend := func(user string) (commits int) {
		for ; commits < 1000; commits++ {
			n++
			err := s.Update(Actor{UserID: user}, "add", func(tx *Tx) error {
				return Insert(tx, parents, parent{ID: fmt.Sprint("p", n), Name: fmt.Sprint(n, strings.Repeat("x", 500))})
			})
			if errors.Is(err, ErrBudget) {
				return commits
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		return commits
	}
	one, four := spend("a"), spend("bbbb")
	if one == 0 || four < 4*one || four > 4*one+4 {
		t.Fatalf("%d commits on one share, %d on four", one, four)
	}
	now = now.Add(12 * time.Hour)
	if one, again := spend("a"), spend("bbbb"); again < four/2-1 || again > four/2+1 || again < 3*one {
		t.Fatalf("half a day later: %d commits on one share, %d on four, which had %d at first", one, again, four)
	}
}

// The default budget: a sixteenth of what the journal can take per day
// while keeping JournalMinAge.
func TestJournalBudgetDefault(t *testing.T) {
	s, _, err := Open(t.TempDir(), testSchema, Options{JournalBudget: func(a Actor, _ string) (string, int) { return a.UserID, 1 }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := s.budgetBytes()
	want := float64(4*defaultKeep) * defaultSegment / 30 / 16
	if got != want || got < 2<<20 || got > 3<<20 {
		t.Fatalf("default budget %.0f bytes a day, want %.0f", got, want)
	}
}
