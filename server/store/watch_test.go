// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"testing"
)

// note is a row of an unwatched table in the test schema: state that feeds
// nothing waiting on Watch.
type note struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

var notes = Define(testSchema, &Table[note]{
	Name:      "notes",
	ID:        func(n *note) string { return n.ID },
	Unwatched: true,
})

func putNote(t *testing.T, s *Store, id, text string) {
	t.Helper()
	if err := s.Update(host, "note", func(tx *Tx) error { return Put(tx, notes, note{ID: id, Text: text}) }); err != nil {
		t.Fatal(err)
	}
}

func woken(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// Findings #43 and #104: a commit to a table that feeds no network map
// woke every node's long-poll, each of which then rebuilt its map. Such
// tables are marked Unwatched: their commits advance Seq, are stored and
// audited like any other, and leave Watch alone.
func TestUnwatchedTableDoesNotWakeWatchers(t *testing.T) {
	dir := t.TempDir()
	s, _ := open(t, dir)
	addParent(t, s, "p1", "alpha")
	w1, ch := s.Watch()
	seq := s.Seq()

	putNote(t, s, "n1", "one")
	putNote(t, s, "n1", "two")
	if s.Seq() != seq+2 {
		t.Fatalf("seq %d after two unwatched commits from %d", s.Seq(), seq)
	}
	if w2, ch2 := s.Watch(); w2 != w1 || ch2 != ch || woken(ch) {
		t.Fatalf("unwatched commits moved Watch: %d -> %d, woken %v", w1, w2, woken(ch))
	}
	if auditCount(t, s) != 3 {
		t.Fatalf("%d audit rows, want 3: unwatched commits are audited too", auditCount(t, s))
	}

	// A commit that touches both wakes.
	if err := s.Update(host, "both", func(tx *Tx) error {
		if err := Put(tx, notes, note{ID: "n2", Text: "x"}); err != nil {
			return err
		}
		return Insert(tx, parents, parent{ID: "p2", Name: "beta"})
	}); err != nil {
		t.Fatal(err)
	}
	w3, ch3 := s.Watch()
	if !woken(ch) || w3 != s.Seq() || woken(ch3) {
		t.Fatalf("a commit to a watched table: woken %v, watch seq %d, store seq %d", woken(ch), w3, s.Seq())
	}

	// Unwatched rows are state like any other: in snapshots and replayed.
	s.Close()
	s, _ = open(t, dir)
	defer s.Close()
	var got note
	s.View(func(v *View) error { got, _ = Get(v, notes, "n1"); return nil })
	if got.Text != "two" {
		t.Fatalf("unwatched row after reopen: %+v", got)
	}
	// After a restart Watch starts at the store's seq, so versions built
	// on it never go backwards.
	if w, _ := s.Watch(); w != s.Seq() || w < w3 {
		t.Fatalf("Watch after reopen: %d, store seq %d, before %d", w, s.Seq(), w3)
	}
}

func TestSchemaTables(t *testing.T) {
	got := map[string]TableInfo{}
	for _, ti := range testSchema.Tables() {
		got[ti.Name] = ti
	}
	for name, want := range map[string]TableInfo{
		"parent":   {Name: "parent"},
		"notes":    {Name: "notes", Unwatched: true},
		"events":   {Name: "events", Journal: true},
		AuditTable: {Name: AuditTable, Journal: true},
	} {
		if got[name] != want {
			t.Errorf("table %s: %+v, want %+v", name, got[name], want)
		}
	}
}

// TableVersion changes when, and only when, a commit changes the table.
func TestTableVersion(t *testing.T) {
	s, _ := open(t, t.TempDir())
	defer s.Close()
	ver := func(tab *Table[parent]) (v uint64) {
		s.View(func(r *View) error { v, _ = TableVersion(r, tab); return nil })
		return v
	}
	addParent(t, s, "p1", "alpha")
	v1 := ver(parents)
	putNote(t, s, "n1", "x") // another table
	addEvent(t, s, "e1")     // a journal table
	s.Update(host, "noop", func(tx *Tx) error { return Put(tx, parents, parent{ID: "p1", Name: "alpha"}) })
	if got := ver(parents); got != v1 {
		t.Fatalf("version moved without a change to the table: %d -> %d", v1, got)
	}
	addParent(t, s, "p2", "beta")
	v2 := ver(parents)
	if v2 <= v1 {
		t.Fatalf("version after a change: %d, before %d", v2, v1)
	}
	// A transaction has the committed version until it writes the table,
	// and none afterwards: it then sees rows no version describes.
	s.Update(host, "tx", func(tx *Tx) error {
		if v, ok := TableVersion(tx, parents); !ok || v != v2 {
			t.Errorf("version in a transaction before its write: %d %v", v, ok)
		}
		if err := Put(tx, parents, parent{ID: "p3", Name: "gamma"}); err != nil {
			return err
		}
		if _, ok := TableVersion(tx, parents); ok {
			t.Error("a transaction that wrote the table still reports a version")
		}
		if _, ok := TableVersion(tx, children); !ok {
			t.Error("no version for a table the transaction didn't write")
		}
		return nil
	})
}
