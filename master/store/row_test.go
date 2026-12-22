// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// item is a row with two unique keys and references, for the tests of what
// a row keeps of itself.
type item struct {
	ID   string   `json:"id"`
	Name string   `json:"name,omitempty"`
	Addr string   `json:"addr,omitempty"`
	Uses []string `json:"uses,omitempty"` // tools
}

type tool struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

var (
	rowSchema = NewSchema()
	tools     = Define(rowSchema, &Table[tool]{Name: "tool", ID: func(t *tool) string { return t.ID }})
	items     = Define(rowSchema, &Table[item]{
		Name: "item",
		ID:   func(i *item) string { return i.ID },
		Unique: []Unique[item]{
			{Name: "name", Key: func(i *item) (string, bool) { return i.Name, i.Name != "" }},
			{Name: "addr", Key: func(i *item) (string, bool) { return i.Addr, i.Addr != "" }},
		},
		Refs: []Ref[item]{{Name: "uses", Table: "tool", IDs: func(i *item) []string { return i.Uses }}},
	})
)

func openRows(t *testing.T, dir string) *Store {
	t.Helper()
	s, _, err := Open(dir, rowSchema, Options{SnapshotEvery: 40})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func rowsOf[T any](s *Store, tab *Table[T]) (out []*T) {
	s.View(func(v *View) error { out = Rows(v, tab); return nil })
	return out
}

// A row is decoded once and is the same value for every reader until a
// commit changes it, and that commit changes no other row's.
func TestRowsAreSharedUntilTheyChange(t *testing.T) {
	s := openRows(t, t.TempDir())
	defer s.Close()
	put := func(what string, fn func(tx *Tx) error) {
		t.Helper()
		if err := s.Update(host, what, fn); err != nil {
			t.Fatal(err)
		}
	}
	put("fill", func(tx *Tx) error {
		Put(tx, tools, tool{ID: "t1", Kind: "saw"})
		Put(tx, items, item{ID: "b", Name: "bench", Uses: []string{"t1"}})
		return Put(tx, items, item{ID: "a", Name: "axe"})
	})
	first := rowsOf(s, items)
	if len(first) != 2 || first[0].ID != "a" || first[1].ID != "b" {
		t.Fatalf("rows: %+v", first)
	}
	put("another table", func(tx *Tx) error { return Put(tx, tools, tool{ID: "t2", Kind: "file"}) })
	if again := rowsOf(s, items); !slices.Equal(first, again) {
		t.Fatal("a commit to another table: the rows are other values")
	}
	put("change b, add c", func(tx *Tx) error {
		Put(tx, items, item{ID: "b", Name: "board"})
		return Put(tx, items, item{ID: "c", Name: "clamp"})
	})
	second := rowsOf(s, items)
	if len(second) != 3 || second[0] != first[0] || second[1] == first[1] || second[1].Name != "board" || second[2].Name != "clamp" {
		t.Fatalf("after a change of b: %+v", second)
	}
	if first[1].Name != "bench" {
		t.Fatal("a value read before a commit changed with it")
	}
	put("remove a", func(tx *Tx) error { return Delete(tx, items, "a") })
	if third := rowsOf(s, items); !slices.Equal(third, second[1:]) {
		t.Fatalf("after a was removed: %+v", third)
	}

	// Get and List give copies of the caller's own.
	s.View(func(v *View) error {
		one, _ := Get(v, items, "b")
		one.Name = "mine"
		all := List(v, items)
		all[0].Name = "mine too"
		kept := Filter(v, items, func(i *item) bool { return i.ID == "b" })
		kept[0].Name = "also mine"
		if p, ok := Look(v, items, "b"); !ok || p != second[1] || p.Name != "board" {
			t.Fatalf("Look after changes to copies: %+v", p)
		}
		if _, ok := Look(v, items, "a"); ok {
			t.Fatal("Look finds a deleted row")
		}
		return nil
	})
}

// A transaction reads its own writes, and what it wrote and never
// committed is nowhere afterwards.
func TestRowsInATransaction(t *testing.T) {
	s := openRows(t, t.TempDir())
	defer s.Close()
	s.Update(host, "fill", func(tx *Tx) error {
		Put(tx, items, item{ID: "a", Name: "axe"})
		return Put(tx, items, item{ID: "b", Name: "bench"})
	})
	before := rowsOf(s, items)
	names := func(r Reader) (out []string) {
		for _, i := range Rows(r, items) {
			out = append(out, i.ID+"="+i.Name)
		}
		return out
	}
	change := func(tx *Tx) {
		Put(tx, items, item{ID: "a", Name: "anvil"})
		Put(tx, items, item{ID: "0", Name: "awl"})
		Delete(tx, items, "b")
		if got, want := names(tx), []string{"0=awl", "a=anvil"}; !slices.Equal(got, want) {
			t.Errorf("rows in the transaction: %v, want %v", got, want)
		}
	}
	gaveUp := errors.New("gave up")
	if err := s.Update(host, "rolled back", func(tx *Tx) error { change(tx); return gaveUp }); err != gaveUp {
		t.Fatal(err)
	}
	if err := s.Update(host, "refused", func(tx *Tx) error {
		change(tx)
		return Put(tx, items, item{ID: "z", Uses: []string{"no such tool"}})
	}); !errors.Is(err, ErrConstraint) {
		t.Fatal(err)
	}
	if after := rowsOf(s, items); !slices.Equal(before, after) {
		t.Fatalf("rows after two transactions that failed: %+v", after)
	}
	if err := s.Update(host, "committed", func(tx *Tx) error { change(tx); return nil }); err != nil {
		t.Fatal(err)
	}
	s.View(func(v *View) error {
		if got, want := names(v), []string{"0=awl", "a=anvil"}; !slices.Equal(got, want) {
			t.Errorf("rows after the commit: %v, want %v", got, want)
		}
		return nil
	})
}

// Modifying what Rows returned would change it for every reader: in test
// binaries the store says so, at the next commit to the row or when it is
// closed.
func TestAModifiedSharedRowIsNoticed(t *testing.T) {
	caught := func(fn func()) (msg string) {
		defer func() {
			if p := recover(); p != nil {
				msg = fmt.Sprint(p)
			}
		}()
		fn()
		return ""
	}
	fill := func(s *Store) {
		s.Update(host, "fill", func(tx *Tx) error {
			Put(tx, tools, tool{ID: "t1"})
			Put(tx, tools, tool{ID: "t2"})
			return Put(tx, items, item{ID: "a", Name: "axe", Uses: []string{"t1", "t2"}})
		})
	}
	s := openRows(t, t.TempDir())
	fill(s)
	mine := *rowsOf(s, items)[0]
	mine.Uses = slices.DeleteFunc(mine.Uses, func(id string) bool { return id == "t1" }) // writes to the shared array
	if msg := caught(func() {
		s.Update(host, "rename", func(tx *Tx) error { return Put(tx, items, item{ID: "a", Name: "adze"}) })
	}); !strings.Contains(msg, `item "a" was modified`) {
		t.Fatalf("a commit over a modified row: %q", msg)
	}

	s = openRows(t, t.TempDir())
	fill(s)
	rowsOf(s, items)[0].Name = "adze"
	if msg := caught(func() { s.Close() }); !strings.Contains(msg, `item "a" was modified`) {
		t.Fatalf("closing over a modified row: %q", msg)
	}
}

// What a row keeps of its keys and references never decides otherwise than
// a look at all the rows would: random transactions on few ids and few
// keys, so that most of them collide with something, each judged by a
// plain model of the tables too.
func TestConstraintsAgreeWithAModel(t *testing.T) {
	seed := rand.Uint64()
	t.Logf("seed %d", seed)
	rng := rand.New(rand.NewPCG(seed, 1))
	dir := t.TempDir()
	s := openRows(t, dir)
	type state struct {
		items map[string]item
		tools map[string]tool
	}
	valid := func(st state) bool {
		names, addrs := map[string]bool{}, map[string]bool{}
		for _, i := range st.items {
			if i.Name != "" && names[i.Name] || i.Addr != "" && addrs[i.Addr] {
				return false
			}
			names[i.Name], addrs[i.Addr] = true, true
			for _, u := range i.Uses {
				if _, ok := st.tools[u]; !ok {
					return false
				}
			}
		}
		return true
	}
	pick := func(prefix string, n int) string { return fmt.Sprint(prefix, rng.IntN(n)) }
	cur := state{map[string]item{}, map[string]tool{}}
	accepted, refused := 0, 0
	for step := range 400 {
		next := state{maps.Clone(cur.items), maps.Clone(cur.tools)}
		err := s.Update(host, "step", func(tx *Tx) error {
			for range 1 + rng.IntN(4) {
				switch rng.IntN(6) {
				case 0, 1, 2:
					i := item{ID: pick("i", 12)}
					if rng.IntN(4) > 0 {
						i.Name = pick("n", 14)
					}
					if rng.IntN(4) > 0 {
						i.Addr = pick("n", 14) // the same values as names: another index
					}
					for range rng.IntN(3) {
						i.Uses = append(i.Uses, pick("t", 6))
					}
					next.items[i.ID] = i
					if err := Put(tx, items, i); err != nil {
						return err
					}
				case 3:
					id := pick("i", 12)
					_, ok := next.items[id]
					if err := Delete(tx, items, id); ok != (err == nil) {
						t.Fatalf("step %d: delete %s: %v, the model has it: %v", step, id, err, ok)
					}
					delete(next.items, id)
				case 4:
					x := tool{ID: pick("t", 6), Kind: pick("k", 3)}
					next.tools[x.ID] = x
					if err := Put(tx, tools, x); err != nil {
						return err
					}
				case 5:
					id := pick("t", 6)
					if _, ok := next.tools[id]; ok {
						delete(next.tools, id)
						if err := Delete(tx, tools, id); err != nil {
							return err
						}
					}
				}
				// Reading in between makes rows keep what they hold.
				if got := len(Rows(tx, items)); got != len(next.items) {
					t.Fatalf("step %d: %d items in the transaction, the model has %d", step, got, len(next.items))
				}
			}
			return nil
		})
		if want := valid(next); want != (err == nil) {
			t.Fatalf("step %d: the store says %v, the model says valid=%v\n%+v", step, err, want, next)
		}
		if err == nil {
			cur = next
			accepted++
		} else {
			refused++
		}
		check := func() {
			got := state{map[string]item{}, map[string]tool{}}
			for _, i := range rowsOf(s, items) {
				got.items[i.ID] = *i
			}
			for _, x := range rowsOf(s, tools) {
				got.tools[x.ID] = *x
			}
			if !reflect.DeepEqual(got, cur) {
				t.Fatalf("step %d: the store holds\n%+v\nthe model\n%+v", step, got, cur)
			}
		}
		check()
		if step%97 == 96 { // and again from what is on disk
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = openRows(t, dir)
			check()
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if accepted < 50 || refused < 50 {
		t.Fatalf("%d transactions accepted, %d refused: the test doesn't test both", accepted, refused)
	}
}
