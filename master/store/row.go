// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"fmt"
	"reflect"
	"sort"
	"sync/atomic"
)

// row is one stored row: its canonical JSON, and what has been read out of
// it so far. A row is never changed. A commit that changes what an id
// holds puts another row in its place, so what is kept here is the answer
// for these bytes and no others, and nothing has to tell it that it went
// out of date (round 12: every commit to a table decoded all of its rows
// again, once for the unique keys and once more for whoever reads them).
type row struct {
	b    []byte                      // nil in a transaction's writes: deleted
	val  atomic.Value                // *T, once Rows, Look or Filter asked for it
	keys atomic.Pointer[[]uniqueKey] // Table.uniqueKeys
	refs atomic.Pointer[[]rowRef]    // Table.refs
}

// uniqueKey is a row's key in one unique index; ok is false if it takes no
// part in it. rowRef is one row that a row refers to.
type (
	uniqueKey struct {
		key string
		ok  bool
	}
	rowRef struct{ table, id string }
)

// bytes returns the row's JSON, nil for no row (r may be nil) and for a
// deleted one.
func (r *row) bytes() []byte {
	if r == nil {
		return nil
	}
	return r.b
}

// table is the rows of one state table.
type table struct {
	rows map[string]*row
	// order is the ids in order, once somebody asked for them; a commit
	// that adds or removes a row takes it back.
	order atomic.Pointer[[]string]
}

func newTable() *table { return &table{rows: map[string]*row{}} }

// get returns the row of id. (t is nil for a journal table, which holds no
// rows in memory, and for one that isn't in the schema.)
func (t *table) get(id string) (*row, bool) {
	if t == nil {
		return nil, false
	}
	r, ok := t.rows[id]
	return r, ok
}

// ids returns the table's ids in order. The slice is shared: callers don't
// modify it.
func (t *table) ids() []string {
	if t == nil {
		return nil
	}
	if o := t.order.Load(); o != nil {
		return *o
	}
	ids := make([]string, 0, len(t.rows))
	for id := range t.rows {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	t.order.Store(&ids)
	return ids
}

// put sets the row of id, nil or a deleted one to remove it. Like every
// write to a table it is made by the one writer, with no View in progress.
func (t *table) put(id string, r *row) {
	_, had := t.rows[id]
	if r.bytes() == nil {
		delete(t.rows, id)
	} else {
		t.rows[id] = r
	}
	if had != (r.bytes() != nil) {
		t.order.Store(nil)
	}
}

// shared returns the row decoded: one value for as long as the row stands,
// which nobody may modify.
func (t *Table[T]) shared(r *row) *T {
	if v, ok := r.val.Load().(*T); ok {
		return v
	}
	v := t.row(r.b)
	if !r.val.CompareAndSwap(nil, v) {
		return r.val.Load().(*T) // another reader was first: one value for all
	}
	return v
}

// reading returns the row decoded, for a look at it that keeps nothing: the
// shared value if there is one, so that a table nobody reads whole isn't
// held in memory a second time for its indexes' sake.
func (t *Table[T]) reading(r *row) *T {
	if v, ok := r.val.Load().(*T); ok {
		return v
	}
	return t.row(r.b)
}

// uniqueKeys returns the row's key in each of the table's unique indexes,
// in the order the table lists them.
func (t *Table[T]) uniqueKeys(r *row) []uniqueKey {
	if len(t.Unique) == 0 {
		return nil
	}
	if k := r.keys.Load(); k != nil {
		return *k
	}
	v := t.reading(r)
	keys := make([]uniqueKey, len(t.Unique))
	for i, u := range t.Unique {
		keys[i].key, keys[i].ok = u.Key(v)
	}
	r.keys.Store(&keys)
	return keys
}

func (t *Table[T]) uniqueName(i int) string { return t.Unique[i].Name }

// refs returns the rows that the row refers to.
func (t *Table[T]) refs(r *row) []rowRef {
	if len(t.Refs) == 0 {
		return nil
	}
	if l := r.refs.Load(); l != nil {
		return *l
	}
	v := t.reading(r)
	var list []rowRef
	for _, ref := range t.Refs {
		for _, id := range ref.IDs(v) {
			if id != "" {
				list = append(list, rowRef{ref.Table, id})
			}
		}
	}
	r.refs.Store(&list)
	return list
}

// Rows returns every row of t, ordered by id, like List, but shared: each
// is decoded once and is the same value for every caller, for as long as
// the row stands. What it points to must not be modified, slices and maps
// included, not even on a copy of the struct (append and slices.DeleteFunc
// write to the array a copy shares). To change a row, Get it, which gives
// the caller a copy of its own. In test binaries the store looks whether
// anyone did (checkShared).
//
// A pointer returned earlier is the row's current value exactly if Rows
// returns it again.
func Rows[T any](r Reader, t *Table[T]) []*T {
	mustNotJournal(t)
	ids := r.ids(t.Name)
	out := make([]*T, 0, len(ids))
	for _, id := range ids {
		if b, ok := r.get(t.Name, id); ok {
			out = append(out, t.shared(b))
		}
	}
	return out
}

// Look returns the row with id, if present: shared, like those of Rows, and
// not to be modified.
func Look[T any](r Reader, t *Table[T], id string) (*T, bool) {
	mustNotJournal(t)
	b, ok := r.get(t.Name, id)
	if !ok {
		return nil, false
	}
	return t.shared(b), true
}

// intact reports whether the row's shared value is still what its bytes
// say.
func (t *Table[T]) intact(r *row) bool {
	v, ok := r.val.Load().(*T)
	return !ok || reflect.DeepEqual(v, t.row(r.b))
}

// checkShared panics if somebody modified a row that Rows or Look gave
// out: every reader would go on seeing that instead of what is stored. In
// test binaries only, like the checks of nesting.go, the store looks at a
// row when a commit replaces it and at all of them when it is closed.
func (s *Store) checkShared(name, id string, r *row) {
	if r != nil && !s.schema.tables[name].intact(r) {
		panic(fmt.Sprintf("store: %s %q was modified through a value that store.Rows or store.Look returned; those are shared by every reader: use store.Get for a row to change", name, id))
	}
}
