// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Schema is the set of tables a store holds. Build it once at startup with
// Define, before Open.
type Schema struct {
	tables map[string]tableDef
	// referrers[t] lists the tables with a foreign key into t.
	referrers map[string][]string
}

// NewSchema returns a schema containing only the built-in audit table.
func NewSchema() *Schema {
	s := &Schema{tables: map[string]tableDef{}, referrers: map[string][]string{}}
	Define(s, auditTable)
	return s
}

// Unique is a unique index. Key returns ok=false for rows that don't take
// part (a NULL key).
type Unique[T any] struct {
	Name string
	Key  func(*T) (key string, ok bool)
}

// Ref is a foreign key: IDs returns the ids in Table that a row refers to.
// Every referenced row must exist, and a referenced row can't be deleted.
type Ref[T any] struct {
	Name  string
	Table string
	IDs   func(*T) []string
}

// Table describes one table of rows of type T.
type Table[T any] struct {
	Name string
	// ID returns the row's primary key.
	ID func(*T) string
	// Validate checks a row on its own (field formats, ranges).
	Validate func(*T) error
	// Check runs after all of a transaction's writes are applied, with the
	// transaction's view of every table; old is nil on insert. Use it for
	// rules across rows and for immutable fields.
	Check  func(v Reader, old, new *T) error
	Unique []Unique[T]
	Refs   []Ref[T]
	// AppendOnly forbids updates and deletes.
	AppendOnly bool
	// Journal keeps the table's rows out of memory and out of snapshots:
	// each committed row is appended to the store's rotated journal files
	// (journal.go) and can only be read back with ReadJournal, newest
	// first. Journal tables are append-only and have no indexes or foreign
	// keys. The audit table is one; use it for logs that grow without
	// bound.
	Journal bool
	// Unwatched keeps commits to this table from waking Watch: a commit
	// that changes only unwatched (and journal) tables advances Seq and
	// leaves Watch's sequence and channel alone. Set it on tables that feed
	// nothing that waits on Watch. In master those waiters rebuild
	// network maps and relay and gate configuration, once per waiting node,
	// so a table read by none of them (sessions, say) must not wake them
	// (findings #43, #104). When in doubt leave it unset: an unwatched
	// table that does feed a map means stale maps until something else
	// changes.
	Unwatched bool
	// Redact, if set, returns the row as it should appear in audit records.
	Redact func(*T) any
}

// tableDef is the type-erased view of a Table used by the engine.
type tableDef interface {
	tableName() string
	decode([]byte) (any, error)
	validateRow(Reader, []byte, []byte) error // (view, old, new)
	uniqueKeys(*row) []uniqueKey              // one for each unique index
	uniqueName(i int) string                  // the name of index i
	refs(*row) []rowRef
	intact(*row) bool
	appendOnly() bool
	journal() bool
	unwatched() bool
	redact([]byte) json.RawMessage
}

// TableInfo describes one table of a schema.
type TableInfo struct {
	Name string
	// Journal and Unwatched are the Table fields of the same names.
	Journal, Unwatched bool
}

// Tables lists the schema's tables, by name.
func (s *Schema) Tables() []TableInfo {
	out := make([]TableInfo, 0, len(s.tables))
	for name, def := range s.tables {
		out = append(out, TableInfo{Name: name, Journal: def.journal(), Unwatched: def.unwatched()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Define registers t in s and returns it.
func Define[T any](s *Schema, t *Table[T]) *Table[T] {
	if _, dup := s.tables[t.Name]; dup {
		panic("store: table defined twice: " + t.Name)
	}
	if t.Journal {
		if len(t.Unique) > 0 || len(t.Refs) > 0 || t.Check != nil {
			panic("store: journal table " + t.Name + " can't have indexes, references or checks")
		}
		t.AppendOnly = true
	}
	s.tables[t.Name] = t
	for _, r := range t.Refs {
		s.referrers[r.Table] = appendOnce(s.referrers[r.Table], t.Name)
	}
	return t
}

func appendOnce(l []string, v string) []string {
	for _, x := range l {
		if x == v {
			return l
		}
	}
	return append(l, v)
}

func (t *Table[T]) tableName() string { return t.Name }
func (t *Table[T]) appendOnly() bool  { return t.AppendOnly }
func (t *Table[T]) journal() bool     { return t.Journal }
func (t *Table[T]) unwatched() bool   { return t.Unwatched }

func (t *Table[T]) decode(b []byte) (any, error) {
	var v T
	err := json.Unmarshal(b, &v)
	return &v, err
}

func (t *Table[T]) row(b []byte) *T {
	if b == nil {
		return nil
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		panic(fmt.Sprintf("store: table %s holds undecodable row: %v", t.Name, err))
	}
	return &v
}

func (t *Table[T]) validateRow(v Reader, old, new []byte) error {
	n := t.row(new)
	if t.Validate != nil {
		if err := t.Validate(n); err != nil {
			return err
		}
	}
	if t.Check != nil {
		return t.Check(v, t.row(old), n)
	}
	return nil
}

func (t *Table[T]) redact(b []byte) json.RawMessage {
	if b == nil {
		return nil
	}
	if t.Redact == nil {
		return json.RawMessage(b)
	}
	out, err := json.Marshal(t.Redact(t.row(b)))
	if err != nil {
		return json.RawMessage(`"(unredactable)"`)
	}
	return out
}

// Reader is a consistent read view: a View, or a Tx (which sees its own
// writes).
type Reader interface {
	get(table, id string) (*row, bool)
	ids(table string) []string // in order; shared, not to be modified
	version(table string) (uint64, bool)
	// Now is the commit time of the transaction, or the current time for a
	// plain view.
	Now() time.Time
}

// TableVersion returns a number that changes whenever a commit changes
// table t (and only then), for caches of what was decoded from it: a cache
// built at one version is good for every reader that reports the same one.
// A transaction that has written to t has no version for it (ok is false):
// it sees its own uncommitted rows, which no version describes.
func TableVersion[T any](r Reader, t *Table[T]) (ver uint64, ok bool) {
	mustNotJournal(t)
	return r.version(t.Name)
}

// View is a read-only view of committed state.
type View struct{ s *Store }

func (v *View) get(table, id string) (*row, bool) {
	return v.s.tables[table].get(id)
}

func (v *View) ids(table string) []string { return v.s.tables[table].ids() }

func (v *View) version(table string) (uint64, bool) { return v.s.vers[table], true }

// Now returns the store clock.
func (v *View) Now() time.Time { return v.s.opts.Now().UTC() }

// Tx is a read-write transaction. It is used by a single goroutine.
type Tx struct {
	s      *Store
	now    time.Time
	writes map[string]map[string]*row // a row without bytes = delete
	order  []key
}

func (tx *Tx) get(table, id string) (*row, bool) {
	if r, ok := tx.writes[table][id]; ok {
		return r, r.b != nil
	}
	return tx.s.tables[table].get(id)
}

func (tx *Tx) ids(table string) []string {
	t, w := tx.s.tables[table], tx.writes[table]
	if len(w) == 0 {
		return t.ids()
	}
	old := t.ids()
	ids := make([]string, 0, len(old)+len(w))
	for _, id := range old {
		if r, ok := w[id]; !ok || r.b != nil {
			ids = append(ids, id)
		}
	}
	kept := len(ids)
	for id, r := range w {
		if _, had := t.get(id); !had && r.b != nil {
			ids = append(ids, id)
		}
	}
	if len(ids) > kept {
		sort.Strings(ids)
	}
	return ids
}

func (tx *Tx) version(table string) (uint64, bool) {
	if len(tx.writes[table]) > 0 {
		return 0, false
	}
	return tx.s.vers[table], true
}

// Now returns the transaction's commit timestamp.
func (tx *Tx) Now() time.Time { return tx.now }

func (tx *Tx) set(table, id string, b []byte) {
	w := tx.writes[table]
	if w == nil {
		w = map[string]*row{}
		tx.writes[table] = w
	}
	if _, seen := w[id]; !seen {
		tx.order = append(tx.order, key{table, id})
	}
	w[id] = &row{b: b}
}

// Errors for constraint violations.
var (
	ErrNotFound   = errors.New("store: not found")
	ErrConstraint = errors.New("store: constraint violated")
)

// Get returns the row with id, if present: a copy of the caller's own.
func Get[T any](r Reader, t *Table[T], id string) (T, bool) {
	mustNotJournal(t)
	b, ok := r.get(t.Name, id)
	if !ok {
		var zero T
		return zero, false
	}
	return *t.row(b.b), true
}

// List returns every row of t, ordered by id, decoded anew for the caller:
// Rows is far cheaper for one that only reads them.
func List[T any](r Reader, t *Table[T]) []T {
	mustNotJournal(t)
	ids := r.ids(t.Name)
	out := make([]T, 0, len(ids))
	for _, id := range ids {
		if b, ok := r.get(t.Name, id); ok {
			out = append(out, *t.row(b.b))
		}
	}
	return out
}

// mustNotJournal catches reads of a journal table through Get or List, which
// would silently see nothing: journal rows are read with ReadJournal.
func mustNotJournal[T any](t *Table[T]) {
	if t.Journal {
		panic("store: " + t.Name + " is a journal table; read it with ReadJournal")
	}
}

// Filter returns the rows of t for which keep returns true, ordered by id:
// copies of the caller's own. keep is shown the shared rows (Rows) and must
// not modify them.
func Filter[T any](r Reader, t *Table[T], keep func(*T) bool) []T {
	mustNotJournal(t)
	var out []T
	for _, id := range r.ids(t.Name) {
		if b, ok := r.get(t.Name, id); ok && keep(t.shared(b)) {
			out = append(out, *t.row(b.b))
		}
	}
	return out
}

// Put inserts or replaces a row. Constraints are checked at commit.
func Put[T any](tx *Tx, t *Table[T], v T) error {
	if err := tx.writable(t.Name); err != nil {
		return err
	}
	id := t.ID(&v)
	if id == "" || strings.ContainsAny(id, "\x00/") {
		return fmt.Errorf("%w: %s: invalid id %q", ErrConstraint, t.Name, id)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tx.set(t.Name, id, b)
	return nil
}

// Insert is Put that fails if the row already exists.
func Insert[T any](tx *Tx, t *Table[T], v T) error {
	if _, ok := tx.get(t.Name, t.ID(&v)); ok {
		return fmt.Errorf("%w: %s %q already exists", ErrConstraint, t.Name, t.ID(&v))
	}
	return Put(tx, t, v)
}

// Delete removes a row. Deleting a missing row is ErrNotFound.
func Delete[T any](tx *Tx, t *Table[T], id string) error {
	if err := tx.writable(t.Name); err != nil {
		return err
	}
	if _, ok := tx.get(t.Name, id); !ok {
		return fmt.Errorf("%w: %s %q", ErrNotFound, t.Name, id)
	}
	tx.set(t.Name, id, nil)
	return nil
}

func (tx *Tx) writable(table string) error {
	if _, ok := tx.s.schema.tables[table]; !ok {
		return fmt.Errorf("store: table %s is not in the schema", table)
	}
	if table == AuditTable {
		return fmt.Errorf("%w: the audit table is written only by the store", ErrConstraint)
	}
	return nil
}

// checkConstraints validates the transaction against the merged state:
// append-only tables, row validation and checks, unique indexes, foreign
// keys in both directions.
func (tx *Tx) checkConstraints() error {
	sch := tx.s.schema
	var errs []error
	fail := func(format string, a ...any) {
		errs = append(errs, fmt.Errorf("%w: "+format, append([]any{ErrConstraint}, a...)...))
	}
	for _, k := range tx.order {
		def := sch.tables[k.table]
		after := tx.writes[k.table][k.id]
		before, existed := tx.s.tables[k.table].get(k.id)
		if bytes.Equal(before.bytes(), after.b) {
			continue
		}
		if def.appendOnly() && existed {
			fail("%s is append-only; %q can't be changed or deleted", k.table, k.id)
			continue
		}
		if after.b == nil {
			// Delete: nothing may still refer to this row.
			for _, rt := range sch.referrers[k.table] {
				for _, rid := range tx.ids(rt) {
					r, _ := tx.get(rt, rid)
					for _, ref := range sch.tables[rt].refs(r) {
						if ref.table == k.table && ref.id == k.id {
							fail("%s %q is still referenced by %s %q", k.table, k.id, rt, rid)
						}
					}
				}
			}
			continue
		}
		if err := def.validateRow(tx, before.bytes(), after.b); err != nil {
			fail("%s %q: %v", k.table, k.id, err)
			continue
		}
		for _, ref := range def.refs(after) {
			if _, ok := tx.get(ref.table, ref.id); !ok {
				fail("%s %q refers to missing %s %q", k.table, k.id, ref.table, ref.id)
			}
		}
		// Against every other row, each of which says what its keys are:
		// there is no index beside the rows that could disagree with them.
		if mine := def.uniqueKeys(after); len(mine) > 0 {
			for _, oid := range tx.ids(k.table) {
				if oid == k.id {
					continue
				}
				other, _ := tx.get(k.table, oid)
				for i, theirs := range def.uniqueKeys(other) {
					if mine[i].ok && theirs == mine[i] {
						fail("%s %q: %s %q already used by %q", k.table, k.id, def.uniqueName(i), theirs.key, oid)
					}
				}
			}
		}
	}
	return errors.Join(errs...)
}

// AuditTable is the name of the built-in audit table.
const AuditTable = "audit"

// AuditEntry is one committed change set (spec §3 "audit").
type AuditEntry struct {
	Seq     uint64    `json:"seq"`
	Time    time.Time `json:"time"`
	Actor   Actor     `json:"actor"`
	Action  string    `json:"action"`
	Changes []Change  `json:"changes"`
}

// Change is one row's before and after state; nil means absent.
type Change struct {
	Table  string          `json:"table"`
	ID     string          `json:"id"`
	Before json.RawMessage `json:"before,omitempty"`
	After  json.RawMessage `json:"after,omitempty"`
}

func auditID(seq uint64) string { return fmt.Sprintf("%020d", seq) }

var auditTable = &Table[AuditEntry]{
	Name:    AuditTable,
	ID:      func(a *AuditEntry) string { return auditID(a.Seq) },
	Journal: true,
}

// Audit is the audit table, a journal table: read it with ReadJournal.
// Only Update writes to it.
var Audit = auditTable
