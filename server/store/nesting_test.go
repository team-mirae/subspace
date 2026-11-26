// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

// panics runs fn and returns what it panicked with ("" if it didn't).
func panics(fn func()) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			msg = fmt.Sprint(r)
		}
	}()
	fn()
	return ""
}

// Finding #92: a second lock taken inside a View froze the store only when
// a commit happened to arrive in between, so it passed every test. In test
// binaries the store refuses the nested call outright, every time.
func TestNestedStoreCallsPanicInTests(t *testing.T) {
	if !underTest() {
		t.Fatal("a test binary was not recognized as one")
	}
	s, _ := open(t, t.TempDir())
	defer s.Close()
	addParent(t, s, "p1", "alpha")
	inView := func(fn func()) string {
		return panics(func() { s.View(func(*View) error { fn(); return nil }) })
	}
	for name, fn := range map[string]func(){
		"View":     func() { s.View(func(*View) error { return nil }) },
		"Update":   func() { s.Update(host, "x", func(*Tx) error { return nil }) },
		"Snapshot": func() { s.Snapshot() },
		"Backup":   func() { s.Backup() },
	} {
		msg := inView(fn)
		if !strings.Contains(msg, name+" called inside a View") || !strings.Contains(msg, "#92") {
			t.Errorf("%s inside a View: %q, want a panic that names it", name, msg)
		}
	}
	// What takes no lock is welcome inside a View.
	if msg := inView(func() {
		s.Seq()
		s.Watch()
		ReadJournal(s, Audit, 1, func(AuditEntry) bool { return true })
		s.Health()
	}); msg != "" {
		t.Fatalf("Seq, Watch, ReadJournal and Health inside a View: %s", msg)
	}
	// A refused call leaves nothing behind: the goroutine can use the
	// store as before, and a View inside a transaction is no nesting (the
	// writer holds another lock).
	if countParents(t, s) != 1 {
		t.Fatal("View after a refused nested call")
	}
	if msg := panics(func() {
		if err := s.Update(host, "add", func(tx *Tx) error {
			if countParents(t, s) != 1 {
				t.Error("a View inside a transaction doesn't see committed state")
			}
			return Insert(tx, parents, parent{ID: "p2", Name: "beta"})
		}); err != nil {
			t.Error(err)
		}
	}); msg != "" {
		t.Fatalf("a View inside a transaction: %s", msg)
	}
	// Views on other goroutines are nobody's nesting.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				if msg := panics(func() { s.View(func(v *View) error { List(v, parents); return nil }) }); msg != "" {
					t.Error(msg)
					return
				}
			}
		}()
	}
	wg.Wait()
	if id := goroutineID(); id == 0 {
		t.Fatal("the goroutine id can't be read: nested calls would go unnoticed")
	}
}
