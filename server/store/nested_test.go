// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Finding #92: Watch, Seq and ReadJournal used to take the store's read
// lock, and two handlers called them inside a View, which holds it already.
// A commit that asked for the write lock between the two made the reader
// wait for the writer and the writer for the reader, for good, and every
// later View queued behind them: the whole coordinator froze.
//
// Readers here do exactly that while commits run. With the old locking this
// test stops within a few commits and fails by its timeout.
func TestNestedReadsInsideViewDontDeadlock(t *testing.T) {
	s, _ := open(t, t.TempDir())
	addParent(t, s, "p0", "n0")

	const commits = 150
	var views, committed atomic.Int64
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 8 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				s.View(func(v *View) error {
					before := s.Seq()
					runtime.Gosched() // let a commit ask for the lock here
					seq, ch := s.Watch()
					if ch == nil || seq > s.Seq() {
						t.Errorf("Watch inside a View: seq %d, channel %v, store seq %d", seq, ch, s.Seq())
					}
					n := 0
					if err := ReadJournal(s, Audit, 4, func(AuditEntry) bool { n++; return true }); err != nil || n == 0 {
						t.Errorf("ReadJournal inside a View: %d entries, %v", n, err)
					}
					// No commit lands while a View is open: what was read
					// before and after must agree.
					if after := s.Seq(); after != before {
						t.Errorf("Seq moved inside a View: %d -> %d", before, after)
					}
					return nil
				})
				views.Add(1)
			}
		}()
	}

	done := make(chan error, 1)
	go func() {
		for i := 1; i <= commits; i++ {
			// Alternate state commits (wake Watch) and journal-only ones.
			var err error
			if i%2 == 0 {
				err = s.Update(host, "event", func(tx *Tx) error { return Insert(tx, events, event{ID: fmt.Sprint("e", i), What: "x"}) })
			} else {
				err = s.Update(host, "add parent", func(tx *Tx) error {
					return Insert(tx, parents, parent{ID: fmt.Sprint("p", i), Name: fmt.Sprint("n", i)})
				})
			}
			if err != nil {
				done <- err
				return
			}
			committed.Add(1)
		}
		close(stop)
		readers.Wait()
		done <- nil
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(60 * time.Second):
		// The store is stuck: closing it would wait too, so it is left as
		// it is and the stacks say where everyone stands.
		buf := make([]byte, 16<<10)
		t.Fatalf("store frozen after %d views and %d of %d commits: commits and nested reads wait for each other\n%s",
			views.Load(), committed.Load(), commits, buf[:runtime.Stack(buf, true)])
	}
	if got := s.Seq(); got != commits+1 {
		t.Fatalf("seq %d after %d commits", got, commits+1)
	}
	if views.Load() == 0 {
		t.Fatal("no View ran next to the commits")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}
