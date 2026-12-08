// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostctl"
	"github.com/team-mirae/subspace/master/store"
)

// enrollGate adds a gate tranche (level 3, the least trusted mesh tranche)
// and enrolls a zeropoint node into it, owned by alice.
func (w *world) enrollGate(name string) (*node, model.Tranche) {
	w.t.Helper()
	gate, err := w.c.AddTranche(host, coord.TrancheSpec{Name: "gate", Level: 3, Gate: true})
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.c.Store.Update(host, "user.tranches", func(tx *store.Tx) error {
		u, _ := store.Get(tx, db.Users, w.alice.ID)
		u.EnrollTranches = append(u.EnrollTranches, gate.ID)
		return store.Put(tx, db.Users, u)
	}); err != nil {
		w.t.Fatal(err)
	}
	return w.enroll(name, "gate"), gate
}

// Finding #92: a handler that takes the store's read lock again inside a
// view (Store.Watch or Store.Seq under Store.View) deadlocks with any commit
// that arrives in between, and every later reader queues behind them: the
// whole coordinator stops while the process stays up. The gate
// configuration did (c.version() inside its view), and the relay sync could
// (Store.Seq under relayMu, which host commands take inside a view).
//
// The calls that did it run here next to a stream of commits. With the
// nested lock the store froze within a second or two of this.
func TestNoNestedStoreLocks(t *testing.T) {
	w := setup(t)
	zp, _ := w.enrollGate("zp")
	aws := w.enrollRelay("aws")
	w.c.LongPoll = time.Millisecond

	// The clock moves with every call, so the callers stay inside their
	// rate limits however fast the test goes.
	var mu sync.Mutex
	now := time.Now()
	w.c.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	step := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var commits, polls atomic.Int64
	loop := func(f func(i int)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
					f(i)
				}
			}
		}()
	}
	loop(func(i int) { // any commit will do
		w.c.Store.Update(host, "user.edit", func(tx *store.Tx) error {
			u, _ := store.Get(tx, db.Users, w.alice.ID)
			u.DisplayName = fmt.Sprint("alice ", i%2)
			return store.Put(tx, db.Users, u)
		})
		commits.Add(1)
	})
	loop(func(int) {
		postQuiet(zp, w.srv.URL+api.PathGateConfig, struct{}{})
		polls.Add(1)
		step(5 * time.Second)
	})
	loop(func(i int) {
		postQuiet(aws, w.srv.URL+api.PathRelaySync, api.RelaySyncRequest{Day: "2026-11-26", KnownVersion: uint64(i)})
		step(2 * time.Second)
	})
	loop(func(int) { // RelayUsages inside a view
		hostctl.Execute(w.c, hostctl.Request{Cmd: "node list", Caller: "test"})
		hostctl.Execute(w.c, hostctl.Request{Cmd: "relay list", Caller: "test"})
	})

	alive := func() bool {
		done := make(chan struct{})
		go func() { w.c.Store.View(func(*store.View) error { return nil }); close(done) }()
		select {
		case <-done:
			return true
		case <-time.After(5 * time.Second):
			return false
		}
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	if testing.Short() {
		deadline = time.Now().Add(300 * time.Millisecond)
	}
	for time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		if !alive() {
			// A frozen store can't be closed: the test's cleanup would hang
			// until the test binary's timeout. Say why and leave.
			buf := make([]byte, 1<<20)
			fmt.Fprintf(os.Stderr, "FAIL: TestNoNestedStoreLocks: the store froze after %d gate polls and %d commits (finding #92)\n\n%s\n",
				polls.Load(), commits.Load(), buf[:runtime.Stack(buf, true)])
			os.Exit(1)
		}
	}
	close(stop)
	wg.Wait()
	if polls.Load() == 0 || commits.Load() == 0 {
		t.Fatalf("nothing ran: %d gate polls, %d commits", polls.Load(), commits.Load())
	}
}
