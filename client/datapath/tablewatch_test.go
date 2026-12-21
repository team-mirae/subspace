// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/filter"
	"github.com/team-mirae/subspace/client/netlink"
)

// tellingNL is a fake kernel that announces its commits, this process's as
// well as those a test makes (do).
type tellingNL struct {
	*lockedNL
	commits chan struct{}
}

func newTellingNL() *tellingNL {
	return &tellingNL{lockedNL: &lockedNL{fakeNL: newFakeNL()}, commits: make(chan struct{}, 1)}
}

func (l *tellingNL) RulesetChanges() (<-chan struct{}, error) { return l.commits, nil }

func (l *tellingNL) told(err error) error {
	if err == nil {
		poke(l.commits)
	}
	return err
}

func (l *tellingNL) do(f func(*fakeNL)) { l.lockedNL.do(f); l.told(nil) }
func (l *tellingNL) ApplyTable(n string, s netlink.TableSpec) error {
	return l.told(l.lockedNL.ApplyTable(n, s))
}
func (l *tellingNL) ApplyExitTable(n string, s netlink.ExitSpec) error {
	return l.told(l.lockedNL.ApplyExitTable(n, s))
}
func (l *tellingNL) DeleteTable(n string) error { return l.told(l.lockedNL.DeleteTable(n)) }
func (l *tellingNL) RenewLease(n string, old, until time.Time) error {
	l.lock()
	defer l.unlock()
	return l.told(l.fakeNL.RenewLease(n, old, until))
}

// tellClock makes the wall clock's jumps the test's to announce.
func tellClock(t *testing.T) chan struct{} {
	t.Helper()
	c := make(chan struct{}, 1)
	clockChanges = func(<-chan struct{}) <-chan struct{} { return c }
	t.Cleanup(func() { clockChanges = systemClockChanges })
	return c
}

// looks records when watchTables looked and answers with result.
type looks struct {
	mu     sync.Mutex
	at     []time.Time
	result tableLook
}

func (l *looks) look() tableLook {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.at = append(l.at, time.Now())
	return l.result
}

func (l *looks) set(r tableLook) { l.mu.Lock(); l.result = r; l.mu.Unlock() }
func (l *looks) n() int          { l.mu.Lock(); defer l.mu.Unlock(); return len(l.at) }

// wait waits for the nth look and returns when it was.
func (l *looks) wait(t *testing.T, n int, what string) time.Time {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if l.n() >= n {
			l.mu.Lock()
			defer l.mu.Unlock()
			return l.at[n-1]
		}
	}
	t.Fatalf("%s: %d looks, want %d", what, l.n(), n)
	return time.Time{}
}

// startWatch runs watchTables with poll until the test ends.
func startWatch(t *testing.T, nl nlClient, poll time.Duration) (*looks, chan struct{}) {
	t.Helper()
	l, stop, wake, ended := &looks{}, make(chan struct{}), make(chan struct{}, 1), make(chan struct{})
	go func() {
		defer close(ended)
		watchTables(nl, func() time.Duration { return poll }, l.look, stop, wake)
	}()
	t.Cleanup(func() { close(stop); <-ended })
	return l, wake
}

// Where the kernel announces commits and jumps of the clock, the tables
// are looked at when it does and not in between.
func TestTablesLookedAtWhenTold(t *testing.T) {
	clock, nl := tellClock(t), newTellingNL()
	l, _ := startWatch(t, nl, 5*time.Millisecond)
	l.wait(t, 1, "the first look, for a commit before the watch began")
	time.Sleep(100 * time.Millisecond)
	if n := l.n(); n != 1 {
		t.Fatalf("%d looks with nothing announced, want 1", n)
	}
	poke(nl.commits)
	l.wait(t, 2, "after a commit")
	poke(clock)
	l.wait(t, 3, "after the clock jumped")
	time.Sleep(100 * time.Millisecond)
	if n := l.n(); n != 3 {
		t.Fatalf("%d looks, want 3", n)
	}
}

// Time alone brings a look now and then: a lease is renewed by it.
func TestTablesLookedAtNowAndThen(t *testing.T) {
	old := tableBackstop
	tableBackstop = 20 * time.Millisecond
	t.Cleanup(func() { tableBackstop = old })
	tellClock(t)
	l, _ := startWatch(t, newTellingNL(), time.Millisecond)
	l.wait(t, 4, "with nothing announced")
}

// After a look that found a change the next one waits for the interval
// there would be without announcements, whatever is announced meanwhile,
// and then comes. A look that found nothing holds nothing back.
func TestTablesNotInstalledAgainMoreOftenThanBefore(t *testing.T) {
	tellClock(t)
	const poll = 300 * time.Millisecond
	nl := newTellingNL()
	l, _ := startWatch(t, nl, poll)
	l.wait(t, 1, "the first look")
	for i := 2; i < 5; i++ {
		poke(nl.commits)
		l.wait(t, i, "after a commit that changed nothing here")
	}
	l.set(tableLook{changed: true})
	poke(nl.commits)
	first := l.wait(t, 5, "after a commit that did")
	l.set(tableLook{})
	for time.Since(first) < poll/2 {
		poke(nl.commits)
		time.Sleep(5 * time.Millisecond)
	}
	if n := l.n(); n != 5 {
		t.Fatalf("%d looks within half the interval, want 5", n)
	}
	if d := l.wait(t, 6, "once the interval is over").Sub(first); d < poll || d > 5*poll {
		t.Fatalf("looked again after %v, want %v", d, poll)
	}
}

// What is owed is tried again every interval, announced or not.
func TestTablesTriedAgainWhileOwed(t *testing.T) {
	tellClock(t)
	l, wake := startWatch(t, newTellingNL(), 10*time.Millisecond)
	l.wait(t, 1, "the first look")
	l.set(tableLook{owed: true})
	poke(wake)
	l.wait(t, 6, "while something is owed")
	l.set(tableLook{})
	time.Sleep(50 * time.Millisecond) // (one more look may have been due)
	n := l.n()
	time.Sleep(100 * time.Millisecond)
	if l.n() != n {
		t.Fatal("still looking with nothing owed")
	}
}

// Without the kernel's word on either the ruleset or the clock, or once it
// ends, the tables are looked at every interval.
func TestTablesPolledWithoutAnnouncements(t *testing.T) {
	t.Run("commits not announced", func(t *testing.T) {
		tellClock(t)
		l, _ := startWatch(t, newFakeNL(), 5*time.Millisecond)
		l.wait(t, 5, "polling")
	})
	t.Run("clock not announced", func(t *testing.T) {
		clockChanges = func(<-chan struct{}) <-chan struct{} { return nil }
		t.Cleanup(func() { clockChanges = systemClockChanges })
		l, _ := startWatch(t, newTellingNL(), 5*time.Millisecond)
		l.wait(t, 5, "polling")
	})
	t.Run("the socket fails", func(t *testing.T) {
		tellClock(t)
		nl := newTellingNL()
		l, _ := startWatch(t, nl, 5*time.Millisecond)
		l.wait(t, 1, "the first look")
		close(nl.commits)
		l.wait(t, 5, "polling")
	})
	t.Run("the clock's word ends", func(t *testing.T) {
		clock := tellClock(t)
		l, _ := startWatch(t, newTellingNL(), 5*time.Millisecond)
		l.wait(t, 1, "the first look")
		close(clock)
		l.wait(t, 5, "polling")
	})
}

// waitFor waits for cond.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out: " + what)
		}
	}
}

// The kernel datapath, with an interval nobody would wait for: a flushed
// ruleset is announced and the table is back, and a lease the clock ran
// past is renewed when the jump is announced.
func TestKernelTableRestoredWhenTold(t *testing.T) {
	tableCheckEvery = time.Hour
	defer func() { tableCheckEvery = 0 }()
	clock, nl := tellClock(t), newTellingNL()
	k, err := newKernel(nl, Options{Interface: "subspace0", Port: 41820, Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if err := k.SetAddress(netip.MustParseAddr("10.97.0.1")); err != nil {
		t.Fatal(err)
	}
	table := func() (spec netlink.TableSpec, ok bool) {
		nl.lockedNL.do(func(f *fakeNL) { spec, ok = f.tables[TableName] })
		return spec, ok
	}
	nl.do(func(f *fakeNL) { delete(f.tables, TableName); f.gen++ })
	waitFor(t, "the table is installed again", func() bool { _, ok := table(); return ok })
	waitFor(t, "and counted", func() bool { return k.TableRestored() == 1 })

	k.fmu.Lock()
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	k.leaseUntil = past // the lease as it stands after the machine slept
	nl.lockedNL.do(func(f *fakeNL) { s := f.tables[TableName]; s.Expires = past; f.tables[TableName] = s })
	k.fmu.Unlock()
	poke(clock)
	waitFor(t, "the lease is renewed", func() bool { s, _ := table(); return time.Until(s.Expires) > DefaultLease-time.Minute })
}

// An exit node's gate closes at the announcement and opens once its table
// is back, with an interval nobody would wait for.
func TestExitTableRestoredWhenTold(t *testing.T) {
	tableCheckEvery, exitCheckEvery = time.Hour, time.Hour
	defer func() { tableCheckEvery, exitCheckEvery = 0, 250*time.Millisecond }()
	tellClock(t)
	dir := t.TempDir()
	proc := filepath.Join(dir, "ip_forward")
	os.WriteFile(proc, []byte("1\n"), 0o644)
	nl := newTellingNL()
	ln := &linuxNet{nl: nl, guard: true, log: quiet(), fwd: forwarding{proc: proc, bootID: filepath.Join(dir, "boot_id")}}
	if err := ln.setAddress("subspace0", exitSelf); err != nil {
		t.Fatal(err)
	}
	defer ln.close("subspace0")
	gate := make(chan bool, 64)
	if err := ln.setExit("subspace0", &exitWant{clients: []netip.Addr{exitClientA}, blocked: filter.ExitBlocked(exitMesh), gate: func(open bool) { gate <- open }}); err != nil {
		t.Fatal(err)
	}
	if !<-gate {
		t.Fatal("the gate did not open")
	}
	nl.do(func(f *fakeNL) { clear(f.tables); clear(f.exits); f.gen++ })
	for _, want := range []bool{false, true} {
		select {
		case open := <-gate:
			if open != want {
				t.Fatalf("gate told %v, want %v", open, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the watch did not see the exit table go")
		}
	}
	nl.lockedNL.do(func(f *fakeNL) {
		if _, ok := f.exits[ExitTableName]; !ok {
			t.Error("the exit table is not back")
		}
		if _, ok := f.tables[TableName]; !ok {
			t.Error("the guard is not back")
		}
	})
}

// GuardChanges tells when the guard is lost and when it is back, for both
// Linux datapaths, and not when the ruleset changed and it stands.
func TestGuardChangesTold(t *testing.T) {
	tableCheckEvery = 5 * time.Millisecond
	defer func() { tableCheckEvery = 0 }()
	for _, kind := range []string{"kernel", "userspace"} {
		t.Run(kind, func(t *testing.T) {
			tellClock(t)
			nl := newTellingNL()
			var changes <-chan struct{}
			var guardErr func() error
			if kind == "kernel" {
				k, err := newKernel(nl, Options{Interface: "subspace0", Port: 41820, Log: quiet()})
				if err != nil {
					t.Fatal(err)
				}
				defer k.Close()
				if err := k.SetAddress(netip.MustParseAddr("10.97.0.1")); err != nil {
					t.Fatal(err)
				}
				changes, guardErr = GuardChanges(k), k.GuardErr
			} else {
				ln := &linuxNet{nl: nl, guard: true, log: quiet()}
				if err := ln.setAddress("subspace0", netip.MustParseAddr("10.97.0.1")); err != nil {
					t.Fatal(err)
				}
				defer ln.close("subspace0")
				changes, guardErr = GuardChanges(&userspace{os: ln}), ln.guardErr
			}
			nl.do(func(f *fakeNL) { f.gen++ }) // another program's own table
			select {
			case <-changes:
				t.Fatal("told of a change with the guard in place")
			case <-time.After(50 * time.Millisecond):
			}
			nl.do(func(f *fakeNL) {
				delete(f.tables, TableName)
				f.gen++
				f.fail["ApplyTable"] = errors.New("nf_tables gone")
			})
			wait := func(what string) {
				t.Helper()
				select {
				case <-changes:
				case <-time.After(5 * time.Second):
					t.Fatal("not told: " + what)
				}
			}
			wait("the guard is lost")
			if guardErr() == nil {
				t.Fatal("GuardErr is nil with the guard lost")
			}
			nl.do(func(f *fakeNL) { delete(f.fail, "ApplyTable") })
			wait("the guard is back")
			if err := guardErr(); err != nil {
				t.Fatal(err)
			}
		})
	}
	if GuardChanges(nopDatapath{}) != nil {
		t.Fatal("a datapath that can't tell has a channel")
	}
}
