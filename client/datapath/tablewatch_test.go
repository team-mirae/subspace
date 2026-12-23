// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"bytes"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/client/filter"
	"github.com/team-mirae/subspace/client/netlink"
)

// tellingNL is a fake kernel that announces its commits, this process's as
// well as those a test makes (do), and the changes of its interfaces
// (setLinks).
type tellingNL struct {
	*lockedNL
	commits, links chan struct{}
}

func newTellingNL() *tellingNL {
	return &tellingNL{lockedNL: &lockedNL{fakeNL: newFakeNL()}, commits: make(chan struct{}, 1), links: make(chan struct{}, 1)}
}

func (l *tellingNL) RulesetChanges() (<-chan struct{}, error) { return l.commits, nil }
func (l *tellingNL) LinkChanges() (<-chan struct{}, error)    { return l.links, nil }

func (l *tellingNL) setLinks(links []netlink.Link) {
	l.lockedNL.do(func(f *fakeNL) { f.links = links })
	poke(l.links)
}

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
	clockChanges = func(<-chan struct{}) (<-chan struct{}, error) { return c, nil }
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
		watchTables(nl, quiet(), func() time.Duration { return poll }, l.look, new(bridgeList), stop, wake)
	}()
	t.Cleanup(func() { close(stop); <-ended })
	return l, wake
}

// Where the kernel announces commits, changes of the interfaces and jumps of
// the clock, the tables are looked at when it does and not in between.
func TestTablesLookedAtWhenTold(t *testing.T) {
	every := bridgeCheckEvery
	bridgeCheckEvery = 5 * time.Millisecond
	t.Cleanup(func() { bridgeCheckEvery = every })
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
	poke(nl.links)
	l.wait(t, 4, "after an interface changed")
	time.Sleep(100 * time.Millisecond)
	if n := l.n(); n != 4 {
		t.Fatalf("%d looks, want 4", n)
	}
}

// Changes of the interfaces have the tables looked at once per
// bridgeCheckEvery at most, however many there are, and the last of them is
// not missed.
func TestTablesLookedAtOnceForManyInterfaces(t *testing.T) {
	every := bridgeCheckEvery
	bridgeCheckEvery = 300 * time.Millisecond
	t.Cleanup(func() { bridgeCheckEvery = every })
	tellClock(t)
	nl := newTellingNL()
	l, _ := startWatch(t, nl, time.Hour)
	first := l.wait(t, 1, "the first look")
	for time.Since(first) < bridgeCheckEvery/2 {
		poke(nl.links)
		time.Sleep(5 * time.Millisecond)
	}
	if n := l.n(); n != 1 {
		t.Fatalf("%d looks within half the interval, want 1", n)
	}
	if d := l.wait(t, 2, "once the interval is over").Sub(first); d < bridgeCheckEvery-5*time.Millisecond || d > 5*bridgeCheckEvery {
		t.Fatalf("looked again after %v, want %v", d, bridgeCheckEvery)
	}
	time.Sleep(2 * bridgeCheckEvery)
	if n := l.n(); n != 2 {
		t.Fatalf("%d looks, want 2", n)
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

// Looks that find a change come at once after a commit, three of them within
// the interval there would be without announcements: a firewall's restart is
// two commits. The next waits until the interval has gone by since the first of
// the three, whatever is announced meanwhile, and then comes. A look that found
// nothing holds nothing back.
func TestTablesInstalledAgainThreeTimesAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tellClock(t)
		const poll = 3 * time.Second
		nl := newTellingNL()
		l, _ := startWatch(t, nl, poll)
		l.wait(t, 1, "the first look")
		commit := func(want int, what string) {
			t.Helper()
			poke(nl.commits)
			synctest.Wait()
			if n := l.n(); n != want {
				t.Fatalf("%s: %d looks, want %d", what, n, want)
			}
		}
		for i := range 5 {
			commit(i+2, "after a commit that changed nothing here")
		}
		l.set(tableLook{changed: true})
		start := time.Now()
		for i := range 3 {
			commit(i+7, "after a commit that did")
			time.Sleep(20 * time.Millisecond)
		}
		for time.Since(start) < poll-20*time.Millisecond {
			commit(9, "after three such commits within the interval")
			time.Sleep(20 * time.Millisecond)
		}
		if at := l.wait(t, 10, "once the interval is over"); at.Sub(start) != poll {
			t.Fatalf("looked again %v after the first change, want %v", at.Sub(start), poll)
		}
		// A quiet interval later there is room for three again.
		time.Sleep(poll)
		for range 3 {
			commit(l.n()+1, "after a quiet interval")
		}
	})
}

// A program that answers every commit with one of its own has the tables
// installed again three times an interval, not without end, and never waits
// longer than an interval for it.
func TestTablesNotInstalledAgainWithoutEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tellClock(t)
		const poll, intervals = 3 * time.Second, 10
		nl := newTellingNL()
		l, _ := startWatch(t, nl, poll)
		l.wait(t, 1, "the first look")
		l.set(tableLook{changed: true})
		start := time.Now()
		for time.Since(start) < intervals*poll {
			poke(nl.commits)
			time.Sleep(time.Millisecond)
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if n := len(l.at); n < 3*intervals || n > 3*intervals+4 {
			t.Fatalf("%d looks in %d intervals", n, intervals)
		}
		for i := 1; i < len(l.at); i++ {
			if d := l.at[i].Sub(l.at[i-1]); d > poll+time.Millisecond {
				t.Fatalf("a change waited %v, want %v at most", d, poll)
			}
		}
	})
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
		clockChanges = func(<-chan struct{}) (<-chan struct{}, error) { return nil, errors.New("no timer") }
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
	t.Run("the interfaces' socket fails", func(t *testing.T) {
		tellClock(t)
		nl := newTellingNL()
		l, _ := startWatch(t, nl, 5*time.Millisecond)
		l.wait(t, 1, "the first look")
		close(nl.links)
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

// Looking at intervals instead of being told is logged, once and with the
// reason. A watch that is told logs nothing, and neither does the end of a
// watch, with which the clock's channel ends too.
func TestPollingIsLogged(t *testing.T) {
	refuse := errors.New("operation not permitted")
	for _, c := range []struct {
		name             string
		noCommits, clock error
		noLinks          error
		during           func(nl *tellingNL, clock chan struct{})
		want             string // in the one line; "" for no line
	}{
		{name: "told"},
		{name: "commits not announced", noCommits: refuse, want: "operation not permitted"},
		{name: "interfaces not announced", noLinks: refuse, want: "operation not permitted"},
		{name: "clock not announced", clock: refuse, want: "operation not permitted"},
		{name: "the socket fails", during: func(nl *tellingNL, _ chan struct{}) { close(nl.commits) }, want: "the socket for the ruleset's commits failed"},
		{name: "the interfaces' socket fails", during: func(nl *tellingNL, _ chan struct{}) { close(nl.links) }, want: "the socket for the interfaces' changes failed"},
		{name: "the timer fails, then the socket", during: func(nl *tellingNL, clock chan struct{}) {
			close(clock)
			time.Sleep(20 * time.Millisecond)
			close(nl.commits)
		}, want: "the timer that tells of the clock's jumps failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			nl, clock := newTellingNL(), make(chan struct{}, 1)
			t.Cleanup(func() { clockChanges = systemClockChanges })
			clockChanges = func(<-chan struct{}) (<-chan struct{}, error) {
				if c.clock != nil {
					return nil, c.clock
				}
				return clock, nil
			}
			var logged bytes.Buffer
			l, stop, ended := &looks{}, make(chan struct{}), make(chan struct{})
			go func() {
				defer close(ended)
				watchTables(refusingNL{nl, c.noCommits, c.noLinks}, slog.New(slog.NewTextHandler(&logged, nil)), func() time.Duration { return 5 * time.Millisecond }, l.look, new(bridgeList), stop, nil)
			}()
			l.wait(t, 1, "the first look")
			if c.during != nil {
				c.during(nl, clock)
			}
			if c.want != "" {
				l.wait(t, l.n()+3, "polling")
			}
			close(stop)
			<-ended
			out := logged.String()
			if c.want == "" {
				if out != "" {
					t.Fatalf("logged %q", out)
				}
				return
			}
			if strings.Count(out, "\n") != 1 || !strings.Contains(out, c.want) || !strings.Contains(out, "every=5ms") {
				t.Fatalf("logged %q, want one line with %q", out, c.want)
			}
		})
	}
	t.Run("the watch ends", func(t *testing.T) {
		// Both are closed when the watch comes back from its look, and it
		// may take either first.
		for range 40 {
			clock := tellClock(t)
			var logged bytes.Buffer
			var once sync.Once
			looking, stop, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
			look := func() tableLook {
				once.Do(func() { close(looking); <-clock }) // (until it is closed)
				return tableLook{}
			}
			go func() {
				defer close(ended)
				watchTables(newTellingNL(), slog.New(slog.NewTextHandler(&logged, nil)), func() time.Duration { return time.Hour }, look, new(bridgeList), stop, nil)
			}()
			<-looking
			close(stop)
			close(clock)
			<-ended
			if logged.Len() > 0 {
				t.Fatalf("logged %q", logged.String())
			}
		}
	})
}

// refusingNL is a kernel that announces no commits if err is set, and no
// changes of its interfaces if links is.
type refusingNL struct {
	*tellingNL
	err, links error
}

func (l refusingNL) LinkChanges() (<-chan struct{}, error) {
	if l.links != nil {
		return nil, l.links
	}
	return l.tellingNL.LinkChanges()
}

func (l refusingNL) RulesetChanges() (<-chan struct{}, error) {
	if l.err != nil {
		return nil, l.err
	}
	return l.tellingNL.RulesetChanges()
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

// The guard follows the host's own bridges as they change, with an interval
// nobody would wait for: a container's bridge gets through once it is there,
// and one that a network card was made a port of no longer. The table is
// replaced for those two alone. It is so with the change announced just after
// somebody else had the tables looked at (status), which read the interfaces
// as they were before.
func TestGuardFollowsHostBridgesWhenTold(t *testing.T) {
	every := bridgeCheckEvery
	tableCheckEvery, bridgeCheckEvery = time.Hour, 200*time.Millisecond
	defer func() { tableCheckEvery, bridgeCheckEvery = 0, every }()
	docker0 := []netlink.Link{{Index: 2, Name: "eth0"}, {Index: 3, Name: "docker0", Kind: "bridge"}, {Index: 4, Name: "veth1", Kind: "veth", Master: 3}}
	withCard := append(slices.Clone(docker0), netlink.Link{Index: 5, Name: "eth1", Master: 3})
	for _, kind := range []string{"kernel", "userspace"} {
		t.Run(kind, func(t *testing.T) {
			tellClock(t)
			nl := newTellingNL()
			nl.fakeNL.links = docker0[:1]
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
				guardErr = k.GuardErr
			} else {
				ln := &linuxNet{nl: nl, guard: true, log: quiet()}
				if err := ln.setAddress("subspace0", netip.MustParseAddr("10.97.0.1")); err != nil {
					t.Fatal(err)
				}
				defer ln.close("subspace0")
				guardErr = ln.guardErr
			}
			now := func() (bridges []string, applies int) {
				nl.lockedNL.do(func(f *fakeNL) { bridges, applies = f.tables[TableName].HostBridges, f.applies })
				return bridges, applies
			}
			follows := func(what string, links []netlink.Link, want ...string) {
				t.Helper()
				_, before := now()
				time.Sleep(bridgeCheckEvery / 2)
				if err := guardErr(); err != nil {
					t.Fatal(err)
				}
				nl.setLinks(links)
				waitFor(t, what, func() bool { got, _ := now(); return slices.Equal(got, want) })
				time.Sleep(2 * bridgeCheckEvery)
				if _, n := now(); n != before+1 {
					t.Fatalf("%s: the table was installed %d times, want once", what, n-before)
				}
			}
			follows("a container's bridge appeared", docker0, "docker0")
			follows("a network card on the bridge", withCard)
			follows("and taken off it", docker0, "docker0")
		})
	}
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
