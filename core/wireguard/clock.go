// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// The age of a key is told by three clocks. Go's monotonic clock stops
// while the system sleeps; the wall clock counts the sleep, but it can also
// be set, by hand or by whoever answers the system's (unauthenticated) NTP;
// the boot clock counts the sleep and can't be set. Go reads only the first
// two, so the boot clock is read here, apart, as how long the system has
// slept: the boot clock less the monotonic one (sleepTotal). Elapsed takes
// the wall clock's answer only as far as the sleep it saw explains it.

// sleepTotal reads how long the system has slept, plus a constant; ok is
// false where it can't be read (then the wall clock is taken as it is). It
// is a variable for tests.
var sleepTotal = readSleepTotal

// simulated is sleep that SimulateSleep added to every reading.
var simulated atomic.Int64

// SimulateSleep has Elapsed count d more of sleep from now on, as if the
// system had just slept that long: for the tests of packages that judge
// ages by Elapsed and move a clock's wall reading to simulate a sleep, which
// without this is a step of the wall clock and ages nothing.
func SimulateSleep(d time.Duration) {
	simulated.Add(int64(d))
	sleeps.Lock()
	sleeps.read = time.Time{}
	sleeps.Unlock()
}

// readSleeps is sleepTotal with what SimulateSleep added.
func readSleeps() (time.Duration, bool) {
	tot, ok := sleepTotal()
	return tot + time.Duration(simulated.Load()), ok
}

// sleeps logs every reading of sleepTotal that grew, with when it was
// taken, so that the sleep between any two instants is known: an instant's
// total is the reading in force then. The first entry, taken at start, is
// never dropped.
var sleeps struct {
	sync.Mutex
	ok    bool            // sleepTotal can be read here
	at    []time.Time     // when each reading was taken (monotonic)
	total []time.Duration // the reading
	read  time.Time       // when sleepTotal was last read
}

const (
	maxSleeps = 256
	// minSleep is the least growth of sleepTotal logged as a sleep: below
	// it, what grew is the two clocks read a little apart, or slewing.
	minSleep = time.Second
)

func init() { resetSleeps() }

// resetSleeps starts the log over with one reading taken now.
func resetSleeps() {
	s := &sleeps
	s.Lock()
	defer s.Unlock()
	now := time.Now()
	tot, ok := readSleeps()
	s.ok, s.at, s.total, s.read = ok, []time.Time{now}, []time.Duration{tot}, now
}

// readSleepsLocked brings the log up to date. It reads at most once a second
// while both clocks run along; a sleep or a set wall clock always has it
// read again. sleeps is locked, and ok.
func readSleepsLocked() {
	s := &sleeps
	cur := time.Now()
	if w := cur.Round(0).Sub(s.read.Round(0)); cur.Sub(s.read) < time.Second && w < time.Second && w >= 0 {
		return
	}
	s.read = cur
	if tot, ok := readSleeps(); ok && tot-s.total[len(s.total)-1] >= minSleep {
		if len(s.at) == maxSleeps {
			s.at, s.total = append(s.at[:1], s.at[2:]...), append(s.total[:1], s.total[2:]...)
		}
		s.at, s.total = append(s.at, cur), append(s.total, tot)
	}
}

// noteSleeps brings the log up to date before a time is taken that ages will
// be counted from: a sleep that is in the log by then isn't counted into
// them (see sleptBetween).
func noteSleeps() {
	sleeps.Lock()
	if sleeps.ok {
		readSleepsLocked()
	}
	sleeps.Unlock()
}

// sleepsKnownSince reports whether the log still has the reading that was in
// force at then. It drops the oldest after the first when it is full.
func sleepsKnownSince(then time.Time) bool {
	sleeps.Lock()
	defer sleeps.Unlock()
	return len(sleeps.at) < maxSleeps || !sleeps.at[1].After(then)
}

// sleptBetween is how long the system slept between then and now (both
// with monotonic readings), as far as the log can tell. It errs long, never
// short: a sleep logged after then, which might have come before it, counts.
// ok is false where there is no boot clock.
func sleptBetween(then, now time.Time) (time.Duration, bool) {
	s := &sleeps
	s.Lock()
	defer s.Unlock()
	if !s.ok {
		return 0, false
	}
	readSleepsLocked()
	// then's total: the last reading taken by then. now's: the first one
	// taken after it, which may count a sleep that came just after now
	// (Elapsed bounds it by the wall clock), or the latest.
	lo := max(sort.Search(len(s.at), func(i int) bool { return s.at[i].After(then) })-1, 0)
	hi := min(sort.Search(len(s.at), func(i int) bool { return s.at[i].After(now) }), len(s.at)-1)
	return max(s.total[hi]-s.total[lo], 0), true
}
