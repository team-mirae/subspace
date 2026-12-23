// SPDX-License-Identifier: BSD-2-Clause

package meshtime

import (
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/team-mirae/subspace/core/wireguard"
)

// bench is a node whose clock is off by some time from the master's, both
// played by the test. Time passes only when the test says so.
type bench struct {
	*testing.T
	*Clock
	sys    time.Time     // the node's clock
	master time.Duration // the master's less the node's
}

func newBench(t *testing.T, master time.Duration) *bench {
	b := &bench{T: t, Clock: New(nil), sys: time.Now(), master: master}
	b.Clock.now = func() time.Time { return b.sys }
	return b
}

func (b *bench) pass(d time.Duration) { b.sys = b.sys.Add(d) }

// answer plays an exchange: the request takes up, the master holds it for
// held, and the answer takes down.
func (b *bench) answer(up, held, down time.Duration) {
	sent := b.sys
	b.pass(up + held)
	date := b.sys.Round(0).Add(b.master).Truncate(time.Second)
	b.pass(down)
	b.Answered(sent, b.sys, date)
}

// off is how far the time kept is from the master's.
func (b *bench) off() time.Duration { return b.Now().Sub(b.sys.Round(0).Add(b.master)) }

func (b *bench) near(what string, want, by time.Duration) {
	b.Helper()
	if d := b.off(); (d - want).Abs() > by {
		b.Fatalf("%s: %v off the master's time, want %v within %v", what, d, want, by)
	}
}

// The first answer sets the time, however wrong the node's clock is, and
// setting that clock doesn't move the time afterwards.
func TestTheMastersTimeIsKept(t *testing.T) {
	for _, wrong := range []time.Duration{-53 * time.Second, 53 * time.Second, -40 * 24 * time.Hour, 40 * 24 * time.Hour} {
		b := newBench(t, wrong)
		b.near("before any answer", -wrong, 0)
		if !b.Vague() {
			t.Fatal("not vague before any answer")
		}
		b.answer(30*time.Millisecond, 0, 30*time.Millisecond)
		b.near("after an answer", 0, 1100*time.Millisecond)
		if b.Vague() {
			t.Fatal("vague right after a quick answer")
		}
		b.pass(5 * time.Hour)
		b.near("five hours on", 0, 1100*time.Millisecond)
	}
}

// An answer that comes late, held by the master (a long-poll) or by someone
// on the way, never moves the time off: neither a right one nor to a wrong
// one.
func TestLateAnswersMoveNothing(t *testing.T) {
	b := newBench(t, -53*time.Second)
	b.answer(10*time.Millisecond, 0, 10*time.Millisecond)
	for _, held := range []time.Duration{time.Second, 50 * time.Second, time.Hour, 48 * time.Hour} {
		b.answer(held, 0, 0)
		b.near("a request held for "+held.String(), 0, 1100*time.Millisecond)
		b.answer(0, held, 0)
		b.near("a poll held for "+held.String(), 0, 1100*time.Millisecond)
		b.answer(0, 0, held)
		b.near("an answer held for "+held.String(), 0, 1100*time.Millisecond)
	}
	// A late first answer tells something all the same: the time is as near
	// as it can show, and asked for again.
	b = newBench(t, -time.Hour)
	b.answer(0, 50*time.Second, 0)
	b.near("a late first answer", 50*time.Second, 1100*time.Millisecond)
	if !b.Vague() {
		t.Fatal("not vague after nothing but a late answer")
	}
	b.answer(0, 0, 10*time.Millisecond)
	b.near("a quick one after it", 0, 1100*time.Millisecond)
}

// An idle node's answers all come late. They keep the time from falling
// behind; for the other side the master is asked now and then.
func TestDriftIsNoticed(t *testing.T) {
	b := newBench(t, 0)
	b.answer(0, 0, 0)
	asked := 0
	for i := range 7 * 24 * 60 { // a week, a poll a minute, the master's clock 50 ppm faster or slower
		if i < 3*24*60 {
			b.master += 3 * time.Millisecond
		} else {
			b.master -= 3 * time.Millisecond
		}
		b.answer(0, time.Minute, 0)
		if b.Vague() {
			asked++
			b.answer(0, 0, 50*time.Millisecond)
		}
		b.near("a week of polls", 0, 5*time.Second)
	}
	if asked == 0 || asked > 7*4 {
		t.Fatalf("the master was asked %d times in a week", asked)
	}
}

// The master's clock moving by more than two minutes takes nobody along at
// once. It does when the node's own clock agrees, and when it stays there.
func TestLongStepsAreNotTakenAtOnce(t *testing.T) {
	for _, by := range []time.Duration{-time.Hour, 3 * time.Minute, 100 * 24 * time.Hour} {
		b := newBench(t, 0)
		b.answer(0, 0, 0)
		b.master += by
		for range 9 {
			b.answer(0, time.Minute, 0)
			if !b.Vague() {
				t.Fatal("a long-poll's answer showed the step, and the master isn't asked")
			}
			b.answer(0, 0, 0)
			b.near("while it is new", -by, 2*time.Second)
			if b.Vague() {
				t.Fatal("asked, and still vague")
			}
		}
		b.pass(2 * time.Minute)
		b.answer(0, 0, 0)
		b.near("ten minutes on", 0, 2*time.Second)
	}
	// Back within the ten minutes: as if nothing had been.
	b := newBench(t, 0)
	b.answer(0, 0, 0)
	b.master = time.Hour
	b.answer(0, 0, 0)
	b.pass(9 * time.Minute)
	b.master = 0
	b.answer(0, 0, 0)
	b.master = time.Hour
	b.pass(9 * time.Minute)
	b.answer(0, 0, 0)
	b.near("a second time", -time.Hour, 2*time.Second)
	// One wrong time after another is not the same one for ten minutes.
	for range 30 {
		b.master += time.Hour
		b.pass(time.Minute)
		b.answer(0, 0, 0)
		if d := b.Now().Sub(b.sys.Round(0)).Abs(); d > 2*time.Second {
			t.Fatalf("moved by %v with a master whose clock never stands", d)
		}
	}
	// Two minutes and less are taken.
	b = newBench(t, 0)
	b.answer(0, 0, 0)
	b.master = -115 * time.Second
	b.answer(0, 0, 0)
	b.near("a short step", 0, 2*time.Second)
}

// A long-poll's answer shows that the master's clock was set, but not by how
// much: that is asked, and the two minutes hold for the whole step.
func TestASlowAnswerDoesNotHideALongStep(t *testing.T) {
	for _, by := range []time.Duration{-150 * time.Second, -100 * time.Second, 100 * time.Second, 150 * time.Second} {
		b := newBench(t, 0)
		b.answer(0, 0, 0)
		b.master = by
		b.answer(0, 55*time.Second, 0)
		b.near("after a long-poll", -by, 2*time.Second)
		if !b.Vague() {
			t.Fatal("not vague after it")
		}
		b.pass(2 * time.Second)
		b.answer(0, 0, 10*time.Millisecond)
		if by.Abs() > MaxStep {
			b.near("asked", -by, 2*time.Second)
		} else {
			b.near("asked", 0, 2*time.Second)
		}
	}
}

// Nor does an answer so slow that the time kept agrees with it as well: the
// ten minutes run on through it, and what it doesn't tell is still asked for.
func TestASlowAnswerSettlesNothing(t *testing.T) {
	const set = 4 * time.Minute
	for _, by := range []time.Duration{-set, set} {
		b := newBench(t, 0)
		b.answer(0, 0, 0)
		b.master = by
		b.answer(0, 0, 0)
		b.near("while it is new", -by, 2*time.Second)
		b.answer(set, 0, set)
		b.near("after a slow answer", -by, 2*time.Second)
		b.pass(2 * time.Minute)
		b.answer(0, 0, 0)
		b.near("ten minutes on", 0, 2*time.Second)

		// One that rules out what the master said before does end that.
		b = newBench(t, 0)
		b.answer(0, 0, 0)
		b.master = by
		b.answer(0, 0, 0)
		b.master = 0
		b.pass(4 * time.Minute)
		b.answer(30*time.Second, 0, 30*time.Second)
		b.master = by
		b.pass(6 * time.Minute)
		b.answer(0, 0, 0)
		b.near("a second time", -by, 2*time.Second)
	}
	b := newBench(t, 0)
	b.answer(0, 0, 0)
	b.master = 100 * time.Second
	b.answer(0, 55*time.Second, 0)
	b.answer(2*time.Minute, 0, 2*time.Minute)
	if !b.Vague() {
		t.Fatal("the master's clock was set, by how much was never heard, and it isn't asked")
	}
	b.answer(0, 0, 0)
	b.near("asked", 0, 2*time.Second)
	if b.Vague() {
		t.Fatal("asked, and still vague")
	}
}

// The ten minutes count from when the master's clock was last set, also if it
// was set twice in a row, by steps that are no more than two minutes apart.
func TestALongStepInTwo(t *testing.T) {
	for _, by := range []time.Duration{-121 * time.Second, 121 * time.Second} {
		for _, down := range []time.Duration{0, time.Second, 19 * time.Second} {
			b := newBench(t, 0)
			b.answer(0, 0, 0)
			b.master = by
			b.answer(0, 0, 0)
			b.master = 2 * by
			b.answer(0, 0, down)
			b.near("while it is new", -2*by, 2*time.Second)
			b.pass(9 * time.Minute)
			b.answer(0, 0, 0)
			b.near("nine minutes on", -2*by, 2*time.Second)
			b.pass(61 * time.Second)
			b.answer(0, 0, 0)
			b.near("ten minutes on", 0, 2*time.Second)
		}
	}
	// A clock that goes to and fro never stood for ten minutes.
	b := newBench(t, 0)
	b.answer(0, 0, 0)
	for i := range 60 {
		b.master = time.Hour + time.Duration(i%2)*3*time.Minute
		b.pass(time.Minute)
		b.answer(0, 0, 0)
		if d := b.Now().Sub(b.sys.Round(0)).Abs(); d > 2*time.Second {
			t.Fatalf("moved by %v with a master whose clock never stands", d)
		}
	}
	if n := len(b.claims); n > 2 {
		t.Fatalf("%d claims of a clock that shows two times", n)
	}
}

// Steps of two minutes and less are taken, but not in silence if ten minutes'
// come to more than that.
func TestShortStepsAreAddedUp(t *testing.T) {
	const line = "within ten, in shorter steps"
	var out strings.Builder
	start := func() *bench {
		out.Reset()
		b := newBench(t, 0)
		b.Clock.log = slog.New(slog.NewTextHandler(&out, nil))
		b.answer(0, 0, 0)
		return b
	}
	said := func(when string, want int) {
		t.Helper()
		if n := strings.Count(out.String(), line); n != want {
			t.Fatalf("%s: said %d times, want %d:\n%s", when, n, want, out.String())
		}
	}
	for _, by := range []time.Duration{-50 * time.Second, 50 * time.Second} {
		b := start()
		for i := range 13 { // an hour, a step every five minutes: two within ten
			b.master += by
			b.answer(0, 0, 0)
			b.near("a short step", 0, 2*time.Second)
			b.pass(5*time.Minute + time.Second)
			said("two steps of 50 s "+strconv.Itoa(i), 0)
		}
		for i := range 60 { // an hour, a step a minute
			b.master += by
			b.answer(0, 0, 0)
			b.near("a short step", 0, 2*time.Second)
			b.pass(time.Minute)
			if i >= 2 {
				said("a step a minute", 1)
			}
		}
		b.pass(10 * time.Minute)
		b.master += 2 * by
		b.answer(0, 0, 0)
		b.pass(time.Minute)
		b.master += by
		b.answer(0, 0, 0)
		said("more than an hour later", 2)
	}
	// One long step is reported as one, and drift not at all.
	b := start()
	b.master = time.Hour
	b.answer(0, 0, 0)
	b.pass(10 * time.Minute)
	b.answer(0, 0, 0)
	b.near("the long step", 0, 2*time.Second)
	for range 3 * 24 * 60 {
		b.master += 3 * time.Millisecond
		b.answer(0, 0, time.Minute)
	}
	said("after one long step and three days", 0)
}

// An idle node with nothing but long-polls asks the master about twice a
// day, however the two clocks drift.
func TestAnIdleNodeAsksTwiceADay(t *testing.T) {
	const days, trip = 30, 10 * time.Millisecond
	for _, ppm := range []int{-50, -20, -1, 0, 1, 20, 50} { // the master's clock against the node's
		b := newBench(t, 0)
		b.answer(0, 0, trip)
		asked := 0
		for range days * int(24*time.Hour/(55*time.Second)) {
			sent, left := b.sys, 55*time.Second
			if b.Vague() {
				asked++
				b.pass(2 * time.Second)
				b.answer(trip, 0, trip)
				left -= 2*time.Second + 2*trip
			}
			b.pass(left)
			b.master += time.Duration(ppm) * 55 * time.Microsecond
			date := b.sys.Round(0).Add(b.master).Truncate(time.Second)
			b.pass(trip)
			b.Answered(sent, b.sys, date)
			b.near("polling", 0, 5*time.Second)
		}
		if asked < days/2 || asked > 3*days {
			t.Errorf("%+d ppm: asked %d times in %d days", ppm, asked, days)
		}
	}
}

// A machine that stood still without its clocks noticing (a paused virtual
// machine) has the time from before, a clock that was set right since, and
// the master's word: two against one.
func TestTheOwnClockSettlesALongStep(t *testing.T) {
	b := newBench(t, 0)
	b.answer(0, 0, 0)
	// (Kept as Answered would have it before the pause: an hour behind.)
	r := *b.at.Load()
	r.mesh = r.mesh.Add(-time.Hour)
	b.at.Store(&r)
	b.near("after the pause", -time.Hour, 2*time.Second)
	b.answer(0, 0, 0)
	b.near("after an answer", 0, 2*time.Second)
}

// wallMoved returns t with the wall reading d (whole seconds) further on and
// the monotonic one where it was, as after a sleep or a set clock. (As in
// client/daemon's tests, which say how.)
func wallMoved(t time.Time, d time.Duration) time.Time {
	(*struct {
		wall uint64
		ext  int64
		loc  *time.Location
	})(unsafe.Pointer(&t)).wall += uint64(int64(d/time.Second)) << 30
	return t
}

// A sleep counts: the clock that stops for it is not all the time goes by.
func TestSleepCounts(t *testing.T) {
	c := New(nil)
	start := time.Now()
	c.Answered(start, start, start.Round(0).Add(-time.Hour).Truncate(time.Second))
	before := c.Now()
	if m := wallMoved(start, 2*time.Hour); m.Sub(start) != 0 || m.Round(0).Sub(start.Round(0)) != 2*time.Hour {
		t.Skip("time.Time is not laid out as wallMoved assumes: no way to move the wall clock alone")
	}
	// The wall clock set forward alone is no sleep.
	c.now = func() time.Time { return wallMoved(time.Now(), 2*time.Hour) }
	if d := c.Now().Sub(before); d < 0 || d > time.Minute {
		t.Fatalf("the system's clock was set and the time moved by %v", d)
	}
	wireguard.SimulateSleep(2 * time.Hour)
	if d := c.Now().Sub(before); d < 2*time.Hour-time.Minute || d > 2*time.Hour+time.Minute {
		t.Fatalf("%v passed in a sleep of two hours", d)
	}
	if !c.Vague() {
		t.Fatal("not vague after a sleep")
	}
}

// Nor does setting the system's clock back over a sleep hide it.
func TestSleepCountsWithTheClockSetBack(t *testing.T) {
	if m := wallMoved(time.Now(), time.Hour); m.Sub(m.Round(0)) != 0 {
		t.Skip("time.Time is not laid out as wallMoved assumes")
	}
	for _, back := range []time.Duration{time.Hour, 3 * time.Hour} {
		c := New(nil)
		start := time.Now()
		c.Answered(start, start, start.Round(0).Truncate(time.Second))
		before := c.Now()
		wireguard.SimulateSleep(2 * time.Hour)
		c.now = func() time.Time { return wallMoved(time.Now(), 2*time.Hour-back) }
		if d := c.Now().Sub(before); (d - 2*time.Hour).Abs() > time.Minute {
			t.Errorf("set back by %v: two hours of sleep counted as %v", back, d)
		}
		if !c.Vague() {
			t.Errorf("set back by %v: not vague after a sleep", back)
		}
		// The next answer finds nothing to put right.
		sent := c.now()
		c.Answered(sent, sent, start.Round(0).Add(2*time.Hour).Truncate(time.Second))
		if d := c.Now().Sub(before); (d - 2*time.Hour).Abs() > time.Minute {
			t.Errorf("set back by %v: %v after an answer", back, d)
		}
	}
}

// The machine sleeps after an answer came and before it is looked at: the
// sleep counts once.
func TestSleepRightAfterAnAnswer(t *testing.T) {
	if m := wallMoved(time.Now(), time.Hour); m.Sub(m.Round(0)) != 0 {
		t.Skip("time.Time is not laid out as wallMoved assumes")
	}
	c := New(nil)
	start := time.Now()
	c.Answered(start, start, start.Round(0).Truncate(time.Second))
	before := c.Now()
	sent := time.Now()
	got := time.Now()
	wireguard.SimulateSleep(2 * time.Hour)
	c.now = func() time.Time { return wallMoved(time.Now(), 2*time.Hour) }
	c.Answered(sent, got, got.Round(0).Truncate(time.Second))
	if d := c.Now().Sub(before); (d - 2*time.Hour).Abs() > time.Minute {
		t.Fatalf("two hours of sleep counted as %v", d)
	}
}

// A run starts where the last one ended, if the system's clock is behind
// that: peers took times up to there. The first answer settles it.
func TestTheTimeOfTheLastRun(t *testing.T) {
	dir := t.TempDir()
	run := func(systems time.Duration) *bench {
		b := newBench(t, -systems)
		b.sys = b.sys.Add(systems)
		b.Load(dir)
		return b
	}
	b := run(-10 * time.Minute)
	if err := b.Save(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); err == nil {
		t.Fatal("saved a time that is only the system's")
	}
	b.answer(0, 0, 0)
	last := b.Now()
	if err := b.Save(dir); err != nil {
		t.Fatal(err)
	}
	b = run(-10 * time.Minute)
	if d := b.Now().Sub(last); d < 0 || d > 5*time.Second {
		t.Fatalf("started %v after the time the last run ended with", d)
	}
	b.pass(time.Minute)
	if d := b.Now().Sub(last); d < time.Minute || d > 65*time.Second {
		t.Fatalf("a minute on: %v", d)
	}
	if !b.Vague() {
		t.Fatal("a saved time passes for an answer")
	}
	// It counts once: not in a run after one that heard nothing from the
	// master, whether that was stopped or killed.
	for _, stopped := range []bool{true, false} {
		if stopped {
			if err := b.Save(dir); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := os.Stat(filepath.Join(dir, FileName)); err == nil {
			t.Fatalf("the time of the run before last is still there (stopped: %v)", stopped)
		}
		b = run(-10 * time.Minute)
		b.near("the run after", -10*time.Minute, time.Second)
	}
	b.answer(0, 0, 0)
	b.near("after an answer", 0, 1100*time.Millisecond)
	// A system's clock that is later counts, but only in that run.
	if err := b.Save(dir); err != nil {
		t.Fatal(err)
	}
	b = run(365 * 24 * time.Hour)
	b.near("the system's clock ahead", 365*24*time.Hour, time.Second)
	if err := b.Save(dir); err != nil {
		t.Fatal(err)
	}
	b = run(0)
	b.near("the run after, with the right clock", 0, 90*time.Second)
	// What is no time is nothing.
	for _, s := range []string{"", "\n", "1970-01-01T00:00:00Z", "2200-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "292277026596-12-04T15:30:07Z", "tomorrow", strings.Repeat("9", 1<<16)} {
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		b = run(-10 * time.Minute)
		b.near("the file holds "+s[:min(len(s), 30)], -10*time.Minute, time.Second)
	}
}

// Dates no clock shows are not taken, whatever comes with them.
func TestImpossibleDates(t *testing.T) {
	b := newBench(t, 0)
	for range 3 {
		for _, d := range []time.Time{{}, time.Unix(0, 0), time.Unix(-1<<40, 0), time.Unix(1<<40, 0), time.Unix(math.MaxInt64, 0), time.Unix(math.MinInt64, 0),
			time.Date(2024, 12, 31, 23, 59, 59, 0, time.UTC), time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)} {
			b.Answered(b.sys, b.sys, d)
			b.near("after the date "+d.String(), 0, 2*time.Second)
		}
		if len(b.claims) != 0 {
			t.Fatal("an impossible date counts as a claim")
		}
		b.answer(0, 0, 0)
		b.pass(20 * time.Minute)
	}
	// Nor an answer older than the last one heard.
	old := b.sys
	b.pass(time.Minute)
	b.answer(0, 0, 0)
	b.Answered(old, old, old.Round(0).Add(time.Minute+30*time.Second))
	b.near("after an older answer", 0, 2*time.Second)
}

func TestANilClockIsTheSystems(t *testing.T) {
	var c *Clock
	c.Answered(time.Now(), time.Now(), time.Now())
	if d := time.Since(c.Now()).Abs(); d > time.Second || c.Vague() {
		t.Fatalf("%v off the system's clock", d)
	}
}

func TestTimeValues(t *testing.T) {
	for _, x := range []struct {
		t    time.Time
		want uint64
	}{
		{time.Time{}, 0},
		{time.Unix(math.MinInt64, 0), 0},
		{time.Unix(-1, 999999999), 0},
		{time.Unix(0, 0), 0},
		{time.Unix(1, 5), 1e9 + 5},
		{time.Date(2262, 1, 1, 0, 0, 0, 0, time.UTC), 9214646400 * 1e9},
		{time.Date(2263, 1, 1, 0, 0, 0, 0, time.UTC), math.MaxInt64},
		{time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), math.MaxInt64},
		{time.Unix(math.MaxInt64/2, 0), math.MaxInt64},
	} {
		if got := Nanos(x.t); got != x.want {
			t.Errorf("Nanos(%v) = %d, want %d", x.t, got, x.want)
		}
		if got := Millis(x.t); got != x.want/1e6 {
			t.Errorf("Millis(%v) = %d, want %d", x.t, got, x.want/1e6)
		}
	}
	const top = math.MaxUint64
	for _, x := range []struct{ now, last, want uint64 }{
		{100, 0, 100}, {100, 99, 100}, {100, 100, 101}, {100, 110, 111}, {100, 111, 100},
		{0, 0, 1}, {0, 11, 0}, {0, top, 0},
		{top, top, top}, {top - 5, top, top}, {top - 5, top - 1, top}, {top, 0, top},
	} {
		if got := Next(x.now, x.last, 10); got != x.want {
			t.Errorf("Next(%d, %d) = %d, want %d", x.now, x.last, got, x.want)
		}
	}
	for _, x := range []struct {
		a, b uint64
		want bool
	}{{5, 15, true}, {15, 5, true}, {5, 16, false}, {0, top, false}, {top, 0, false}, {1 << 63, 0, false}, {1<<63 + 5, 5, false}, {top, top - 10, true}} {
		if got := Near(x.a, x.b, 10); got != x.want {
			t.Errorf("Near(%d, %d) = %v", x.a, x.b, got)
		}
	}
}
