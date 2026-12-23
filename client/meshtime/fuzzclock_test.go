// SPDX-License-Identifier: BSD-2-Clause

package meshtime

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// The operations of an input (FuzzClock).
const (
	copPass      = iota // time passes
	copAnswer           // an exchange with the master, taken as it comes
	copLate             // an exchange whose answer is looked at later (copLook)
	copLook             // the oldest such answer is looked at now
	copMasterSet        // the master's clock is set
	copWallSet          // this node's clock is set (whole seconds)
	copRestart          // the daemon saves the time and starts over
	copBadDate          // an answer with a date no clock shows
	cops
)

// spans are the times an input chooses from: around every limit the
// package has (a second, exact, MaxStep, stepAfter), and far beyond.
var spans = [16]time.Duration{0, time.Millisecond, 30 * time.Millisecond, 400 * time.Millisecond, time.Second, 5 * time.Second,
	19 * time.Second, 21 * time.Second, 55 * time.Second, 119 * time.Second, 121 * time.Second, 9 * time.Minute,
	10*time.Minute + time.Second, time.Hour, 26 * time.Hour, 100 * 24 * time.Hour}

// clockWorld is a node and a master, both played by the test. The master's
// clock runs as true time does, but for being set now and then; the node's
// monotonic clock too, and its wall clock is set as the input says.
type clockWorld struct {
	t       *testing.T
	c       *Clock
	dir     string
	sys     time.Time     // the node's clock, with both readings
	start   time.Time     // true time at the start
	elapsed time.Duration // true time gone by since
	master  time.Duration // the master's clock less true time
	late    []exchange    // answers not looked at yet
	// refused are the answers that would have moved the time and were not
	// taken, since the last quick one that was: what the master has been
	// saying.
	refused []reading
	// steady is when the master's clock was last set, or an answer from
	// before that was last looked at; quick is the first quick answer
	// since (zero: none), and quick2 the first one stepAfter after it.
	steady, quick, quick2 time.Time
	taken                 int // answers that set or kept the time
}

type exchange struct {
	sent, got, date time.Time
	set             time.Duration // the master's clock less true time, when it dated the answer
}

func (w *clockWorld) pass(d time.Duration) { w.sys, w.elapsed = w.sys.Add(d), w.elapsed+d }

// masters is the master's clock now.
func (w *clockWorld) masters() time.Time { return w.start.Add(w.elapsed + w.master) }

// exchange plays a request that takes up, is held by the master for held and
// dated then, and whose answer takes down.
func (w *clockWorld) exchange(up, held, down time.Duration) exchange {
	x := exchange{sent: w.sys, set: w.master}
	w.pass(up + held)
	x.date = w.masters().Truncate(time.Second)
	w.pass(down)
	x.got = w.sys
	return x
}

func inside(t, lo, hi time.Time) bool { return !t.Before(lo) && !t.After(hi) }

// look has the clock take an answer, and holds what it does against what
// the package says of itself.
func (w *clockWorld) look(x exchange, what string) {
	t, c := w.t, w.c
	t.Helper()
	old := c.at.Load()
	before := c.Now()
	lo, hi := x.date, x.date.Add(time.Second+wireguard.Lasted(w.sys, x.sent))
	// The harness's own: the master's clock, unless it was set since, is
	// within what the answer tells.
	honest := x.set == w.master
	if honest && !inside(w.masters(), lo, hi) {
		t.Fatalf("%s: the harness has the master's clock at %v, outside %v to %v", what, w.masters(), lo, hi)
	}
	c.Answered(x.sent, x.got, x.date)
	cur := c.at.Load()
	after := c.Now()
	possible := !x.date.Before(earliest) && x.date.Before(latest)
	stale := old != nil && old.sys.After(x.got)
	if cur == old {
		if after != before {
			t.Fatalf("%s: not taken, and the time moved by %v", what, after.Sub(before))
		}
		if old == nil && possible {
			t.Fatalf("%s: the first answer was not taken", what)
		}
		if old != nil && possible && !stale && !inside(before, lo, hi) {
			w.refused = append(w.refused, reading{sys: w.sys, mesh: within(before, lo, hi)})
		}
	} else {
		w.taken++
		switch {
		case !possible || stale:
			t.Fatalf("%s: taken, though its date is %v and it is stale: %v", what, x.date, stale)
		case !inside(cur.mesh, lo, hi) || after != cur.mesh || cur.sys != w.sys:
			t.Fatalf("%s: the time is %v, outside what the answer tells: %v to %v", what, cur.mesh, lo, hi)
		case cur.off < 0 || cur.off > hi.Sub(lo):
			t.Fatalf("%s: the time is taken to be %v off, of an answer %v wide", what, cur.off, hi.Sub(lo))
		}
		if old != nil {
			known := old.off + wireguard.Lasted(w.sys, old.sys)/driftPart
			step := after.Sub(before).Abs()
			if step > known && hi.Sub(lo) > exact {
				t.Fatalf("%s: an answer %v wide moved the time by %v, more than the %v it was off by", what, hi.Sub(lo), step, known)
			}
			if step > max(known, MaxStep) {
				// A long step: this node's clock agrees, or the master has
				// been saying so for stepAfter.
				own := w.sys.Round(0)
				ok := within(own, lo, hi).Sub(own).Abs() <= MaxStep
				for _, r := range w.refused {
					was := r.later(w.sys)
					ok = ok || wireguard.Lasted(w.sys, r.sys) >= stepAfter && within(was, lo, hi).Sub(was).Abs() <= MaxStep
				}
				if !ok {
					t.Fatalf("%s: the time moved by %v at once (it was known to %v); this node's clock is %v from the answer, and the master said nothing like it %v ago",
						what, step, known, within(own, lo, hi).Sub(own), stepAfter)
				}
			}
		}
		if hi.Sub(lo) <= exact {
			w.refused = nil
		} else {
			// A slow answer agrees with almost any time: what the master
			// said before still counts. The quick answers below are counted
			// from the last slow one that was taken.
			w.quick, w.quick2 = time.Time{}, time.Time{}
		}
	}
	if !honest {
		w.steady, w.quick, w.quick2 = w.sys, time.Time{}, time.Time{}
		return
	}
	// A master whose clock stands gets its way: a quick answer is taken, or
	// one that comes stepAfter after it, or one stepAfter after that.
	if !possible || stale || hi.Sub(lo) > exact {
		return
	}
	switch {
	case w.quick.IsZero():
		w.quick = w.sys
	case w.quick2.IsZero() && wireguard.Lasted(w.sys, w.quick) >= stepAfter:
		// The second of them. It may still not be taken: it can take the
		// place of an older claim, which the first was just within MaxStep
		// of.
		w.quick2 = w.sys
	case !w.quick2.IsZero() && wireguard.Lasted(w.sys, w.quick2) >= stepAfter && !inside(after, lo, hi):
		t.Fatalf("%s: the master's clock has stood for %v, quick answers came %v ago, %v ago and now, and the time is %v from what it tells",
			what, wireguard.Lasted(w.sys, w.steady), wireguard.Lasted(w.sys, w.quick), wireguard.Lasted(w.sys, w.quick2), within(after, lo, hi).Sub(after))
	}
}

// playClock is one input of FuzzClock. It returns how many answers were
// taken.
func playClock(t *testing.T, base time.Time, dir string, input []byte) int {
	if len(input) > 200 {
		return 0
	}
	w := &clockWorld{t: t, c: New(nil), dir: dir, sys: base, start: base.Round(0)}
	w.c.now = func() time.Time { return w.sys }
	w.steady = w.sys
	os.Remove(filepath.Join(dir, FileName))
	next := func() byte {
		if len(input) == 0 {
			return 0
		}
		b := input[0]
		input = input[1:]
		return b
	}
	span := func() time.Duration { b := next(); return spans[b&15] * time.Duration(1+b>>6) }
	signed := func() time.Duration {
		b := next()
		d := spans[b&15] * time.Duration(1+b>>6)
		if b&16 != 0 {
			return -d
		}
		return d
	}
	if !w.c.Vague() {
		t.Fatal("not vague before any answer")
	}
	for n := 0; len(input) > 0 && n < 48; n++ {
		switch next() % cops {
		case copPass:
			w.pass(span())
		case copAnswer:
			w.look(w.exchange(span(), span(), span()), "an answer")
		case copLate:
			if len(w.late) < 4 {
				w.late = append(w.late, w.exchange(span(), span(), span()))
			}
		case copLook:
			if len(w.late) > 0 {
				x := w.late[0]
				w.late = w.late[1:]
				w.look(x, "an answer looked at late")
			}
		case copMasterSet:
			w.master += signed()
			w.steady, w.quick, w.quick2 = w.sys, time.Time{}, time.Time{}
		case copWallSet:
			if d := signed().Truncate(time.Second); w.sys.Round(0).Add(d).After(earliest) && w.sys.Round(0).Add(d).Before(latest) {
				w.sys = wallMoved(w.sys, d)
			}
		case copRestart:
			// The time the run ends with, and the one the next starts with:
			// no earlier, if the run saved one. The master's is saved, the
			// system's never.
			ended := w.c.Now()
			os.Remove(filepath.Join(dir, FileName))
			if err := w.c.Save(dir); err != nil {
				t.Fatal(err)
			}
			_, err := os.Stat(filepath.Join(dir, FileName))
			saved := err == nil
			if told := w.c.at.Load() != nil; told && !saved || saved && !told && w.c.resumed.Load() == nil {
				t.Fatalf("a time was saved: %v; the master told this run one: %v", saved, told)
			}
			w.c = New(nil)
			w.c.now = func() time.Time { return w.sys }
			w.c.Load(dir)
			w.refused, w.quick, w.quick2 = nil, time.Time{}, time.Time{}
			if got := w.c.Now(); saved && got.Before(ended.Truncate(0)) || got.Before(w.sys.Round(0)) {
				t.Fatalf("the next run starts at %v; the last ended at %v, and the system's clock shows %v", got, ended, w.sys.Round(0))
			} else if got.After(ended) && got.After(w.sys.Round(0)) {
				t.Fatalf("the next run starts at %v, later than both the last one's end (%v) and the system's clock (%v)", got, ended, w.sys.Round(0))
			}
			if !w.c.Vague() {
				t.Fatal("not vague after a restart")
			}
		case copBadDate:
			x := w.exchange(0, 0, 0)
			x.date = []time.Time{{}, time.Unix(0, 0), earliest.Add(-time.Second), latest, time.Unix(1<<40, 0), time.Unix(-1<<40, 0)}[int(next())%6]
			x.set = w.master + 1 // (not the master's word)
			at, before := w.c.at.Load(), w.c.Now()
			w.c.Answered(x.sent, x.got, x.date)
			if w.c.at.Load() != at || w.c.Now() != before {
				t.Fatalf("an answer dated %v was taken", x.date)
			}
		}
		// Between answers the time runs on with the clocks nothing can set.
		if r := w.c.at.Load(); r != nil {
			if got, want := w.c.Now(), r.mesh.Add(wireguard.Lasted(w.sys, r.sys)); got != want {
				t.Fatalf("the time is %v, want %v", got, want)
			}
		}
	}
	return w.taken
}

// FuzzClock plays a node's clock for the mesh (Clock) against a master whose
// answers are held up as the input says, whose clock is set now and then,
// and on a node whose own clock is set too. An input is a list of operations
// (the cop constants). What must hold:
//
//   - no panic;
//   - an answer that is taken leaves the time inside what it tells (its date,
//     up to a second and the exchange's duration later), and one that isn't
//     leaves the time as it was; a date no clock shows and an answer older
//     than the last one taken never are;
//   - the time moves by more than MaxStep at once (and by more than it was
//     known to be off) only if this node's own clock agrees with the answer,
//     or an answer that was not taken said the same at least stepAfter
//     before; and never by more than it was known to be off on the word of
//     an answer wider than exact;
//   - a master whose clock stands gets its way: of three quick answers that
//     come stepAfter apart, with no slow answer taken between them, the third
//     leaves the time inside what it tells;
//   - a time the master told is saved for the next run, the system's never;
//     the time a run starts with is no earlier than the one saved, nor than
//     the system's clock, and no later than both.
func FuzzClock(f *testing.F) {
	base := time.Now()
	if m := wallMoved(base, 2*time.Hour); m.Sub(base) != 0 || m.Round(0).Sub(base.Round(0)) != 2*time.Hour {
		f.Skip("time.Time is not laid out as wallMoved assumes")
	}
	dir := f.TempDir()
	for _, s := range clockSeeds {
		f.Add(s.input)
	}
	f.Fuzz(func(t *testing.T, input []byte) { playClock(t, base, dir, input) })
}

var clockSeeds = []struct {
	what  string
	input []byte
	taken int
}{
	{"two quick answers", []byte{copAnswer, 2, 0, 2, copPass, 13, copAnswer, 2, 0, 2}, 2},
	{"a long-poll, then the master's clock set by an hour: not taken for ten minutes, then taken", []byte{
		copAnswer, 0, 0, 0, copAnswer, 0, 8, 0, copMasterSet, 13, copAnswer, 0, 0, 0, copPass, 11, copAnswer, 0, 0, 0, copPass, 9, copAnswer, 0, 0, 0}, 3},
	{"the master's clock set back by 119 s: taken at once", []byte{copAnswer, 0, 0, 0, copMasterSet, 16 | 9, copAnswer, 0, 0, 0}, 2},
	{"this node's clock set, a restart, late answers and dates that are none", []byte{
		copAnswer, 1, 1, 1, copWallSet, 13, copRestart, copLate, 0, 5, 0, copAnswer, 2, 2, 2, copLook, copBadDate, 3, copPass, 14, copRestart, copAnswer, 0, 0, 0}, 3},
	{"nothing", nil, 0},
}

// The harness itself: the seeds do what they are meant to.
func TestClockHarness(t *testing.T) {
	base := time.Now()
	if m := wallMoved(base, 2*time.Hour); m.Sub(base) != 0 || m.Round(0).Sub(base.Round(0)) != 2*time.Hour {
		t.Skip("time.Time is not laid out as wallMoved assumes")
	}
	dir := t.TempDir()
	for _, s := range clockSeeds {
		if got := playClock(t, base, dir, s.input); got != s.taken {
			t.Errorf("%s: %d answers taken, want %d", s.what, got, s.taken)
		}
	}
}
