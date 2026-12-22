// SPDX-License-Identifier: BSD-2-Clause

// Package meshtime is the time the nodes of a mesh date their messages to
// each other with: the master's.
//
// A key exchange, a WireGuard initiation and a hole punching probe each
// carry the time they were made, and the receiver holds it against its own
// clock and against the last one it took. That needs clocks that agree, and
// a node whose clock was wrong was cut off for it. All nodes talk to one
// master, though, which dates every answer (the HTTP Date header, over the
// connection the pinned mesh root authenticates). So a node keeps the
// master's time beside its own clock, and uses it where the time is another
// node's to check.
//
// What an answer tells is an interval. The master dated it after the request
// left and before the answer came, so at that moment its clock showed at
// least the date, and at most the date, a second (it is cut to one) and the
// time the exchange took. The time kept is moved only when it is outside the
// interval, and then to its nearer end: an answer that was held up, by the
// network, by someone on the way or because it is a long-poll's, widens the
// interval and so moves nothing.
//
// Between answers the time runs on with the clocks nothing can set (the
// monotonic clock, and the boot clock for sleep: wireguard.Elapsed), so
// setting the system's clock doesn't move it. Until the first answer it is
// the system's clock.
//
// Nothing else goes by it: ages are counted on the clocks they always were,
// and certificates and leases are checked by the system's clock.
package meshtime

import (
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

const (
	// MaxStep is how far one answer may move the time at once. It is how
	// far apart two nodes' clocks may be for the messages dated with them
	// (relayproto.PunchWindow, the key exchange's and WireGuard's own
	// two minutes): the master's clock moving further would part the nodes
	// that had heard of it from those that had not. A longer step is taken
	// if this node's own clock says the same, or once the master has kept
	// saying so for stepAfter.
	MaxStep   = 2 * time.Minute
	stepAfter = 10 * time.Minute
	// vague is the uncertainty from which on it is worth asking the master
	// the time (Vague), and driftPart the part of the time gone by that
	// this node's oscillator may be off by: 200 ppm, twice what the worst
	// of them are.
	vague     = 10 * time.Second
	driftPart = 5000
	// logEvery is how often a master whose time isn't taken is reported.
	logEvery = time.Hour
	// worthSaying is the difference between this node's clock and the
	// master's that is reported when the first answer shows it.
	worthSaying = 30 * time.Second
)

// A date outside these is not a clock's: nothing here is older than the one,
// and past the other int64 nanoseconds since 1970 run out (in 2262), which
// the key exchange dates its messages in.
var (
	earliest = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	latest   = time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)
)

// Clock is the master's time, as far as this node knows it. A nil Clock is
// the system's. It is safe for concurrent use.
type Clock struct {
	log *slog.Logger
	now func() time.Time // the system's clock (tests replace it)

	at atomic.Pointer[reading] // nil: no answer yet

	mu sync.Mutex
	// claim is a time too far from the one kept to be taken at once
	// (MaxStep), since when the master has been saying so; nil for none.
	claim  *reading
	logged time.Time // when a claim was last reported
}

// reading is what the time was at one moment.
type reading struct {
	sys  time.Time     // the moment, by the system's clocks
	mesh time.Time     // the master's time then (no monotonic reading)
	off  time.Duration // how far wrong that may be
}

// later is the reading's time at the moment sys, which came after it.
func (r *reading) later(sys time.Time) time.Time { return r.mesh.Add(wireguard.Elapsed(sys, r.sys)) }

// New returns a clock that shows the system's time until the first answer.
func New(log *slog.Logger) *Clock {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Clock{log: log, now: time.Now}
}

// Now is the master's time, or the system's if no answer has come yet. It
// has no monotonic reading, and is no clock to count ages on: an answer may
// set it back. (Whoever sends it to a receiver that takes only later times
// sees to that: Next.)
func (c *Clock) Now() time.Time {
	if c == nil {
		return time.Now().Round(0)
	}
	sys := c.now()
	if r := c.at.Load(); r != nil {
		return r.later(sys)
	}
	return sys.Round(0)
}

// Vague reports whether the time is known so badly that the master should
// be asked: there was no answer yet, none but slow ones for long, or a sleep
// since the last.
func (c *Clock) Vague() bool {
	if c == nil {
		return false
	}
	r := c.at.Load()
	if r == nil {
		return true
	}
	sys := c.now()
	gone := wireguard.Elapsed(sys, r.sys)
	return gone-sys.Sub(r.sys) > time.Second || r.off+gone/driftPart > vague
}

// Answered takes the date of an answer from the master to a request that
// was sent at sent and answered at got (both with their monotonic readings).
func (c *Clock) Answered(sent, got, date time.Time) {
	if c == nil || date.Before(earliest) || !date.Before(latest) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	took := wireguard.Elapsed(got, sent)
	if took < 0 {
		return
	}
	lo, hi := date, date.Add(time.Second+took)

	old := c.at.Load()
	kept, off := got.Round(0), hi.Sub(lo)
	if old != nil {
		if old.sys.After(got) {
			return // an answer that came later was here first
		}
		kept = old.later(got)
	}
	mesh := within(kept, lo, hi)
	step := mesh.Sub(kept)
	if old != nil && step == 0 {
		off = min(off, old.off+wireguard.Elapsed(got, old.sys)/driftPart)
	}
	if old != nil && step.Abs() > MaxStep && !c.believed(got, mesh, lo, hi, step) {
		return
	}
	c.claim = nil
	// The moment is taken anew: the sleep log is up to date now, and a
	// sleep before the answer isn't counted again after it.
	sys := c.now()
	c.at.Store(&reading{sys: sys, mesh: mesh.Add(wireguard.Elapsed(sys, got)), off: off})
	if old == nil && step.Abs() > worthSaying {
		c.log.Warn("this node's clock is wrong by the master's; key exchanges and hole punching go by the master's, but SSH and TLS go by this node's: turn on time synchronization", "clock", ahead(-step))
	}
}

// believed reports whether a step longer than MaxStep, to the time mesh, is
// taken: the master's answer puts the time at the moment got between lo and
// hi. c.mu is held.
func (c *Clock) believed(got, mesh, lo, hi time.Time, step time.Duration) bool {
	if sys := got.Round(0); within(sys, lo, hi).Sub(sys).Abs() <= MaxStep {
		// Two clocks against the one kept here, which stood still while the
		// machine did (a virtual machine that was paused, say).
		c.log.Info("the time moved by more than two minutes; this node's clock and the master's agree on it", "by", step.Round(time.Second))
		return true
	}
	if c.claim != nil {
		if was := c.claim.later(got); within(was, lo, hi).Sub(was).Abs() <= MaxStep {
			if wireguard.Elapsed(got, c.claim.sys) < stepAfter {
				return false
			}
			c.log.Warn("the master's clock moved by more than two minutes and stayed there; going by it now", "by", step.Round(time.Second))
			return true
		}
	}
	c.claim = &reading{sys: got, mesh: mesh}
	if c.logged.IsZero() || wireguard.Elapsed(got, c.logged) >= logEvery {
		c.logged = got
		c.log.Warn("the master's clock moved by more than two minutes; not going by it unless it stays there", "by", step.Round(time.Second), "wait", stepAfter)
	}
	return false
}

// Nanos is t in nanoseconds since 1970, or the nearest there is: 0 for a time
// before, math.MaxInt64 for one past 2262, where time.Time.UnixNano gives
// any number at all.
func Nanos(t time.Time) uint64 {
	switch s := t.Unix(); {
	case s < 0:
		return 0
	case s >= math.MaxInt64/int64(time.Second):
		return math.MaxInt64
	}
	return uint64(t.UnixNano())
}

// Millis is Nanos in milliseconds.
func Millis(t time.Time) uint64 { return Nanos(t) / uint64(time.Millisecond) }

// Next is the time value to send to a receiver that takes only later ones
// than it took before: now, or the one after last, the value sent before, if
// the clock was set back since. Only if last is more than window ahead of now
// is it left behind: then the clock had been far off, and receivers keep what
// they took from the future apart, or didn't take it. There is none after the
// last value a uint64 holds: that one is sent again, and refused.
func Next(now, last, window uint64) uint64 {
	if now > last || last-now > window {
		return now
	}
	return last + min(1, math.MaxUint64-last)
}

// Near reports whether two time values are at most window apart, whatever
// they are.
func Near(a, b, window uint64) bool { return max(a, b)-min(a, b) <= window }

// within is t, or the nearer end of lo to hi if t is outside.
func within(t, lo, hi time.Time) time.Time {
	switch {
	case t.Before(lo):
		return lo
	case t.After(hi):
		return hi
	}
	return t
}

func ahead(d time.Duration) string {
	if d < 0 {
		return (-d).Round(time.Second).String() + " behind"
	}
	return d.Round(time.Second).String() + " ahead"
}
