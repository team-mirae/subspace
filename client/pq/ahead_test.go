// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/meshtime"
	"github.com/team-mirae/subspace/core/ahead"
	"github.com/team-mirae/subspace/core/keyx"
)

// An Init dated ahead of the clock counts by itself: it is not taken twice,
// before its time or after, and those dated now are taken all along.
func TestInitsDatedAheadCountApart(t *testing.T) {
	d := newDated(t)
	if !d.take(d.ns()) {
		t.Fatal("the first Init was refused")
	}
	var early []uint64
	for _, by := range []time.Duration{ahead.Well + 3*time.Second, 40 * time.Second, 119 * time.Second, 10 * time.Minute} {
		ts := d.ns() + uint64(by)
		if !d.take(ts) {
			t.Fatalf("an Init dated %v ahead was refused", by)
		}
		early = append(early, ts)
	}
	for el := time.Duration(0); el < 15*time.Minute; el += 10 * time.Second {
		if !d.take(d.ns()) {
			t.Fatalf("%v later an Init dated now was refused", el)
		}
		for _, ts := range early {
			if d.take(ts) {
				t.Fatalf("%v later an Init dated ahead was taken again", el)
			}
		}
	}
	// A little ahead is about now, and what comes next is later.
	ts := d.ns() + uint64(ahead.Well)
	if !d.take(ts) || d.take(ts-1) || !d.take(ts+1) {
		t.Fatal("Inits dated about now are not in order")
	}
}

// An Init that was taken and could not be answered leaves nothing behind,
// whatever its time.
func TestUnansweredInitDatedAhead(t *testing.T) {
	for _, by := range []time.Duration{0, time.Minute, time.Hour} {
		d := newDated(t)
		if !d.take(d.ns()) {
			t.Fatal("the first Init was refused")
		}
		d.now = d.now.Add(2 * time.Second)
		d.i.SetDate(func() time.Time { return d.now.Add(by) })
		init := sealedInit(t, d.i, d.sr)
		for range 2 {
			o, ok := d.r.openInit(init, d.from, false, nil)
			if !ok || o.dup {
				t.Fatalf("%v ahead: taken %v, as a copy %v", by, ok, o.dup)
			}
			d.r.unopen(o)
		}
	}
}

// v0521 is the rule for the times of Inits as v0.5.21 has it (openInit): what
// the receivers that are not updated go by.
type v0521 struct {
	last, wrong int64
}

func (v *v0521) take(t, date int64) bool {
	d := time.Duration(date - t)
	skewed := d > maxInitSkew || d < -maxInitSkew
	floor := v.last
	switch {
	case floor == 0:
		if d > firstContactSkew || d < -firstContactSkew {
			return false
		}
	case time.Duration(floor-date) > takenWindow && t <= floor && !skewed:
		v.wrong, floor = max(v.wrong, floor), 0
	}
	if t <= floor || (skewed && t <= v.wrong) {
		return false
	}
	v.last = t
	return true
}

// Whatever the clocks do, a receiver takes the Inits that one with the rule of
// v0.5.21 takes from the same sender, but for one that is no later than
// another it took and that is not far ahead (the rule before may have
// forgotten that one). How a node dates its Inits is as it was, so this is
// also what a sender that is not updated meets.
func TestInitsTakenAsBefore(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	more := 0
	for run := range 25 {
		d := newDated(t)
		var old v0521
		var mesh, own time.Duration // the shared clock's error, and the sender's from it
		d.r.SetDate(func() time.Time { return d.now.Add(mesh) })
		sent, said := uint64(0), ""
		var taken []uint64
		for range 80 {
			switch r.IntN(12) {
			case 0:
				mesh = time.Duration(r.IntN(121)-60) * time.Minute
				said += fmt.Sprintf(" mesh %v", mesh)
			case 1:
				mesh = 0
				said += " mesh right"
			case 2:
				own = time.Duration(r.IntN(241)-120) * time.Second
				said += fmt.Sprintf(" sender %v", own)
			case 3:
				own = 0
				said += " sender right"
			case 4:
				sent = 0 // it starts again
				said += " sender starts"
			case 5:
				d.now = d.now.Add(time.Duration(r.IntN(3600)) * time.Second)
				said += " wait"
			case 6:
				d.forget()
				old, taken = v0521{}, nil
				said += " receiver starts"
			}
			d.now = d.now.Add(time.Duration(r.IntN(30_000)) * time.Millisecond)
			// (initTime. take lets two seconds pass.)
			sent = meshtime.Next(uint64(d.now.Add(mesh+own).UnixNano()), sent, uint64(sentWindow))
			date := d.now.Add(2*time.Second + mesh).UnixNano()
			was := old.take(int64(sent), date)
			is := d.take(sent)
			if is {
				taken = append(taken, sent)
			}
			if was && !is && !slices.ContainsFunc(taken, func(ts uint64) bool { return ts >= sent && int64(ts)-date <= int64(takenWindow) }) {
				t.Fatalf("run %d: refused an Init dated %v from now, which v0.5.21 takes:%s", run, time.Unix(0, int64(sent)).Sub(d.now.Add(mesh)), said)
			}
			if is && !was {
				more++
			}
		}
	}
	if more == 0 {
		t.Error("the rules never differed: this compares nothing")
	}
}

// mixed is a pair in which an end can have the rule of v0.5.21, and the time
// each end goes by is the test's to set.
type mixed struct {
	*attacked
	off      [2]time.Duration
	old      [2]*v0521
	passed   [2]int64 // the Init let through last, of which copies follow
	recorded []inFlight
	record   bool
}

func newMixed(t *testing.T, oldLo, oldHi bool) *mixed {
	needSleepClock(t)
	m := &mixed{attacked: &attacked{net2: netOfForm(t, true, true)}}
	for i, is := range []bool{oldLo, oldHi} {
		if is {
			m.old[i] = &v0521{}
		}
		m.dates(i)
	}
	return m
}

func (m *mixed) dates(i int) {
	n := m.nodes()[i]
	n.m.SetDate(func() time.Time { return n.now().Add(m.off[i]) })
}

func (m *mixed) starts(i int) {
	m.restart(i)
	m.dates(i)
	if m.passed[i] = 0; m.old[i] != nil {
		m.old[i] = &v0521{}
	}
}

// refuses reports whether f begins an Init that its receiver, one with the
// old rule, refuses.
func (m *mixed) refuses(f inFlight) bool {
	if m.old[f.to] == nil || frameType(f.frame) != TypeInitAuth {
		return false
	}
	ts := int64(binary.BigEndian.Uint64(inTheClear(f.frame)[frameHeader+1:]))
	if ts == m.passed[f.to] {
		return false
	}
	if !m.old[f.to].take(ts, int64(meshtime.Nanos(m.nodes()[f.to].now().Add(m.off[f.to])))) {
		return true
	}
	m.passed[f.to] = ts
	return false
}

// sec lets a second pass, and delivers what is sent and again besides it. It
// returns the age of the older end's PSK, a day if an end has failed closed or
// the two disagree.
func (m *mixed) sec(again ...inFlight) time.Duration {
	m.tick()
	m.collect()
	m.queue = append(append([]inFlight(nil), again...), m.queue...)
	for i := 0; len(m.queue) > 0; i++ {
		if i > 5000 {
			m.t.Fatal("messages still in flight")
		}
		f := m.queue[0]
		m.queue = m.queue[1:]
		if m.record && i >= len(again) {
			m.recorded = append(m.recorded, f)
		}
		if !m.refuses(f) {
			m.deliver(f, netip.AddrPort{})
		}
	}
	m.advance(999 * time.Millisecond) // (no two Inits with the same time)
	if !m.agreed() {
		return 24 * time.Hour
	}
	x := m.nodes()
	return max(x[0].now().Sub(x[0].m.Established(x[1].st.WG)), x[1].now().Sub(x[1].m.Established(x[0].st.WG)))
}

// Pairs of a node with this rule and one with that of v0.5.21, on either
// side, get their PSKs as two of the latter do, or sooner, while the clocks
// they go by are set and either starts again.
func TestPairsWithTheRuleBefore(t *testing.T) {
	steps := []struct {
		what string
		do   func(m *mixed)
	}{
		{"they start", func(m *mixed) {}},
		{"the shared clock is ahead", func(m *mixed) { m.off = [2]time.Duration{30 * time.Minute, 30 * time.Minute} }},
		{"it is put right", func(m *mixed) { m.off = [2]time.Duration{} }},
		{"the lower end goes by its own clock, ahead", func(m *mixed) { m.off[0] = 100 * time.Second }},
		{"and by the shared one again", func(m *mixed) { m.off[0] = 0 }},
		{"the higher end goes by its own clock, ahead", func(m *mixed) { m.off[1] = 100 * time.Second }},
		{"starts again with that", func(m *mixed) { m.starts(1) }},
		{"and goes by the shared one again", func(m *mixed) { m.off[1] = 0 }},
		{"the shared clock is ahead for one end first", func(m *mixed) { m.off[1] = 40 * time.Minute }},
		{"then for both", func(m *mixed) { m.off[0] = 40 * time.Minute }},
		{"the lower end starts again", func(m *mixed) { m.starts(0) }},
		{"it is put right for one end first", func(m *mixed) { m.off[0] = 0 }},
		{"then for both, and that one starts again", func(m *mixed) { m.off[1] = 0; m.starts(1) }},
		{"the shared clock is behind", func(m *mixed) { m.off = [2]time.Duration{-30 * time.Minute, -30 * time.Minute} }},
		{"it is put right again", func(m *mixed) { m.off = [2]time.Duration{} }},
	}
	// apart is for how many seconds after each step the ends had no PSK in
	// common, or one older than a rotation and its retry.
	apart := func(oldLo, oldHi bool) (n []int) {
		m := newMixed(t, oldLo, oldHi)
		for _, s := range steps {
			s.do(m)
			bad := 0
			for range 330 {
				if m.sec() > Rotate+RetryEvery+pendingTTL {
					bad++
				}
			}
			n = append(n, bad)
		}
		for i, is := range []bool{oldLo, oldHi} {
			if is && m.passed[i] == 0 {
				t.Fatal("the rule before was asked nothing")
			}
		}
		return n
	}
	before := apart(true, true)
	for _, c := range [][2]bool{{true, false}, {false, true}, {false, false}} {
		for i, n := range apart(c[0], c[1]) {
			if n > before[i] {
				t.Errorf("(rule of v0.5.21 at the lower end: %v, at the higher: %v) %s: without a new PSK for %d s, two of v0.5.21 for %d s", c[0], c[1], steps[i].what, n, before[i])
			}
		}
	}
}

// The shared clock was ahead for ten minutes, and is right again. What the
// two sent each other then arrives once more, when its time is near: they go
// on replacing their PSK all the same.
func TestPairWhenWhatItSentAheadArrivesAgain(t *testing.T) {
	const by = 30 * time.Minute
	for _, before := range []time.Duration{115 * time.Second, time.Minute, 9 * time.Second, time.Second} {
		m := newMixed(t, false, false)
		el := time.Duration(0)
		var at []time.Duration
		sec := func(again ...inFlight) time.Duration {
			age := m.sec(again...)
			for len(at) < len(m.recorded) {
				at = append(at, el)
			}
			el += 999 * time.Millisecond
			return age
		}
		for range 60 {
			sec()
		}
		m.off, m.record = [2]time.Duration{by, by}, true
		for i := range 600 {
			if i%45 == 20 {
				m.hi.m.Renew(m.lo.st.WG) // Inits of both ends
			}
			sec()
		}
		m.off, m.record = [2]time.Duration{}, false
		end := at[len(at)-1] + by + time.Minute
		for oldest, next := time.Duration(0), 0; el < end; {
			var again []inFlight
			for ; next < len(at) && at[next]+by-before <= el; next++ {
				again = append(again, m.recorded[next])
			}
			if age := sec(again...); next > 0 {
				oldest = max(oldest, age)
			}
			if oldest > keyx.MaxAge/2 {
				t.Fatalf("delivered %v before their time: a PSK is %v old", before, oldest)
			}
		}
	}
}
