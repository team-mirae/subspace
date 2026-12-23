// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/ahead"
)

// An initiation dated ahead of the clock counts by itself: it is not taken
// twice, before its time or after, and those dated now are taken all along,
// from a peer that has started again and knows nothing of it too.
func TestInitiationsDatedAheadCountApart(t *testing.T) {
	c := newClocks(t)
	c.taken(t, "at first")
	var early [][]byte
	for _, by := range []time.Duration{ahead.Well + time.Second, 40 * time.Second, maxClockAhead - time.Second, 10 * time.Minute} {
		c.atA = c.atB.Add(by)
		early = append(early, c.taken(t, fmt.Sprintf("dated %v ahead", by)))
	}
	c.atA = c.atB
	c.restartA()
	for el := time.Duration(0); el < 15*time.Minute; el += 10 * time.Second {
		now := c.taken(t, fmt.Sprintf("dated now, %v later", el))
		c.refused(t, fmt.Sprintf("%v later", el), append(early, now)...)
		c.pass(9 * time.Second)
	}
}

// The clock both ends go by was an hour ahead for ten minutes. What one sent
// the other then arrives once more when its time is near, while the sender,
// which has started again, begins handshakes: it is heard all the same.
func TestInitiationsWhenThoseSentAheadArriveAgain(t *testing.T) {
	for _, before := range []time.Duration{115 * time.Second, time.Minute, 9 * time.Second, 0} {
		c := newClocks(t)
		const by = time.Hour
		off := time.Duration(by)
		c.a.Date = func() time.Time { return c.atB.Add(off) }
		c.b.Date = c.a.Date
		var msgs [][]byte
		var dated []time.Time
		for range 24 {
			dated = append(dated, c.a.Date())
			msgs = append(msgs, c.taken(t, "with the clock ahead"))
			c.pass(24 * time.Second)
		}
		off = 0
		c.restartA()
		c.pass(100 * time.Millisecond) // (no two with the same time)
		start, silent, again := c.atB, 0, 0
		for c.atB.Sub(start) < by+time.Minute {
			for len(dated) > 0 && !c.atB.Before(dated[0].Add(-before)) {
				if c.arrive(msgs[0]) == nil {
					again++
				}
				msgs, dated = msgs[1:], dated[1:]
				c.pass(HandshakeInitiationRate)
			}
			msg, _ := c.initiation(t)
			if c.arrive(msg) == nil {
				silent = 0
			} else if silent++; silent > 3 && c.atB.Sub(start) > maxClockAhead+5*time.Second {
				t.Fatalf("delivered %v before their time: the peer, which tries every 5 s, was refused %d times in a row", before, silent)
			}
			c.pass(5 * time.Second)
		}
		if again == 0 {
			t.Fatal("none was taken: this shows nothing")
		}
	}
}

// v0521 is the rule for timestamps as v0.5.21 has it: what the receivers that
// are not updated go by.
type v0521 struct {
	latest, first, last, standIn [tai64nSize]byte
}

func (v *v0521) take(ts [tai64nSize]byte, now time.Time) bool {
	none := [tai64nSize]byte{}
	limit := tai64n(now.Add(maxClockAhead))
	if tai64nAfter(v.last, v.latest) && !tai64nAfter(v.last, limit) {
		v.latest, v.first, v.last = v.last, none, none
	}
	if tai64nAfter(v.latest, tai64n(now.Add(maxClockAhead+clockSetBack))) {
		if v.last == none {
			v.first, v.last = v.latest, v.latest
		} else if v.latest != v.standIn {
			v.first = v.latest
		}
		v.latest, v.standIn = limit, limit
	}
	if !tai64nAfter(ts, v.latest) {
		return false
	}
	if !tai64nAfter(ts, limit) {
		if v.last != none && !tai64nAfter(v.first, ts) {
			return false
		}
		v.latest = ts
		return true
	}
	if !tai64nAfter(ts, v.last) {
		return false
	}
	if v.last == none {
		v.first = ts
		if v.latest == none {
			v.latest = tai64n(now)
			v.standIn = v.latest
		}
	}
	v.last = ts
	return true
}

// Whatever the clocks do, a receiver takes the initiations that one with the
// rule of v0.5.21 takes from the same sender, but for one that is no later
// than another it took and that is not far ahead (the rule before may have
// forgotten that one), or comes in the two minutes after the clock was set
// back from one (the rule before may have refused that one). The sender is a node (its timestamps are those of
// CreateInitiation, which are as they were, so this is also what one that is
// not updated meets), or a kernel, which dates by its clock as it is.
func TestInitiationsTakenAsBefore(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	start, more := time.Unix(1_800_000_000, 0), 0
	for run := range 4000 {
		kernel := run%2 == 1
		var p Peer
		var old v0521
		var sent [tai64nSize]byte
		var taken [][tai64nSize]byte
		var mesh, own time.Duration // the shared clock's error, and the sender's from it
		now, said := start, ""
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
				sent = [tai64nSize]byte{}
				said += " sender starts"
			case 5:
				now = now.Add(time.Duration(r.IntN(3600)) * time.Second)
				said += " wait"
			case 6:
				p, old, taken = Peer{}, v0521{}, nil
				said += " receiver starts"
			}
			now = now.Add(time.Duration(100+r.IntN(30_000)) * time.Millisecond)
			ts, at := tai64n(now.Add(mesh+own)), now.Add(mesh)
			if !kernel && !tai64nAfter(ts, sent) {
				ts, _ = tai64nNext(sent)
			}
			sent = ts
			was, is := old.take(ts, at), p.freshTimestamp(ts, at)
			if is {
				p.noteTimestamp(ts, at)
				taken = append(taken, ts)
			}
			far := tai64n(at.Add(maxClockAhead + clockSetBack))
			if was && !is && !p.standIn && !slices.ContainsFunc(taken, func(x [tai64nSize]byte) bool { return !tai64nAfter(ts, x) && !tai64nAfter(x, far) }) {
				t.Fatalf("run %d (kernel sender: %v): refused %x at %x, which v0.5.21 takes:%s", run, kernel, ts, tai64n(at), said)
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
