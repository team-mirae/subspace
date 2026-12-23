// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"encoding/binary"
	"errors"
	"math"
	"math/rand/v2"
	"testing"
	"time"
)

// clocks is a pair whose two ends have a clock each, which the test sets.
type clocks struct {
	*pair
	atA, atB time.Time
}

func newClocks(t *testing.T) *clocks {
	c := &clocks{pair: newPair(t)}
	c.atA, c.atB = c.now, c.now
	c.a.Now = func() time.Time { return c.atA }
	c.b.Now = func() time.Time { return c.atB }
	return c
}

// pass lets d go by on both clocks.
func (c *clocks) pass(d time.Duration) { c.atA, c.atB = c.atA.Add(d), c.atB.Add(d) }

// initiation has a make an initiation, and returns it and its timestamp.
func (c *clocks) initiation(t *testing.T) ([]byte, [tai64nSize]byte) {
	t.Helper()
	msg, err := c.pa.CreateInitiation(1)
	if err != nil {
		t.Fatal(err)
	}
	// What the responder reads (whitepaper §5.4.2), up to the timestamp.
	ck, h := initialChainKey, c.b.responderHash
	epub := msg[initEphemeral:initStatic]
	kdf(ck[:], epub, &ck)
	mixHash(&h, epub)
	es, err := dh(c.b.static, epub)
	if err != nil {
		t.Fatal(err)
	}
	kdf(ck[:], es[:], &ck)
	mixHash(&h, msg[initStatic:initTimestamp])
	var key [32]byte
	kdf(ck[:], c.pb.ss[:], &ck, &key)
	var ts [tai64nSize]byte
	if err := aeadOpen(ts[:], &key, msg[initTimestamp:initMAC1], h[:]); err != nil {
		t.Fatal(err)
	}
	return msg, ts
}

// A responder takes an initiation only if its timestamp is later than any
// it has seen from that peer. A node whose clock was ahead for a while (an
// unauthenticated time server is enough) and is right again still sends
// timestamps later than the last one it sent, so that no peer, whatever
// software it runs, takes its initiations for replays.
func TestInitiationTimestampsNeverGoBack(t *testing.T) {
	c := newClocks(t)
	_, last := c.initiation(t)
	if last != tai64n(c.atA) {
		t.Fatalf("timestamp %x, want the clock's %x", last, tai64n(c.atA))
	}
	next := func(what string) {
		t.Helper()
		_, ts := c.initiation(t)
		if !tai64nAfter(ts, last) {
			t.Fatalf("%s: timestamp %x does not come after %x", what, ts, last)
		}
		if ns := binary.BigEndian.Uint32(ts[8:]); ns >= 1e9 || ns&0xffffff != 0 {
			t.Fatalf("%s: %d is not a number of nanoseconds rounded to 2^24", what, ns)
		}
		last = ts
	}
	right := c.atA
	c.atA = right.AddDate(10, 0, 0)
	next("with the clock ten years ahead")
	c.atA = right.Add(time.Minute)
	for range 200 { // past the end of a second, too
		next("after the clock was put right")
		c.atA = c.atA.Add(HandshakeInitiationRate)
	}
	next("again at the same moment")
	next("again at the same moment")

	// Once the clock has got past them, the timestamps are its own.
	c.atA = right.AddDate(11, 0, 0)
	if _, ts := c.initiation(t); ts != tai64n(c.atA) {
		t.Fatalf("timestamp %x, want the clock's %x", ts, tai64n(c.atA))
	}
}

// arrive has b look at an initiation a made.
func (c *clocks) arrive(msg []byte) error {
	_, err := c.b.ConsumeInitiation(msg, c.lookupB)
	return err
}

// taken has a make an initiation that b must take, and returns it.
func (c *clocks) taken(t *testing.T, what string) []byte {
	t.Helper()
	msg, _ := c.initiation(t)
	if err := c.arrive(msg); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	c.pass(time.Second)
	return msg
}

// refused has b look at messages it must take for replays.
func (c *clocks) refused(t *testing.T, what string, msgs ...[]byte) {
	t.Helper()
	for i, m := range msgs {
		if err := c.arrive(m); !errors.Is(err, ErrReplayedHS) {
			t.Fatalf("%s: message %d: %v, want %v", what, i, err, ErrReplayedHS)
		}
	}
}

// restart is a node's process starting again: it remembers nothing of the
// peer.
func (c *clocks) restartA() { c.pa = c.a.NewPeer(c.b.Public()) }
func (c *clocks) restartB() { c.pb = c.b.NewPeer(c.a.Public()) }

// The initiator's clock was ahead, its peer took initiations with
// timestamps from the future, and the clock was put right. An initiator
// that has started again since, or runs software that takes the clock's
// word, sends the right time from then on, and is heard. Nothing that was
// taken once is taken again, whichever of the two times it carries.
func TestInitiationsAreTakenAfterThePeersClockIsPutRight(t *testing.T) {
	c := newClocks(t)
	var before, ahead, after [][]byte
	for range 3 {
		before = append(before, c.taken(t, "before"))
	}
	withheld, _ := c.initiation(t) // made, and not delivered yet
	c.pass(time.Second)

	const wrong = 10 * 365 * 24 * time.Hour
	c.atA = c.atA.Add(wrong)
	for range 3 {
		ahead = append(ahead, c.taken(t, "with the clock ahead"))
		c.refused(t, "with the clock ahead", append(before, ahead...)...)
	}
	c.atA = c.atB
	c.restartA()
	for range 3 {
		after = append(after, c.taken(t, "after the clock was put right"))
		c.refused(t, "after the clock was put right", append(append(before, ahead...), after...)...)
	}
	c.refused(t, "an older one that never arrived", withheld)

	// It happens again, with another wrong time.
	c.atA = c.atA.Add(wrong / 2)
	c.restartA()
	msg, _ := c.initiation(t)
	c.refused(t, "a time before the wrong ones seen", msg)
	c.atA = c.atB.Add(2 * wrong)
	ahead = append(ahead, c.taken(t, "ahead again"))
	c.atA = c.atB
	c.restartA()
	after = append(after, c.taken(t, "put right again"))
	c.refused(t, "put right again", append(append(before, ahead...), after...)...)

	// Time gets to the first of the wrong timestamps: still nothing is taken
	// twice, and past the last of them everything is as it always was.
	c.atA, c.atB = c.now.Add(wrong+time.Minute), c.now.Add(wrong+time.Minute)
	c.refused(t, "in the time of the wrong timestamps", append(append(before, ahead...), after...)...)
	c.atA, c.atB = c.now.Add(3*wrong), c.now.Add(3*wrong)
	c.refused(t, "past the wrong timestamps", append(append(before, ahead...), after...)...)
	last := c.taken(t, "past the wrong timestamps")
	c.refused(t, "past the wrong timestamps", append(append(append(before, ahead...), after...), last)...)
}

// The same when the responder hears from the peer for the first time while
// that peer's clock is ahead: what the peer sent before then stays refused.
func TestFirstInitiationFromAClockThatIsAhead(t *testing.T) {
	c := newClocks(t)
	old := c.taken(t, "before")
	c.restartB()
	right := c.atA
	c.atA = right.AddDate(1, 0, 0)
	wrong := c.taken(t, "with the clock ahead")
	c.atA = c.atB
	c.restartA()
	c.refused(t, "after the clock was put right", old, wrong)
	now := c.taken(t, "after the clock was put right")
	c.refused(t, "after the clock was put right", old, wrong, now)
}

// It is the responder's clock that is wrong: every timestamp is far ahead
// of it. The rule is the usual one then, and stays it when that clock is
// put right.
func TestInitiationsWhileTheRespondersClockIsBehind(t *testing.T) {
	c := newClocks(t)
	old := c.taken(t, "before")
	c.restartB()
	right := c.atB
	c.atB = time.Unix(0, 0)
	first := c.taken(t, "with the responder's clock behind")
	missed, _ := c.initiation(t)
	c.pass(time.Second)
	second := c.taken(t, "with the responder's clock behind")
	c.refused(t, "with the responder's clock behind", old, first, missed, second)
	c.atB = right.Add(time.Minute)
	c.refused(t, "after it was put right", old, first, missed, second)
	third := c.taken(t, "after it was put right")
	c.refused(t, "after it was put right", old, first, missed, second, third)

	// Set back while it knows the peer, too. (The pace of initiations is
	// kept by the monotonic clock, which the times here have no reading of.)
	c.atB = time.Unix(0, 0)
	c.pb.lastInitiation = time.Time{}
	c.refused(t, "after it was set back", old, first, missed, second, third)
	fourth := c.taken(t, "after it was set back")
	c.atB = c.atA
	c.refused(t, "after it was put right again", old, first, missed, second, third, fourth)
	c.taken(t, "after it was put right again")
}

// Whatever the two clocks do: no timestamp is taken twice, unless the
// receiver's clock was set far back from it in between, and one later than
// all that were taken is always taken.
func TestNoTimestampIsTakenTwice(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	at := func(minute int) time.Time {
		return time.Unix(1_800_000_000, 0).Add(time.Duration(minute) * time.Minute)
	}
	for range 5000 {
		var p Peer
		taken := map[int]bool{}
		latest := -1
		for range 40 {
			clock, stamp := r.IntN(30), r.IntN(30)
			if tai64nAfter(p.latestTimestamp, tai64n(at(clock).Add(maxClockAhead+clockSetBack))) {
				// The clock was set back from the latest: of what lies
				// between, only the latest is still known, if it was one
				// that was taken.
				for old := range taken {
					ts := tai64n(at(old))
					if old > clock+2 && (tai64nAfter(p.latestTimestamp, ts) || ts == p.latestTimestamp && ts == p.standIn) {
						delete(taken, old)
					}
				}
			}
			ts := tai64n(at(stamp))
			ok := p.freshTimestamp(ts, at(clock))
			if ok && taken[stamp] {
				t.Fatalf("minute %d was taken twice, the second time at %d (taken: %v)", stamp, clock, taken)
			}
			if !ok && stamp > latest {
				t.Fatalf("minute %d was refused at %d (taken: %v)", stamp, clock, taken)
			}
			if ok {
				p.noteTimestamp(ts, at(clock))
				taken[stamp] = true
				latest = max(latest, stamp)
			}
		}
	}
}

// The clock both ends go by was ahead, and is put right. A peer that starts
// again then, and knows nothing of what it sent, is heard two minutes after
// its first try, and never kept waiting longer, also when the clock gets to
// where it was before.
// What it sent in the meantime is not taken again, nor the last from while
// the clock was ahead.
func TestInitiationsAfterTheSharedClockIsPutRight(t *testing.T) {
	c := newClocks(t)
	off := time.Hour
	c.a.Date = func() time.Time { return c.atB.Add(off) }
	c.b.Date = c.a.Date
	right := c.taken(t, "ahead")
	last := c.taken(t, "ahead")
	off = 0
	c.restartA()
	c.pass(time.Second)
	msg, _ := c.initiation(t)
	c.refused(t, "just put right", msg, right, last)
	silent := 0
	for i := range 70 * 12 { // a try every five seconds, for seventy minutes
		c.pass(5 * time.Second)
		msg, _ := c.initiation(t)
		if err := c.arrive(msg); err != nil {
			if silent++; silent > 25 {
				t.Fatalf("not heard for two minutes, %d s after both were right", 5*i)
			}
			continue
		}
		silent = 0
		c.refused(t, "put right", last, msg)
	}
	c.refused(t, "past the time that was wrong", right, last)
	// Put right by a little, nothing is forgotten at all.
	c = newClocks(t)
	ahead := maxClockAhead - time.Second
	c.a.Date = func() time.Time { return c.atB.Add(ahead) }
	first, second := c.taken(t, "almost two minutes ahead"), c.taken(t, "almost two minutes ahead")
	c.b.Date = func() time.Time { return c.atB.Add(-5 * time.Second) }
	c.refused(t, "the receiver's clock put right by seconds", first, second)
	if c.pb.aheadLast != [tai64nSize]byte{} {
		t.Fatal("seconds count as a clock that was wrong")
	}
	c.taken(t, "the receiver's clock put right by seconds")
}

// The same when it is put right in two moves, seconds apart, the second one
// larger than what counts as a correction.
func TestInitiationsAfterTheSharedClockIsPutRightInTwoMoves(t *testing.T) {
	for _, rest := range []time.Duration{5 * time.Second, 18 * time.Second, 5 * time.Minute} {
		c := newClocks(t)
		off := time.Hour
		c.a.Date = func() time.Time { return c.atB.Add(off) }
		c.b.Date = c.a.Date
		last := c.taken(t, "ahead")
		off = rest
		c.restartA()
		msg, _ := c.initiation(t)
		c.refused(t, "just put right", msg, last)
		off = 0
		c.restartA()
		silent := 0
		for i := range 80 * 12 { // a try every five seconds, for eighty minutes
			c.pass(5 * time.Second)
			msg, _ := c.initiation(t)
			if c.arrive(msg) == nil {
				silent = 0
				c.refused(t, "put right", last, msg)
			} else if silent++; silent > 27 {
				t.Fatalf("%v and the rest: not heard for more than two minutes, %d s after both were right", rest, 5*i)
			}
		}
	}
}

// The clock initiations are dated by is not the one ages are counted on:
// each end's system clock may be anywhere.
func TestInitiationsGoByTheSharedClock(t *testing.T) {
	c := newClocks(t)
	mesh := c.now
	c.a.Date = func() time.Time { return mesh }
	c.b.Date = c.a.Date
	for _, off := range []time.Duration{30 * 24 * time.Hour, -30 * 24 * time.Hour} {
		c.atA, c.atB = mesh.Add(-off), mesh.Add(off)
		c.restartB()
		_, ts := c.initiation(t)
		if ts != tai64n(mesh) {
			t.Fatalf("dated %x, want %x", ts, tai64n(mesh))
		}
		mesh = mesh.Add(time.Second)
		c.taken(t, "with both systems' clocks a month off")
		if c.pb.aheadLast != [tai64nSize]byte{} {
			t.Fatal("the initiation was held against the system's clock")
		}
		mesh = mesh.Add(time.Second)
	}
}

// A timestamp never wraps around: a clock beyond what TAI64 has labels for
// gives the first or the last, and after the last one a node sends no more
// initiations rather than one with an old time.
func TestTimestampsDoNotWrap(t *testing.T) {
	first, last := [tai64nSize]byte{}, [tai64nSize]byte{}
	binary.BigEndian.PutUint64(last[:], tai64Max)
	for _, x := range []struct {
		sec  int64
		want [tai64nSize]byte
	}{{math.MinInt64, first}, {-1 << 62, [tai64nSize]byte{7: 10}}, {-1<<62 - 10, first}, {-1<<62 - 11, first},
		{1<<62 - 11, last}, {1<<62 - 10, last}, {math.MaxInt64, last}} {
		if got := tai64n(time.Unix(x.sec, 0)); got != x.want {
			t.Errorf("second %d: %x, want %x", x.sec, got, x.want)
		}
	}
	prev := tai64n(time.Unix(-1<<62-20, 0))
	for _, sec := range []int64{-1 << 62, -1, 0, 1, 1 << 31, 1 << 32, 1 << 33, 1 << 40, 1<<62 - 11} {
		ts := tai64n(time.Unix(sec, 0))
		if !tai64nAfter(ts, prev) {
			t.Fatalf("second %d: %x does not come after %x", sec, ts, prev)
		}
		prev = ts
	}

	// The last second's timestamps, and then no more.
	n := 0
	for ts, ok := last, true; ok; n++ {
		var next [tai64nSize]byte
		if next, ok = tai64nNext(ts); ok && !tai64nAfter(next, ts) {
			t.Fatalf("%x is followed by %x", ts, next)
		}
		ts = next
	}
	if want := 1_000_000_000/tai64nStep + 1; n != want {
		t.Fatalf("%d timestamps in the last second, want %d", n, want)
	}
	if _, ok := tai64nNext([tai64nSize]byte{0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}); ok {
		t.Fatal("nanoseconds past the second's end wrapped around")
	}
	c := newClocks(t)
	c.pa.sentTimestamp = last
	binary.BigEndian.PutUint32(c.pa.sentTimestamp[8:], 1_000_000_000/tai64nStep*tai64nStep)
	before := c.pa.sentTimestamp
	if _, err := c.pa.CreateInitiation(1); !errors.Is(err, ErrNoTimestamp) {
		t.Fatalf("an initiation after the last timestamp: %v", err)
	}
	if c.pa.sentTimestamp != before {
		t.Fatal("the last timestamp sent was forgotten")
	}
}

// Whatever a peer writes into a timestamp (it is the peer's to write: only
// it can seal one), none is taken twice, and the peer is heard again once
// its times are right.
func TestHostileTimestamps(t *testing.T) {
	c := newClocks(t)
	p, now := c.pb, c.atB
	take := func(ts [tai64nSize]byte) bool {
		if !p.freshTimestamp(ts, now) {
			return false
		}
		p.noteTimestamp(ts, now)
		return true
	}
	var all [tai64nSize]byte
	for i := range all {
		all[i] = 0xff
	}
	badNs := tai64n(now.Add(time.Hour))
	for i := 8; i < tai64nSize; i++ {
		badNs[i] = 0xff // 4294967295 nanoseconds
	}
	reserved := [tai64nSize]byte{0x80}
	taken := [][tai64nSize]byte{}
	for _, ts := range [][tai64nSize]byte{tai64n(now), badNs, reserved, all} {
		if !take(ts) {
			t.Fatalf("%x, later than every one before, was refused", ts)
		}
		taken = append(taken, ts)
		now = now.Add(time.Second)
		for _, old := range append(taken, [tai64nSize]byte{}) {
			if take(old) {
				t.Fatalf("%x was taken again", old)
			}
		}
		if ts != tai64n(now) && !take(tai64n(now)) {
			t.Fatalf("the right time was refused after %x", ts)
		}
		taken = append(taken, tai64n(now))
		now = now.Add(time.Second)
	}
}
