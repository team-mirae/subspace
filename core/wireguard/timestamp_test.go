// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"encoding/binary"
	"errors"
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

// Whatever the two clocks do: no timestamp is taken twice, and one later
// than all that were taken is always taken.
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
