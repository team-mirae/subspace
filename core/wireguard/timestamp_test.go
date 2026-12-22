// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"encoding/binary"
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
	ck = kdf1(ck[:], epub)
	mixHash(&h, epub)
	es, err := dh(c.b.static, epub)
	if err != nil {
		t.Fatal(err)
	}
	ck, _ = kdf2(ck[:], es[:])
	mixHash(&h, msg[initStatic:initTimestamp])
	_, key := kdf2(ck[:], c.pb.ss[:])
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
