// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// The clock is set back by an hour. The buckets go on from the time it is
// now: a busy session passes its rate, not one last burst and then nothing
// until the clock has caught up.
func TestSessionAfterClockSetBack(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)
	from := addrOf(a.udp)
	h.clk.Add(-time.Hour)
	for range sessionBurst + 1 {
		h.r.handleUDP(a.keepalive(), from, nil)
	}
	before := h.egress()
	h.r.handleUDP(a.data(b.key, relayproto.ChannelWG, []byte("held")), from, nil)
	if h.egress() != before {
		t.Fatal("a frame passed beyond the session's burst")
	}
	h.clk.Add(time.Second)
	h.r.handleUDP(a.data(b.key, relayproto.ChannelWG, []byte("passes")), from, nil)
	if h.egress() == before {
		t.Fatal("a second after its burst was used up the session's frames are still dropped")
	}
}

func TestBucketsAfterClockSetBack(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.1")
	spend := func(l *srcLimiter, now time.Time) (n int) {
		for l.allow(src, now, 1) {
			n++
		}
		return n
	}
	l := newSrcLimiter(10, 20, 16)
	if n := spend(l, t0); n != 20 {
		t.Fatalf("a full bucket had %d tokens, want 20", n)
	}
	back := t0.Add(-time.Hour)
	if n := spend(l, back); n != 0 {
		t.Fatalf("setting the clock back gave %d tokens", n)
	}
	if n := spend(l, back.Add(time.Second)); n != 10 {
		t.Fatalf("a second after the clock was set back there are %d tokens, want 10", n)
	}

	// Two readers of one clock pass each other: a time a little behind the
	// last one is no clock set back, and earns nothing.
	now := back.Add(2 * time.Second)
	spend(l, now)
	for range 1000 {
		if spend(l, now.Add(-time.Millisecond)) != 0 || spend(l, now) != 0 {
			t.Fatal("times out of order refilled the bucket")
		}
	}
}
