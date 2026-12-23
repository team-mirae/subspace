// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"encoding/binary"
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
)

// dated is a pair in which r takes the Inits that i sends, whatever time i
// puts on them.
type dated struct {
	*testing.T
	r, i   *Manager
	sr, si *keyx.Static
	from   netip.AddrPort
	now    time.Time // both ends' system clock
}

func newDated(t *testing.T) *dated {
	d := &dated{T: t, from: netip.MustParseAddrPort("192.0.2.9:41821"), now: time.Now()}
	clock := func() time.Time { return d.now }
	d.r, d.sr, _ = manager(t, clock)
	d.i, d.si, _ = manager(t, clock)
	d.r.manual, d.i.manual = true, true
	d.forget()
	return d
}

// forget has r know nothing of i's Inits, as after a start.
func (d *dated) forget() {
	d.r.SetPeers(nil)
	d.r.SetPeers([]Peer{{WG: d.si.WG, SPK: d.si.Public(), Endpoints: []netip.AddrPort{d.from}}})
}

// take has r look at an Init dated ts, a good two seconds after the last.
func (d *dated) take(ts uint64) bool {
	d.Helper()
	d.now = d.now.Add(2 * time.Second)
	init, _, err := d.i.static.Initiate(d.sr.WG, d.sr.Public())
	if err != nil {
		d.Fatal(err)
	}
	d.i.mu.Lock()
	key := d.i.initKey(d.sr.WG)
	d.i.mu.Unlock()
	b := binary.BigEndian.AppendUint64(nil, ts)
	msg := append(append(append([]byte{TypeInitAuth}, b...), initMAC(key, d.si.WG, b, init)...), init...)
	o, ok := d.r.openInit(msg, d.from, false, nil)
	return ok && !o.dup
}

func (d *dated) ns() uint64 { return uint64(d.now.UnixNano()) }

// Whatever time an Init carries (the sender is a peer: nobody else can MAC
// one), it is refused if it is none, never taken twice, and doesn't keep the
// peer out once its times are right.
func TestHostileInitTimes(t *testing.T) {
	impossible := []uint64{1 << 63, 1<<63 + 1, math.MaxUint64, 1<<63 + uint64(time.Now().UnixNano())}
	far := []uint64{0, 1, 1 << 40, 1 << 62, math.MaxInt64 - 1, math.MaxInt64}
	d := newDated(t)
	for _, ts := range append(impossible, far...) {
		if d.take(ts) {
			t.Fatalf("a first Init dated %d was taken", ts)
		}
	}
	if !d.take(d.ns()) {
		t.Fatal("the first Init dated now was refused after them")
	}
	for _, ts := range impossible {
		if d.take(ts) {
			t.Fatalf("an Init dated %d was taken", ts)
		}
	}
	for _, ts := range []uint64{1 << 62, math.MaxInt64 - 1, math.MaxInt64} {
		if !d.take(ts) {
			t.Fatalf("an Init dated %d, later than every one before, was refused", ts)
		}
		if d.take(ts) || d.take(ts-1) || d.take(1) {
			t.Fatalf("an Init dated up to %d was taken after it", ts)
		}
		if !d.take(d.ns()) {
			t.Fatalf("after one dated %d, an Init dated now was refused", ts)
		}
		if d.take(ts) {
			t.Fatalf("an Init dated %d was taken again", ts)
		}
	}
}

// Inits go by the clock the nodes share. Each end's system clock may be
// anywhere, and be set.
func TestInitsGoByTheSharedClock(t *testing.T) {
	d := newDated(t)
	mesh := d.now.Add(-30 * 24 * time.Hour)
	d.r.SetDate(func() time.Time { return mesh })
	d.i.SetDate(func() time.Time { return mesh })
	take := func() bool {
		_, ok := d.r.openInit(sealedInit(t, d.i, d.sr), d.from, false, nil)
		d.now, mesh = d.now.Add(2*time.Second), mesh.Add(2*time.Second)
		return ok
	}
	if !take() {
		t.Fatal("a first Init dated by the shared clock was refused")
	}
	d.r.mu.Lock()
	ts := d.r.peers[d.si.WG].lastTS
	d.r.mu.Unlock()
	if got := time.Unix(0, ts); mesh.Sub(got).Abs() > 3*time.Second {
		t.Fatalf("dated %v, want %v", got, mesh)
	}
	// The master's clock was found to be a little behind: the times go on
	// from the last, and no Init is a replay to the peer.
	d.i.SetDate(func() time.Time { return mesh.Add(-100 * time.Second) })
	for range 5 {
		if !take() {
			t.Fatal("an Init was refused after the clock was set back a little")
		}
	}
	// And far ahead of it, before: the times go by it at once.
	d.i.SetDate(func() time.Time { return mesh.Add(40 * time.Minute) })
	if !take() {
		t.Fatal("an Init from a clock ahead was refused")
	}
	d.i.SetDate(func() time.Time { return mesh })
	for range 5 {
		if !take() {
			t.Fatal("an Init was refused after the clock was put right")
		}
	}
}

// The initiator's clock was ahead by a little more than what its peer
// forgives, and is put right. Its times go back only where the peer has
// forgotten the last one, also if the peer's clock is some seconds off.
func TestInitTimesGoBackWhereThePeerForgives(t *testing.T) {
	for _, off := range []time.Duration{-3 * time.Second, 0, 2 * time.Second} {
		for ahead := 115 * time.Second; ahead <= 145*time.Second; ahead += time.Second {
			d := newDated(t)
			d.r.SetDate(func() time.Time { return d.now.Add(off) })
			d.i.SetDate(func() time.Time { return d.now.Add(ahead) })
			if !d.take(d.i.initTime()) {
				t.Fatal("the first Init was refused")
			}
			d.i.SetDate(func() time.Time { return d.now })
			for range 3 {
				if !d.take(d.i.initTime()) {
					t.Fatalf("refused after the clock was put right from %v ahead, the peer's %v off", ahead, off)
				}
			}
		}
	}
}

// A clock past what int64 nanoseconds reach (2262), or before 1970, doesn't
// give another time from somewhere in between: nodes with such clocks agree
// on nothing with a node whose clock is right.
func TestInitTimesDoNotWrap(t *testing.T) {
	for _, at := range []time.Time{{}, time.Unix(-1, 0), time.Date(2262, 4, 12, 0, 0, 0, 0, time.UTC), time.Date(2600, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), time.Unix(math.MaxInt64/2, 0)} {
		d := newDated(t)
		d.i.SetDate(func() time.Time { return at })
		for range 3 {
			ts := d.i.initTime()
			if ts > 10 && ts < math.MaxInt64 {
				t.Fatalf("at %v: dated %d", at, ts)
			}
			if d.take(ts) {
				t.Fatalf("at %v: an Init dated %d was taken", at, ts)
			}
		}
		d.i.SetDate(func() time.Time { return d.now })
		if !d.take(d.i.initTime()) {
			t.Fatalf("after the clock was put right from %v, the Init was refused", at)
		}
		// The receiver's clock is the wrong one.
		d.forget()
		d.r.SetDate(func() time.Time { return at })
		if d.take(d.ns()) {
			t.Fatalf("an Init was taken by a node whose clock says %v", at)
		}
	}
}
