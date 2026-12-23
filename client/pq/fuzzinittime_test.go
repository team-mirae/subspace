// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"encoding/binary"
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/ahead"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// initTimes is a responder r and the Inits of one peer i, dated as an input
// says. One Init's bytes serve for all: what tells them apart is the time,
// which the MAC covers.
type initTimes struct {
	r      *Manager
	sr, si *keyx.Static
	key    []byte // i's key for Inits to r
	init   []byte
	from   netip.AddrPort
	now    time.Time     // r's system clock
	off    time.Duration // r's date less its system clock
}

func newInitTimes(tb testing.TB) *initTimes {
	d := &initTimes{from: netip.MustParseAddrPort("192.0.2.9:41821"), now: time.Now()}
	mk := func() (*Manager, *keyx.Static) {
		k, _ := wireguard.GeneratePrivateKey(nil)
		st, _ := keyx.GenerateStatic(k.Public())
		m, err := newManager(st, netip.MustParseAddrPort("127.0.0.1:0"), func(wireguard.PublicKey, wireguard.PresharedKey, bool) {}, nil, func() time.Time { return d.now })
		if err != nil {
			tb.Fatal(err)
		}
		if err := m.SetIdentity(k); err != nil {
			tb.Fatal(err)
		}
		m.manual = true
		return m, st
	}
	var i *Manager
	d.r, d.sr = mk()
	i, d.si = mk()
	d.r.SetDate(func() time.Time { return d.now.Add(d.off) })
	i.SetPeers([]Peer{{WG: d.sr.WG, SPK: d.sr.Public(), Endpoints: []netip.AddrPort{d.from}}})
	init, _, err := i.static.Initiate(d.sr.WG, d.sr.Public())
	if err != nil {
		tb.Fatal(err)
	}
	i.mu.Lock()
	d.key = i.initKey(d.sr.WG)
	i.mu.Unlock()
	d.init = init
	return d
}

// start has r know nothing of i's Inits, as after a start.
func (d *initTimes) start(now time.Time) {
	d.now, d.off = now, 0
	d.r.SetPeers(nil)
	d.r.SetPeers([]Peer{{WG: d.si.WG, SPK: d.si.Public(), Endpoints: []netip.AddrPort{d.from}}})
}

func (d *initTimes) date() int64 { return d.now.Add(d.off).UnixNano() }

// state is what r holds of i's Inits: the time of the last one taken, that of
// the newest, and the latest of those counted apart, for they were well ahead.
func (d *initTimes) state() (last, newest, apart int64) {
	d.r.mu.Lock()
	defer d.r.mu.Unlock()
	p := d.r.peers[d.si.WG]
	return p.lastTS, p.newest, p.ahead.Last()
}

// take has r look at the Init dated ts, a good two seconds after the last
// one. taken: as a new Init (not as a copy of the one before).
func (d *initTimes) take(ts uint64) (taken bool) {
	d.now = d.now.Add(2 * time.Second)
	b := binary.BigEndian.AppendUint64(nil, ts)
	msg := append(append(append([]byte{TypeInitAuth}, b...), initMAC(d.key, d.si.WG, b, d.init)...), d.init...)
	o, ok := d.r.openInit(msg, d.from, false, nil)
	return ok && !o.dup
}

// FuzzInitTimes has a responder look at one peer's authenticated Inits
// (Manager.openInit), dated as the input says, sent again as it says, while
// the responder's clock for dates (SetDate: the mesh's time) is moved forward
// and set back. The peer's Inits are its own (nobody else can MAC one); who
// sends one again is anyone. What must hold (client/pq/auth.go, openInit):
//
//   - a time that is none (before 1970 as a signed number) is never taken,
//     and the first Init only within firstContactSkew of the clock;
//   - an Init is taken only if it is later than the newest one taken that was
//     not well ahead of the clock, and none is taken twice; but for the one
//     case the code names: the newest one taken is more than takenWindow ahead
//     of the clock (which was set back), and the Init is dated within
//     maxInitSkew of now;
//   - the peer is not kept out: Inits dated by the responder's own clock, one
//     every two seconds, are taken again within takenWindow whatever came
//     before, and within ahead.Well if the clock was never set back.
func FuzzInitTimes(f *testing.F) {
	d := newInitTimes(f)
	base := time.Now()
	f.Add([]byte{4, 0, 4, 0, 3, 0, 0, 0x80, 6, 0, 0, 0, 0, 0, 0x10, 0, 4, 0, 4, 0})
	f.Add([]byte{5, 0, 8, 0, 1, 0, 0, 2, 4, 0, 4, 0, 6, 0, 0, 0, 0, 0xff, 0xff, 1, 6, 0, 0, 0})
	f.Add([]byte{3, 0, 0, 0xa0, 2, 0xff, 0xff, 0x30, 6, 0, 0, 0, 7, 0, 0, 0, 7, 3, 0, 0, 4, 0, 4, 0})
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 400 {
			return
		}
		d.start(base)
		var sent []uint64
		takenAt := map[uint64]int{} // the drops there had been when a time was last taken
		drops, back := 0, false
		for ; len(input) >= 4; input = input[4:] {
			op, n := input[0]&7, int64(input[1])|int64(input[2])<<8|int64(input[3])<<16
			var ts uint64
			switch op {
			case 0: // time passes: up to 4.6 hours
				d.now = d.now.Add(time.Duration(n) * time.Millisecond)
				continue
			case 1: // the clock for dates is set back
				d.off -= time.Duration(n) * time.Millisecond
				back = true
				continue
			case 2: // and forward
				d.off += time.Duration(n) * time.Millisecond
				continue
			case 3: // an Init dated up to 2.3 hours from now, either way
				ts = uint64(d.date() + (n-1<<23)*int64(time.Millisecond))
			case 4: // within two seconds of now
				ts = uint64(d.date() + (n%4096-2048)*int64(time.Millisecond))
			case 5: // around the end of what is forgiven, ahead or behind
				ts = uint64(d.date() + int64(maxInitSkew) + (n%16384-8192)*int64(time.Millisecond))
				if n&(1<<20) != 0 {
					ts = uint64(d.date() - int64(maxInitSkew) + (n%16384-8192)*int64(time.Millisecond))
				}
			case 6: // one that was sent before, again
				if len(sent) == 0 {
					continue
				}
				ts = sent[int(n)%len(sent)]
			default: // a time that is none, or at an end
				ts = []uint64{1 << 63, math.MaxUint64, 0, 1, math.MaxInt64, 1<<63 + uint64(d.date())}[n%6]
			}
			last, newest, _ := d.state()
			taken := d.take(ts)
			date := d.date()
			if len(sent) < 64 {
				sent = append(sent, ts)
			}
			skew := time.Duration(date - int64(ts))
			skewed := skew > maxInitSkew || skew < -maxInitSkew
			// The one case in which the newest Init taken no longer counts.
			dropped := newest != 0 && time.Duration(newest-date) > takenWindow && int64(ts) <= newest && !skewed
			if dropped && int64(ts) >= 0 {
				drops++
			}
			if !taken {
				continue
			}
			switch at, again := takenAt[ts]; {
			case int64(ts) < 0:
				t.Fatalf("an Init dated %d, which is no time, was taken", ts)
			case last == 0 && (skew > firstContactSkew || skew < -firstContactSkew):
				t.Fatalf("a first Init dated %v from the clock was taken", -skew)
			case newest != 0 && int64(ts) <= newest && !dropped:
				t.Fatalf("an Init dated %d was taken after one dated %d, %v ahead of the clock", ts, newest, time.Duration(newest-date))
			case again && at == drops:
				t.Fatalf("the Init dated %d was taken a second time", ts)
			}
			takenAt[ts] = drops
		}
		// The peer is not kept out.
		within := takenWindow
		if !back {
			within = ahead.Well
		}
		for i := 0; ; i++ {
			if d.take(uint64(d.date() + int64(2*time.Second))) {
				break
			}
			if i > int(within/(2*time.Second))+3 {
				_, newest, apart := d.state()
				t.Fatalf("no Init dated now was taken in %d tries, two seconds apart: the newest taken is %v from the clock, the latest of those ahead %v", i, time.Duration(newest-d.date()), time.Duration(apart-d.date()))
			}
		}
	})
}
