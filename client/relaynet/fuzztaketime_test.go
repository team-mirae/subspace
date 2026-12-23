// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"math"
	"testing"

	"github.com/team-mirae/subspace/core/relayproto"
)

// takeModel is which of a peer's time values are taken (takeTime), kept as
// the comments there, on relayproto.Replay and in core/ahead say it, without
// a bitmap: the values taken, the highest of them, the value up to which all
// count as taken since the times of a clock that was ahead were dropped or one
// kept apart passed, and those kept apart, well ahead of the clock when taken.
type takeModel struct {
	any     bool
	highest uint64
	floor   uint64
	taken   map[uint64]bool
	ahead   map[uint64]bool
	dropped int // how often the times taken were dropped
}

func (m *takeModel) take(ms, now uint64) bool {
	if max(ms, now)-min(ms, now) > punchWindow {
		return false
	}
	if !m.any {
		m.any, m.taken, m.ahead = true, map[uint64]bool{}, map[uint64]bool{}
	}
	if m.highest > now+takenWindow {
		m.ahead[m.highest] = true
		m.highest, m.floor, m.taken = now+punchWindow, now+punchWindow, map[uint64]bool{}
		m.dropped++
	}
	passed := uint64(0)
	for a := range m.ahead {
		if a <= now-min(now, punchWindow) { // one of the values taken by now
			delete(m.ahead, a)
			m.taken[a], passed = true, max(passed, a)
		}
	}
	m.highest, m.floor = max(m.highest, passed), max(m.floor, passed) // and all before it
	switch {
	case ms == 0 || m.ahead[ms]:
		return false
	case ms > now+aheadWell && ms > m.highest:
		m.ahead[ms] = true
		return true
	case ms > m.highest:
		m.highest = ms
	case m.highest-ms >= 1024 || ms <= m.floor || m.taken[ms]:
		return false
	}
	m.taken[ms] = true
	return true
}

// FuzzTakeTime holds takeTime, which decides whether a punch probe or call
// with a time value is acted on, against takeModel, for two peers and a
// clock that the input moves forward and sets back. The peers date their
// frames as they like within the window (they are peers: nobody else can
// make their frames), and anyone sends a frame again. What must hold beyond
// the two agreeing:
//
//   - no time value outside the window of the clock is taken;
//   - none is taken twice, unless the values taken were dropped in between
//     (the clock was more than takenWindow behind the highest one taken:
//     docs/spec.md, mesh time), and then once more at most each time;
//   - one peer's frames change nothing for the other.
func FuzzTakeTime(f *testing.F) {
	f.Add([]byte{2, 0, 0, 0, 2, 1, 0, 0, 3, 0, 0, 0, 0, 5, 0, 0, 2, 0, 0, 0})
	f.Add([]byte{2, 0xff, 0xff, 1, 1, 200, 0, 0, 2, 0, 0, 0, 0, 120, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0})
	f.Add([]byte{6, 0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0, 2, 5, 0, 0})
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 400 {
			return
		}
		// Millis gives no more than this (meshtime.Nanos stops at the last
		// value an int64 holds).
		const top = math.MaxInt64 / 1_000_000
		now := uint64(1_800_000_000_000)
		seen := map[Key]*takenTimes{}
		peers := [2]Key{{1}, {2}}
		models := [2]takeModel{}
		var sent [2][]uint64
		count := [2]map[uint64]int{{}, {}}
		drops := [2]map[uint64]int{{}, {}}
		for ; len(input) >= 4; input = input[4:] {
			op, n := input[0], uint64(input[1])|uint64(input[2])<<8|uint64(input[3])<<16
			who := int(op >> 7)
			var ms uint64
			switch op & 7 {
			case 0: // time passes: up to 4.6 hours
				now = min(now+n, top)
				continue
			case 1: // the clock is set back
				now -= min(n, now)
				continue
			case 2: // a frame dated n-2^23 ms from now (about 2.3 hours either way)
				ms = now + n - 1<<23
			case 3: // one that was sent before, again
				if len(sent[who]) == 0 {
					continue
				}
				ms = sent[who][int(n)%len(sent[who])]
			case 4: // one dated within a second of now
				ms = now + n%2048 - 1024
			case 5: // one dated near the far end of the window
				ms = now + punchWindow - n%4096 + 2048
			case 6: // the clock at one of its ends
				now = []uint64{0, 1, punchWindow, top - punchWindow, top - 1, top}[n%6]
				continue
			default: // any value at all
				ms = n << 40
			}
			m := &models[who]
			other := seen[peers[1-who]]
			var otherWas relayproto.Replay
			var otherAhead uint64
			if other != nil {
				otherWas, otherAhead = other.Replay, other.ahead.Last()
			}
			got, want := takeTime(seen, peers[who], ms, now), m.take(ms, now)
			if got != want {
				t.Fatalf("at %d a frame dated %d: taken %v, want %v (highest taken %d, all up to %d count as taken)", now, ms, got, want, m.highest, m.floor)
			}
			if other != nil && (other.Replay != otherWas || other.ahead.Last() != otherAhead) {
				t.Fatal("a peer's frame changed what is taken from the other")
			}
			if len(sent[who]) < 64 {
				sent[who] = append(sent[who], ms)
			}
			if !got {
				continue
			}
			if max(ms, now)-min(ms, now) > punchWindow {
				t.Fatalf("at %d a frame dated %d was taken", now, ms)
			}
			if c := count[who][ms]; c > 0 && drops[who][ms] == m.dropped {
				t.Fatalf("at %d the time value %d was taken a second time, and nothing was dropped since", now, ms)
			}
			count[who][ms]++
			drops[who][ms] = m.dropped
		}
	})
}
