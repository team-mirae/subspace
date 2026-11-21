// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/team-mirae/subspace/relay/state"
)

// ParseCap parses RELAY_DAILY_CAP: a decimal number with an optional unit
// B, KB, MB, GB or TB (powers of 1000: 1GB = 10^9 bytes). "0" refuses all
// relaying.
func ParseCap(s string) (uint64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return 0, errors.New("empty cap")
	}
	mult := uint64(1)
	for _, u := range []struct {
		suffix string
		mult   uint64
	}{{"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}, {"B", 1}} {
		if n, ok := strings.CutSuffix(s, u.suffix); ok {
			s, mult = strings.TrimSpace(n), u.mult
			break
		}
	}
	if i, err := strconv.ParseUint(s, 10, 64); err == nil {
		if i != 0 && i*mult/mult != i {
			return 0, fmt.Errorf("cap %q overflows", s)
		}
		return i * mult, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 || f*float64(mult) > 1.8e19 {
		return 0, fmt.Errorf("bad cap %q (want e.g. 1GB, 500MB, 0)", s)
	}
	return uint64(f * float64(mult)), nil
}

// ParseOffset parses RELAY_DAY_UTC_OFFSET: "+09:00", "-05:30", "+0900",
// "Z" or "+00:00". Fixed offsets only (no tzdata).
func ParseOffset(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "Z" || s == "UTC" {
		return 0, nil
	}
	if len(s) < 3 || (s[0] != '+' && s[0] != '-') {
		return 0, fmt.Errorf("bad UTC offset %q (want e.g. +09:00)", s)
	}
	sign := time.Duration(1)
	if s[0] == '-' {
		sign = -1
	}
	hm := strings.ReplaceAll(s[1:], ":", "")
	if len(hm) != 2 && len(hm) != 4 {
		return 0, fmt.Errorf("bad UTC offset %q", s)
	}
	h, err1 := strconv.Atoi(hm[:2])
	m := 0
	var err2 error
	if len(hm) == 4 {
		m, err2 = strconv.Atoi(hm[2:])
	}
	if err1 != nil || err2 != nil || h > 14 || m > 59 {
		return 0, fmt.Errorf("bad UTC offset %q", s)
	}
	return sign * (time.Duration(h)*time.Hour + time.Duration(m)*time.Minute), nil
}

// meter counts egress bytes per day against the cap. Not safe for
// concurrent use; the Relay's mutex guards it.
type meter struct {
	zone    *time.Location
	cap     uint64
	u       state.Usage
	dirty   bool
	warned  bool
	onWarn  func(day string, bytes, cap uint64)
	onReset func(day string)
}

func newMeter(offset time.Duration, cap uint64, u state.Usage) *meter {
	m := &meter{zone: time.FixedZone("relay-day", int(offset/time.Second)), cap: cap, u: u}
	m.warned = cap > 0 && u.Bytes*5 >= cap*4
	return m
}

func (m *meter) day(now time.Time) string { return now.In(m.zone).Format(time.DateOnly) }

// nextDay is the next 00:00 in the configured offset.
func (m *meter) nextDay(now time.Time) time.Time {
	t := now.In(m.zone)
	return time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, m.zone)
}

// roll starts a new day if the boundary has passed.
func (m *meter) roll(now time.Time) {
	if d := m.day(now); d != m.u.Day {
		m.u.Day, m.u.Bytes, m.warned, m.dirty = d, 0, false, true
		if m.onReset != nil {
			m.onReset(d)
		}
	}
}

// take reserves n bytes of egress; false means the cap would be exceeded
// (the relay never sends past the cap) and counts a cap hit.
func (m *meter) take(now time.Time, n int) bool {
	m.roll(now)
	if m.cap == 0 || m.u.Bytes+uint64(n) > m.cap {
		m.u.CapReachedTotal++
		m.dirty = true
		return false
	}
	m.u.Bytes += uint64(n)
	m.dirty = true
	if !m.warned && m.u.Bytes*5 >= m.cap*4 {
		m.warned = true
		if m.onWarn != nil {
			m.onWarn(m.u.Day, m.u.Bytes, m.cap)
		}
	}
	return true
}

// refund returns bytes that were reserved but not sent.
func (m *meter) refund(n int) {
	if uint64(n) <= m.u.Bytes {
		m.u.Bytes -= uint64(n)
	}
}
