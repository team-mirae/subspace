// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"errors"
	"fmt"
	"math"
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
	// (Written so that NaN fails too: it compares false with everything,
	// and "NaN" and "Inf" parse.)
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || !(f >= 0 && f*float64(mult) <= 1.8e19) {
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
	zone   *time.Location
	cap    uint64
	u      state.Usage
	dirty  bool
	warned bool
	behind bool // the clock is before the counter's day (said once)
	// The counter's day as instants, once roll has seen the clock in it.
	from, until time.Time
	onWarn      func(day string, bytes, cap uint64)
	onReset     func(day string)
	onBehind    func(clockDay, capDay string)
	onAhead     func(clockDay, capDay string)
}

// maxAhead is how far the counter's day may be after the clock's and still
// be believed: a clock stepped back across midnight is less than a day
// behind. A day further ahead came from a clock that was wrong (a bad RTC,
// a wrong NTP answer), and waiting for the clock to reach it would leave
// one day's cap for the days, or years, until then.
const maxAhead = 24 * time.Hour

func newMeter(offset time.Duration, cap uint64, u state.Usage) *meter {
	m := &meter{zone: time.FixedZone("relay-day", int(offset/time.Second)), cap: cap, u: u}
	m.warned = cap > 0 && u.Bytes*5 >= cap*4
	return m
}

func (m *meter) day(now time.Time) string { return now.In(m.zone).Format(time.DateOnly) }

// capDay is the start of the day the counter belongs to (false if it has
// none yet, or what was persisted isn't a date).
func (m *meter) capDay() (time.Time, bool) {
	d, err := time.ParseInLocation(time.DateOnly, m.u.Day, m.zone)
	return d, err == nil
}

// nextDay is when the counter next resets: the next 00:00 in the
// configured offset, or the end of the counter's day if the clock is still
// before that day (see roll).
func (m *meter) nextDay(now time.Time) time.Time {
	t := now.In(m.zone)
	next := time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, m.zone)
	if d, ok := m.capDay(); ok {
		if end := d.AddDate(0, 0, 1); end.After(next) {
			return end
		}
	}
	return next
}

// roll starts a new day if the boundary has passed. Days only go forward:
// a clock that steps back across midnight (a correction after boot, a
// wrong clock on a restart) would otherwise start "yesterday" with an empty
// counter and, at midnight, today with another, a fresh cap each time.
// While the clock is before the counter's day, the bytes keep counting
// against that day and the counter resets when the clock has passed it.
func (m *meter) roll(now time.Time) {
	// Nearly always the counter's day goes on: two comparisons per packet,
	// where naming the day would format a date each time.
	if !now.Before(m.from) && now.Before(m.until) {
		return
	}
	d := m.day(now)
	cur, ok := m.capDay()
	switch {
	case ok && d == m.u.Day:
	case ok && cur.After(now) && cur.Sub(now) > maxAhead:
		// Today's counter goes on from the bytes counted so far: they were
		// sent, whatever day the clock said, so the cap doesn't start over.
		if m.onAhead != nil {
			m.onAhead(d, m.u.Day)
		}
		m.u.Day, m.dirty = d, true
		cur, _ = m.capDay()
	case ok && cur.After(now):
		if !m.behind {
			m.behind = true
			if m.onBehind != nil {
				m.onBehind(d, m.u.Day)
			}
		}
		return
	default:
		m.u.Day, m.u.Bytes, m.warned, m.dirty = d, 0, false, true
		if m.onReset != nil {
			m.onReset(d)
		}
		cur, _ = m.capDay()
	}
	m.behind = false
	m.from, m.until = cur, cur.AddDate(0, 0, 1)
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
