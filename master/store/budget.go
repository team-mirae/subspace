// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"errors"
	"time"
)

// The journal keeps what was written in the last Options.JournalMinAge only
// while no more than JournalMaxKeep segments are written in that time; past
// that, the oldest rows go although they are younger. Every commit adds an
// audit row holding the before and after of each row it changed, so whoever
// may commit at all may write a lot: one signed-in user replaying a key
// reorder (tens of kilobytes of audit row per request) used to reach the
// ceiling in about three weeks (round-8 #43). A budget bounds
// the journal bytes per day that the commits counted under one key may add;
// with the default, one key writes at most a sixteenth of what the journal
// can take (a share, of which a key may be given several), so pushing out
// history takes that many keys working together for a month, not one.

// ErrBudget is returned by Update for a commit that would take its budget
// key past the day's journal bytes. Nothing was written.
var ErrBudget = errors.New("store: this account has changed too much today; its changes are refused until tomorrow")

// budgetDay is the time over which a used-up budget fills again.
const budgetDay = 24 * time.Hour

// budgetShare is the part of the journal's daily capacity that is one
// share, by default.
const budgetShare = 16

type budget struct {
	full   float64 // bytes per day
	left   float64 // bytes
	at     time.Time
	warned bool
}

// budgetBytes is one share's journal bytes per day.
func (s *Store) budgetBytes() float64 {
	if s.opts.JournalBudgetBytes > 0 {
		return float64(s.opts.JournalBudgetBytes)
	}
	days := float64(s.opts.JournalMinAge) / float64(budgetDay)
	if days < 1 {
		days = 1
	}
	return float64(s.opts.JournalMaxKeep) * float64(s.opts.JournalSegment) / days / budgetShare
}

// spend takes cost journal bytes from key's budget of shares (at least one),
// or returns ErrBudget. A commit bigger than a whole day's budget passes when
// the budget is full, so no change is impossible for good. Caller holds wmu.
func (s *Store) spend(key string, shares int, action string, cost int, now time.Time) error {
	full := s.budgetBytes() * float64(max(shares, 1))
	b := s.budgets[key]
	if b == nil {
		if len(s.budgets) >= 1<<14 {
			// Entries that have filled up again say nothing.
			for k, o := range s.budgets {
				if o.left+float64(now.Sub(o.at))/float64(budgetDay)*o.full >= o.full {
					delete(s.budgets, k)
				}
			}
		}
		if s.budgets == nil {
			s.budgets = map[string]*budget{}
		}
		b = &budget{full: full, left: full, at: now}
		s.budgets[key] = b
	}
	if d := now.Sub(b.at); d > 0 {
		b.left = min(full, b.left+float64(d)/float64(budgetDay)*full)
		b.at = now
	}
	if float64(cost) > b.left && b.left < full {
		if !b.warned {
			b.warned = true
			s.log.Warn("store: journal budget used up; refusing this key's commits until it fills again",
				"key", key, "action", action, "bytes_per_day", int64(full))
		}
		return ErrBudget
	}
	b.left = max(0, b.left-float64(cost))
	if b.left > full/2 {
		b.warned = false
	}
	return nil
}
