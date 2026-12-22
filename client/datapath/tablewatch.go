// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"log/slog"
	"time"
)

// The Linux datapaths' nftables tables are looked at again whenever the
// ruleset may no longer be what this process last made it: another program
// that flushes it takes the tables along, and with them the policy. They
// used to be looked at every 3 s, on an exit node every 250 ms, for as long
// as the daemon ran. Now the kernel says when there was a commit
// (netlink.Client.RulesetChanges), and the look follows at once.
//
// The clock counts as well. The kernel datapath's table and the out guard
// have a lease that the wall clock ends, so they are looked at when it
// jumps (a sleep, a time service's first step), and every tableBackstop,
// which is what renews a lease as time goes by.

// tableBackstop is how often the tables are looked at although nothing
// announced a change (tests set it).
var tableBackstop = 30 * time.Second

// clockChanges is systemClockChanges (tests replace it).
var clockChanges = systemClockChanges

// tableLook is what a look at the tables found.
type tableLook struct {
	// changed: the ruleset was not as this process had left it, and the
	// tables were installed again.
	changed bool
	// owed: something is not as it should be, and is to be tried again.
	owed bool
}

// watchTables calls look when there may be something for it to find, until
// stop is closed.
//
// poll is how often it would look if nothing told it when to. It does so
// where the kernel can't be asked, which it logs (log may be nil), and while
// something is owed. Otherwise it is the least time between a look that found
// a change and the next one: the look after a commit comes at once, but a
// program that commits all the time, or one that answers each of this
// process's commits with one of its own, has the tables installed again no
// more often than before. So every change is seen no later than a look every
// poll would see it.
//
// wake says that poll became shorter, or that something is owed since the
// last look.
func watchTables(nl nlClient, log *slog.Logger, poll func() time.Duration, look func() tableLook, stop, wake <-chan struct{}) {
	commits, err := nl.RulesetChanges()
	if err != nil {
		commits = nil
	}
	clock, cerr := clockChanges(stop)
	if cerr != nil {
		clock = nil
	}
	told := func() bool { return commits != nil && clock != nil }
	polling := func(why error) {
		if log != nil {
			log.Info("the kernel doesn't tell of every change of the nftables ruleset or the clock; looking at the tables at intervals as well", "every", poll(), "err", why)
		}
	}
	// ended is for a channel that was closed: nothing more is told. It is
	// logged once, and not when it is the end of the watch.
	ended := func(c *<-chan struct{}, why string) {
		was := told()
		*c = nil
		select {
		case <-stop:
		default:
			if was {
				polling(errors.New(why))
			}
		}
	}

	first := poll()
	if told() {
		first = 0 // for a commit made before the kernel was asked to tell
	} else {
		polling(errors.Join(err, cerr))
	}
	t := time.NewTimer(first)
	defer t.Stop()
	due := time.Now().Add(first) // when t fires
	arm := func(d time.Duration) {
		due = time.Now().Add(d)
		t.Reset(d)
	}
	var found time.Time // the last look that found a change
	for {
		select {
		case <-stop:
			return
		case <-wake:
			if d := poll(); time.Until(due) > d {
				arm(d)
			}
			continue
		case _, ok := <-commits:
			if !ok {
				ended(&commits, "the socket for the ruleset's commits failed")
			}
			if wait := poll() - time.Since(found); wait > 0 {
				if time.Until(due) > wait {
					arm(wait)
				}
				continue
			}
		case _, ok := <-clock:
			if !ok {
				ended(&clock, "the timer that tells of the clock's jumps failed")
			}
		case <-t.C:
		}
		l := look()
		if l.changed {
			found = time.Now()
		}
		if told() && !l.owed {
			arm(max(tableBackstop, poll()))
		} else {
			arm(poll())
		}
	}
}

// guardSignal tells the daemon that a datapath's guard was put in place or
// lost (GuardChanges). The datapath's lock guards it.
type guardSignal struct {
	ch   chan struct{}
	lost bool
}

// changes is the channel to tell on, made when it is asked for.
func (g *guardSignal) changes() <-chan struct{} {
	if g.ch == nil {
		g.ch = make(chan struct{}, 1)
	}
	return g.ch
}

// set notes whether the guard is lost, and tells if it was otherwise before.
func (g *guardSignal) set(lost bool) {
	if lost != g.lost {
		g.lost = lost
		poke(g.ch)
	}
}
