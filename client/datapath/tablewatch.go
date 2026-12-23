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
// The host's own bridges are part of the guard (hostbridges.go), so a change
// of the interfaces, which the kernel announces as well
// (netlink.Client.LinkChanges), has the tables looked at too.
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

// restoresAtOnce is how many times within its interval the watch installs the
// tables again as soon as it is told of a change (watchTables). A firewall that
// is restarted makes two commits, one that flushes the ruleset and one that
// loads its own.
const restoresAtOnce = 3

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
// something is owed. Otherwise it is the time in which restoresAtOnce looks
// may find a change: the look after a commit comes at once, also after the two
// or three commits of a firewall's restart, but a program that commits all the
// time, or one that answers each of this process's commits with one of its own,
// has the tables installed again only that often. The look after that waits
// until poll has gone by since the first of them. So every change is seen no
// later than a look every poll would see it.
//
// bridges is told when an interface changed; look then reads them again. That
// comes at once as well, but no sooner than bridgeCheckEvery after the last
// look: most changes of interfaces are no change of the host's bridges, and
// starting one container makes several.
//
// wake says that poll became shorter, or that something is owed since the
// last look.
func watchTables(nl nlClient, log *slog.Logger, poll func() time.Duration, look func() tableLook, bridges *bridgeList, stop, wake <-chan struct{}) {
	commits, err := nl.RulesetChanges()
	if err != nil {
		commits = nil
	}
	links, lerr := nl.LinkChanges()
	if lerr != nil {
		links = nil
	}
	clock, cerr := clockChanges(stop)
	if cerr != nil {
		clock = nil
	}
	told := func() bool { return commits != nil && links != nil && clock != nil }
	polling := func(why error) {
		if log != nil {
			log.Info("the kernel doesn't tell of every change of the nftables ruleset, the interfaces or the clock; looking at the tables at intervals as well", "every", poll(), "err", why)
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
		first = 0 // for a change made before the kernel was asked to tell
	} else {
		polling(errors.Join(err, lerr, cerr))
	}
	t := time.NewTimer(first)
	defer t.Stop()
	due := time.Now().Add(first) // when t fires
	arm := func(d time.Duration) {
		due = time.Now().Add(d)
		t.Reset(d)
	}
	var looked time.Time                // the last look
	var found [restoresAtOnce]time.Time // the last that found a change, oldest first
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
			if wait := poll() - time.Since(found[0]); wait > 0 {
				if time.Until(due) > wait {
					arm(wait)
				}
				continue
			}
		case _, ok := <-links:
			if !ok {
				ended(&links, "the socket for the interfaces' changes failed")
			}
			bridges.changed.Store(true)
			if wait := bridgeCheckEvery - time.Since(looked); wait > 0 {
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
		looked = time.Now()
		if l.changed {
			copy(found[:], found[1:])
			found[restoresAtOnce-1] = looked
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
