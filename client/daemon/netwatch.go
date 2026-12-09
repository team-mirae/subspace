// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"fmt"
	"time"
)

// A session is told of two things that nothing in it notices in time by
// itself (finding P1).
//
// The machine slept. Every timer in the process runs on the monotonic
// clock, which stands still during a sleep: the long poll's timeout, the
// relays' keepalives, the PQ exchange's retries, the maintenance loop's
// deadlines. After a wake each ran down what it had left, minutes in some
// cases, before it found its connection dead, its PSK expired or the map's
// lease over. The wall clock doesn't stand still, so one that ran ahead of
// the monotonic clock between two looks means a sleep.
//
// The machine moved to another network. Its addresses are others, its NAT
// mapping too, and the connections it held lead nowhere. The kernel
// announces changes of addresses, interfaces and routes (netEvents: a
// routing socket on macOS, rtnetlink on Linux); what counts is whether the
// addresses this node reports as its own, or the one its default route
// uses, are others than before (netSignature).
//
// Either is followed by kick. Where the kernel can't be asked, and for a
// sleep after which it announces nothing, both are looked for every
// netCheckEvery.
const (
	netCheckEvery = time.Minute
	// A change comes as a burst: the addresses go, the link, the routes,
	// and a moment later DHCP brings new ones. It is looked at when the
	// kernel has been quiet for netSettle, or netSettleMost after the
	// burst's first announcement.
	netSettle     = time.Second
	netSettleMost = 5 * time.Second
	// wakeGap is how far the wall clock has to run ahead of the monotonic
	// one between two looks to count as a sleep. A shorter one costs
	// nothing that a kick would bring back.
	wakeGap = 10 * time.Second
	// kickGap is the least time between two kicks: a network that flaps
	// must not make this node a burden on the coordinator and the relays.
	kickGap = 5 * time.Second
)

// netTimes are those for one session (tests shorten them; a zero value is
// the constant).
type netTimes struct {
	check, settle, settleMost, wake, gap time.Duration
}

func (t netTimes) orDefault() netTimes {
	or := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	or(&t.check, netCheckEvery)
	or(&t.settle, netSettle)
	or(&t.settleMost, netSettleMost)
	or(&t.wake, wakeGap)
	or(&t.gap, kickGap)
	return t
}

// netSignature says where this machine is in the network: the addresses it
// has on its interfaces (the ones it reports to the coordinator as its
// own: the tunnel's is not among them) and the one its default route uses.
func netSignature() string {
	return fmt.Sprint(localPrefixes(), defaultSource())
}

// sleptBetween is how long the machine slept between two readings of the
// clock: what the wall clock counted and the monotonic clock didn't. (A
// wall clock set forward looks the same, and is as good a reason to look
// at everything that goes by it; one set back gives less than nothing.)
func sleptBetween(last, now time.Time) time.Duration {
	return now.Round(0).Sub(last.Round(0)) - now.Sub(last)
}

// watchNetwork looks for sleeps and changes of network for as long as the
// session runs, and kicks the session after each.
func (s *session) watchNetwork(ctx context.Context) {
	times := s.netTimes.orDefault()
	open, sig, clock := s.netEvents, s.netSig, s.netNow
	if open == nil {
		open = netEvents
	}
	if sig == nil {
		sig = netSignature
	}
	if clock == nil {
		clock = time.Now
	}
	events := open(ctx.Done())
	last, was := clock(), sig()
	t := time.NewTimer(times.check)
	defer t.Stop()
	var (
		pending time.Time // the first announcement not looked at yet (zero: none)
		kicked  time.Time // the last kick
		owed    string    // why a kick is due that kickGap held back
	)
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-events:
			if !ok {
				events = nil // the kernel announces no more: the timer alone from here on
				continue
			}
			now := time.Now()
			if pending.IsZero() {
				pending = now
			}
			if now.Sub(pending) < times.settleMost {
				t.Reset(times.settle)
				continue
			}
		case <-t.C:
		}
		pending = time.Time{}
		now, cur := clock(), sig()
		why := owed
		switch slept := sleptBetween(last, now); {
		case slept >= times.wake:
			why = fmt.Sprintf("the machine slept for %s", slept.Round(time.Second))
		case cur != was:
			why = "the machine's addresses changed"
		}
		last, was = now, cur
		wait := times.check
		if why != "" {
			if left := times.gap - now.Sub(kicked); !kicked.IsZero() && left > 0 {
				owed, wait = why, left
			} else {
				owed, kicked = "", now
				s.kick(why)
			}
		}
		t.Reset(wait)
	}
}

// kick is what follows a sleep or a change of network: the session lets go
// of what it held of the network that was, and asks now for what it needs
// of the one that is.
func (s *session) kick(why string) {
	if s.ctx.Err() != nil {
		return // the session is over
	}
	s.d.log.Info("reconnecting", "why", why)
	s.kicks.Add(1)
	// First the exit node's pinning: the daemon's sockets follow the
	// default route to the network the machine is on now.
	s.repinExit()
	// The coordinator: a client with connections of its own, so that a long
	// poll on a connection that leads nowhere isn't waited out, and a sync
	// now, which reports this node's addresses as they are.
	if err := s.newClient(); err != nil {
		s.d.log.Warn("making a control client anew", "err", err)
	}
	poke(s.resync)
	// The relays: registered again, from where this node is now.
	s.rel.Reregister()
	// The map's lease, which the wall clock ends: if the sleep outlasted
	// it, the node fails closed now, not when the maintenance loop's timer
	// has run down what the sleep left of it.
	s.expireLease(time.Now())
	// The peers. The search for direct paths starts over. What this
	// machine's addresses decide is worked out again: whether it is behind
	// NAT and keeps its mapping open for the peers that may connect to it,
	// and the order a peer's addresses are tried in. PQ exchanges that had
	// backed off are tried now, and those whose PSK came due during a sleep
	// begin. WireGuard sessions that are over by the wall clock end here,
	// not when a timer that slept gets to them.
	s.paths.Kick()
	s.reapply()
	s.pq.KickAll()
	if n := s.dp.DropStaleSessions(); n > 0 {
		s.d.log.Debug("ended WireGuard sessions that outlived their time", "sessions", n)
	}
	// Whatever else waits for a time of the wall clock looks at it now (the
	// certificates' renewal), and a renewal that failed while there was no
	// network is not held back by its backoff.
	s.mu.Lock()
	s.renewTries, s.renewRetryAt = 0, time.Time{}
	s.mu.Unlock()
	poke(s.maintPoke)
	poke(s.sshPoke)
	// The path loop looks now, and closely for a while (as after traffic):
	// the relays come back one by one in the next moments, and where an
	// idle peer's endpoint rests follows them.
	s.links.noteTraffic()
	poke(s.pathPoke)
}
