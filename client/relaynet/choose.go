// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"cmp"
	"slices"
	"time"
)

// The choice of a relay is made anew for every frame, from the relays as
// they are at that moment: one that was taken off the map, whose tickets no
// longer name the peer, that is at its cap or that hung up is out of it at
// once. So nothing of the choice is kept between frames. What it must not
// do is allocate, which building and sorting a list of the usable relays
// for each frame did.

// cand is a relay that can carry traffic to a peer, by what decides which
// comes first.
type cand struct {
	name    string
	stalled bool
	prio    uint32
	rtt     time.Duration
}

// compare orders candidates best first (see Usable). No two are equal:
// names are the relays' own.
func (c cand) compare(o cand) int {
	if c.stalled != o.stalled {
		if c.stalled {
			return 1
		}
		return -1
	}
	return cmp.Or(cmp.Compare(c.prio, o.prio), cmp.Compare(c.rtt, o.rtt), cmp.Compare(c.name, o.name))
}

// candidate is r as a candidate for traffic to dst, a peer in tranche (""
// where that isn't known); ok is false if r can't carry it now (see Usable).
func (r *relay) candidate(dst Key, tranche string, now time.Time) (c cand, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.registered.IsZero() || !now.After(r.exhaustedUntil) || !now.After(r.unreachable[dst]) {
		return c, false
	}
	if tranche != "" && len(r.serves) > 0 && !slices.Contains(r.serves, tranche) {
		return c, false
	}
	if r.reg.ok {
		if _, ok := r.reg.dsts[dst]; !ok {
			return c, false
		}
	}
	return cand{r.name, now.Before(r.stalledUntil), r.prio, cmp.Or(r.rtt, time.Hour)}, true
}

// Usable lists relays that can carry traffic to dst now, best first:
// priority ascending, then measured RTT, then name. Left out are relays
// that don't serve dst's tranche or whose registered tickets don't name
// dst (the relay would refuse every frame, having learned whom this node
// talks to), exhausted relays (cap reached) and those that reported dst
// unreachable, until their time is up. A relay that just stopped reading
// its stream (see writeFailed) comes after all others until its hold is
// over.
func (m *Manager) Usable(dst Key) []string {
	now := time.Now()
	var cs []cand
	m.mu.Lock()
	tranche := m.tranches[dst]
	for _, r := range m.relays {
		if c, ok := r.candidate(dst, tranche, now); ok {
			cs = append(cs, c)
		}
	}
	m.mu.Unlock()
	slices.SortFunc(cs, cand.compare)
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.name
	}
	return out
}

// choose is the relay for a frame to dst: the first of Usable that avoid
// doesn't pass over now, or the first of all if it passes over every one
// (ok is false if none is usable).
func (m *Manager) choose(dst Key, avoid map[string]relayMark, now time.Time) (name string, ok bool) {
	var best cand
	passedOver := false // best is one that avoid passes over
	m.mu.Lock()
	defer m.mu.Unlock()
	tranche := m.tranches[dst]
	for _, r := range m.relays {
		c, usable := r.candidate(dst, tranche, now)
		if !usable {
			continue
		}
		over := now.Before(avoid[c.name].until)
		if !ok || (passedOver && !over) || (passedOver == over && c.compare(best) < 0) {
			best, passedOver, ok = c, over, true
		}
	}
	return best.name, ok
}
