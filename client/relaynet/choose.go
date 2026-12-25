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
	name  string
	last  int       // the reasons why it comes after the others for now
	asked time.Time // if lastAway is one of them: its last turn (zero: this is its turn)
	prio  uint32
	rtt   time.Duration
}

// Why a relay comes after the others for now. Each reason weighs more than all
// before it together: the relay is less likely to carry the peer's traffic.
const (
	lastStalled = 1 << iota // it stopped reading its stream a while ago (writeFailed)
	lastBack                // it had no registration of the peer, but has delivered from it since (absence)
	lastAway                // it has no registration of the peer (absence), or is passed over for saying so (passOver)
	lastOver                // the path selector passes it over for the peer (passOver)
	lastSilent              // it doesn't answer any more (silent)
)

// compare orders candidates best first (see Usable). No two are equal:
// names are the relays' own.
func (c cand) compare(o cand) int {
	return cmp.Or(cmp.Compare(c.last, o.last), c.asked.Compare(o.asked), cmp.Compare(c.prio, o.prio), cmp.Compare(c.rtt, o.rtt), cmp.Compare(c.name, o.name))
}

// candidate is r as a candidate for traffic to dst, a peer in tranche (""
// where that isn't known), if mark is what passes it over for dst; ok is false
// if r can't carry it now (see Usable).
func (r *relay) candidate(dst Key, tranche string, mark relayMark, now time.Time) (c cand, ok bool) {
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
	c = cand{name: r.name, prio: r.prio, rtt: cmp.Or(r.rtt, time.Hour)}
	if now.Before(r.stalledUntil) {
		c.last |= lastStalled
	}
	over := now.Before(mark.until)
	if over && !mark.said {
		c.last |= lastOver
	}
	switch a := r.away[dst]; {
	case over && mark.said, a.lasts(now) && !r.heard[dst].After(a.said):
		// These are asked in turn, for the peer may be back at any of them. A
		// turn lasts a second: a message of the key exchange is several frames
		// that have to go one way.
		c.last |= lastAway
		if t := r.sentTo[dst]; now.Sub(t) >= time.Second {
			c.asked = t
		}
	case a.lasts(now):
		c.last |= lastBack
	}
	if r.silent(now) {
		c.last |= lastSilent
	}
	return c, true
}

// Usable lists relays that can carry traffic to dst now, best first:
// priority ascending, then measured RTT, then name. Left out are relays
// that don't serve dst's tranche or whose registered tickets don't name
// dst (the relay would refuse every frame, having learned whom this node
// talks to), exhausted relays (cap reached) and those that reported dst
// unreachable, until their time is up. After all others come, in this order:
// a relay that just stopped reading its stream (see writeFailed), until its
// hold is over; one that had no registration of dst (see absence), for a
// minute or until dst is back, and those that have delivered nothing from dst
// since in turn; and one that doesn't answer any more (see silent), until it
// does.
func (m *Manager) Usable(dst Key) []string {
	now := time.Now()
	var cs []cand
	m.mu.Lock()
	tranche := m.tranches[dst]
	for _, r := range m.relays {
		if c, ok := r.candidate(dst, tranche, relayMark{}, now); ok {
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
// doesn't pass over now. If it passes over every one, or the others don't
// answer any more, the first of those it passes over (ok is false if no relay
// is usable). One that is passed over for its own word counts as one that has no
// registration of dst.
func (m *Manager) choose(dst Key, avoid map[string]relayMark, now time.Time) (name string, ok bool) {
	var best cand
	m.mu.Lock()
	defer m.mu.Unlock()
	tranche := m.tranches[dst]
	for _, r := range m.relays {
		c, usable := r.candidate(dst, tranche, avoid[r.name], now)
		if !usable {
			continue
		}
		if !ok || c.compare(best) < 0 {
			best, ok = c, true
		}
	}
	return best.name, ok
}
