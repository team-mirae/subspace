// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// statusEvery is how long an answer to a refused frame stands for the ones
// after it: frames for the same destination that are refused for the same
// reason within it get no answer of their own. What a node sends at one
// moment is refused as one: the three or four fragments of a key exchange
// message, which every node sends again and again for a peer that is away,
// or what was on its way when the cap ran out. A node believes one answer
// for five seconds (NotRegistered, Denied) or until the time it names
// (LimitReached), and what it sends again later, should the answer have been
// lost, comes a second or more after and is answered.
const statusEvery = 250 * time.Millisecond

// refusal is a Status that was sent.
type refusal struct {
	code byte
	dst  [relayproto.KeyLen]byte
	at   time.Time
}

// answersLocked reports whether a frame of g's for dst that was refused with
// code is answered with a Status, and notes it: not twice for one burst
// (statusEvery), and within the node's pace, over UDP and on its stream
// together.
func (r *Relay) answersLocked(g *reg, code byte, dst [relayproto.KeyLen]byte, now time.Time) bool {
	if l := &g.refused; l.code == code && l.dst == dst {
		if d := now.Sub(l.at); d >= 0 && d < statusEvery {
			return false
		}
	}
	if !r.statusLim.allow(g.nodeID, now, 1) {
		return false
	}
	g.refused = refusal{code, dst, now}
	return true
}
