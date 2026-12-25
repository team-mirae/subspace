// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"testing"

	"github.com/team-mirae/subspace/core/keyx"
)

// A response that comes when the time for it is over is not taken, although
// the timer has yet to give its exchange up: the timer doesn't run while the
// system sleeps, and what arrived meanwhile may be read before it does.
func TestResponseAfterItsTime(t *testing.T) {
	c := newCrossing(t)
	c.hi.SetPeers([]Peer{{WG: c.sLo.WG, SPK: c.sLo.Public()}}) // hi only answers
	c.lo.SetPeers([]Peer{c.peerHi})
	waitFor(t, func() bool { return c.qLo.n() == initFrags })
	resp := c.toHi(c.qLo.drain())
	if len(resp) != respFrags {
		t.Fatalf("%d frames in answer to an Init, want the response", len(resp))
	}
	c.advance(pendingTTL)
	for _, f := range c.toLo(resp) {
		if frameType(f) == keyx.TypeConf {
			t.Fatal("a response that came after its time drew an InitConf")
		}
	}
	if n := c.lo.respChecks.Load(); n != 0 {
		t.Fatalf("%d checks of a response that came after its time", n)
	}
}
