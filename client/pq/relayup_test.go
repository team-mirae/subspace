// SPDX-License-Identifier: BSD-2-Clause

package pq

import "testing"

// The exchanges of a daemon that starts begin before any relay has taken its
// registration, and what they send for a relay goes nowhere. It is sent again
// when the relay is there: a pair that has no other way agrees then, not with
// the next attempt RetryEvery later. (The clock stands still in this test.)
func TestExchangeGoesOutWhenTheRelayIsThere(t *testing.T) {
	for name, order := range map[string][]int{"lower key first": {0, 1}, "higher key first": {1, 0}} {
		t.Run(name, func(t *testing.T) {
			n := newNet(t, nil)
			nodes := []*simNode{n.lo, n.hi}
			var there [2]bool // whose registration the relay has
			n.direct = func(int) bool { return false }
			n.relay = func(int, byte) bool { return there[0] && there[1] }
			n.tick()
			n.pump()
			if n.toRelay[TypeInitAuth] == 0 {
				t.Fatal("no Init was meant for the relay at the start")
			}
			for _, i := range order {
				there[i] = true
				nodes[i].m.RelayUp()
				n.pump()
			}
			if !n.agreed() {
				t.Fatal("no PSK once both are registered at the relay")
			}
			// With no exchange under way there is nothing to send again.
			clear(n.toRelay)
			for _, x := range nodes {
				x.m.RelayUp()
			}
			n.pump()
			if len(n.toRelay) != 0 {
				t.Fatalf("messages by type, with nothing under way: %v", n.toRelay)
			}
		})
	}
}

// A relay that comes and goes draws no more Inits than the peer's share
// (relayInitBurst): they are charged to this node's part of the relay's cap.
func TestRelayUpIsLimited(t *testing.T) {
	n := newNet(t, nil)
	n.direct = func(int) bool { return false }
	n.relay = func(int, byte) bool { return false }
	n.tick(n.lo)
	n.pump()
	for range 100 {
		n.lo.m.RelayUp()
		n.pump()
	}
	if got := n.toRelay[TypeInitAuth]; got != relayInitBurst {
		t.Fatalf("%d Inits through the relay, want the burst of %d", got, relayInitBurst)
	}
}
