// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// The fragments of a key exchange message for a peer that isn't there are
// refused together and answered once; every one of them used to get its own
// Status, at each retry of every node that has the peer in its map. A
// refusal for another reason or destination, and one that comes after the
// burst, are answered as before.
func TestOneAnswerPerBurst(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, away, other := h.node("node-a"), h.node("node-b"), h.node("node-c")
	h.register(a, away.key)
	h.bind(a)
	burst := func(dst [32]byte) {
		for range 4 {
			h.sendUDP(a, a.data(dst, relayproto.ChannelPQ, make([]byte, 1109)))
		}
	}
	burst(away.key)
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusNotRegistered, away.key)
	noUDP(t, a.udp)

	// Not about the same thing: a peer the tickets don't name.
	burst(other.key)
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusDenied, other.key)
	noUDP(t, a.udp)

	// The stream shares it.
	a.conn.Write(framed(relayproto.Data([16]byte{}, nil, 0, other.key, relayproto.ChannelPQ, nil)))
	h.clk.Add(statusEvery - time.Millisecond)
	burst(other.key)
	noUDP(t, a.udp)

	// A retry finds the answer lost, or old: it gets one.
	h.clk.Add(time.Millisecond)
	burst(other.key)
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusDenied, other.key)
	noUDP(t, a.udp)

	// A clock that was set back doesn't silence the relay.
	h.clk.Add(-time.Minute)
	burst(other.key)
	expectStatus(t, readUDP(t, a.udp), a.mac, relayproto.StatusDenied, other.key)
}
