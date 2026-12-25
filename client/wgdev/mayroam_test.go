// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// A peer's packets move its endpoint to where they come from, unless
// Options.MayRoam says no: then they are taken all the same, and what goes to
// the peer goes on where it went. And Nudge brings the peer along when this
// node moved.
func TestMayRoam(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		var held atomic.Bool
		var b *node
		other := netip.MustParseAddrPort("10.0.0.2:41820")
		oa := Options{MayRoam: func(p wireguard.PublicKey, from netip.AddrPort) bool {
			if p != b.key.Public() {
				t.Error("asked about another peer")
			}
			return !held.Load() || from != other
		}}
		var a *node
		a, b = memPair(t, n, oa, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		var moved atomic.Bool // what b sends comes from its other address
		n.mu.Lock()
		n.via = func(from, to netip.AddrPort, _ []byte) (netip.AddrPort, netip.AddrPort, bool) {
			if from == b.conn.addr && moved.Load() {
				from = other
			}
			if to == other {
				to = b.conn.addr
			}
			return from, to, true
		}
		n.mu.Unlock()
		at := func() netip.AddrPort { return a.dev.Stats()[0].Endpoint }
		say := func(from, to *node) {
			t.Helper()
			from.tun.in <- udpPacket(from.ip, to.ip, []byte("x"))
			if _, ok := deliveredWithin(time.Second, to.tun); !ok {
				t.Fatal("not delivered")
			}
		}
		say(a, b)
		held.Store(true)
		moved.Store(true)
		say(b, a)
		if at() != b.conn.addr {
			t.Fatalf("held, and moved to %v", at())
		}
		// A handshake's response doesn't move it either.
		a.dev.DropSessions(b.key.Public())
		time.Sleep(6 * time.Second)
		say(a, b)
		if at() != b.conn.addr {
			t.Fatalf("a handshake moved it to %v", at())
		}
		held.Store(false)
		say(b, a)
		if at() != other {
			t.Fatalf("not held, and at %v", at())
		}
		before := n.count(a.conn, "keepalive")
		a.dev.Nudge(b.key.Public())
		a.dev.Nudge(wireguard.PublicKey{1})
		if got := n.count(a.conn, "keepalive") - before; got != 1 {
			t.Fatalf("%d keepalives", got)
		}
	})
}
