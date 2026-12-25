// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"net/netip"
	"testing"
	"time"
)

// A relay names the sender of what it delivers. A peer's authenticated
// message that a relay delivers as another peer's does not make that other
// peer's relay address the peer's: its later relayed frames would go
// through the relay addressed to the other peer.
func TestRelayCannotMoveAPeersRelayAddress(t *testing.T) {
	n := newNet(t, nil)
	n.direct = func(int) bool { return false }
	n.establish()
	viaRelay := func() netip.AddrPort {
		n.lo.m.mu.Lock()
		defer n.lo.m.mu.Unlock()
		return n.lo.m.peers[n.hi.st.WG].viaRelay
	}
	if got := viaRelay(); got != n.virt[1] {
		t.Fatalf("relay address before: %v, want %v", got, n.virt[1])
	}

	// hi starts an exchange; the relay delivers its Init to lo as from a
	// third peer's relay address.
	other := netip.MustParseAddrPort("[fd73:7562:7370::3]:2")
	n.hi.m.Renew(n.lo.st.WG)
	var sent []wire
	for i := 0; i < 30 && len(sent) == 0; i++ {
		n.advance(time.Second)
		n.tick(n.hi)
		n.mu.Lock()
		sent = n.sent[1]
		n.sent[1] = nil
		n.mu.Unlock()
	}
	injected := 0
	for _, w := range sent {
		if w.to == n.virt[0] {
			inject(n.lo.m, w.frame, other)
			injected++
		}
	}
	if injected == 0 {
		t.Fatal("hi sent nothing through the relay")
	}
	if got := viaRelay(); got != n.virt[1] {
		t.Fatalf("a relabelled message moved the peer's relay address to %v", got)
	}
}
