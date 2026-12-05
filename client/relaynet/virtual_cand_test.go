// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net/netip"
	"testing"
)

// A peer that lists another peer's virtual relay address among its own
// candidates (and this node's public address, so it looks to be behind the
// same NAT) does not get it used as its endpoint: what this node sends it
// would go through the relay to the other peer.
func TestVirtualAddressIsNoCandidate(t *testing.T) {
	var p *Paths
	p = NewPaths(nil, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	var mKey, bKey Key
	mKey[0], bKey[0] = 1, 2
	public := netip.MustParseAddr("203.0.113.5")
	vb := p.Virtual(bKey, VirtualWGPort)
	p.SetLocal(Local{Public: []netip.Addr{public}, Subnets: []netip.Prefix{netip.MustParsePrefix("192.168.1.10/24")}})
	p.SetPeers(map[Key][]netip.AddrPort{
		mKey: {netip.AddrPortFrom(public, 9), vb},
		bKey: nil,
	})
	if who, ok := p.PeerOf(p.Initial(mKey)); ok && who == bKey {
		t.Fatal("another peer's virtual address became the endpoint")
	}
	p.mu.Lock()
	c := p.peers[mKey].cands
	p.mu.Unlock()
	for _, a := range c {
		if IsVirtual(a) {
			t.Fatalf("a virtual address among the candidates: %v", c)
		}
	}
}
