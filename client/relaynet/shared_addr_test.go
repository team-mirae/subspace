// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// Two nodes behind one NAT are both given its public address as a guess.
// The one that holds the port works there; the other's handshakes to it go
// unanswered (the first node can't use them), and they used to count as
// unanswered sends to the first, which was moved off a path that worked
// (R10-06). Sends there now count per peer, initiations told apart by mac1.
func TestSharedAddressSendsCountPerPeer(t *testing.T) {
	m := managerWith(t, "aws")
	var p *Paths
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	self, _ := wireguard.GeneratePrivateKey(nil)
	privA, _ := wireguard.GeneratePrivateKey(nil)
	privB, _ := wireguard.GeneratePrivateKey(nil)
	a, b := Key(privA.Public()), Key(privB.Public())
	x := ap("203.0.113.7:41820")
	p.SetPeers(map[Key][]netip.AddrPort{a: {x}, b: {x}})

	local, err := wireguard.NewLocal(self)
	if err != nil {
		t.Fatal(err)
	}
	initA, err := local.NewPeer(privA.Public()).CreateInitiation(1)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1_800_000_000, 0)
	stats := map[Key]PeerStats{
		a: {Endpoint: x, LastHandshake: now, RxBytes: 100, TxBytes: 100},
		b: {Endpoint: x, LastHandshake: now, RxBytes: 100, TxBytes: 100},
	}
	p.Evaluate(stats, now)
	p.Evaluate(stats, now)
	var movedA, movedB bool
	for i := range 60 {
		now = now.Add(time.Second)
		if i%5 == 0 {
			p.noteSent(x, initA, now)
		}
		for k, ep := range p.Evaluate(stats, now) {
			st := stats[k]
			st.Endpoint = ep
			stats[k] = st
			if k == a {
				movedA = true
			} else {
				movedB = true
			}
		}
	}
	if movedB {
		t.Fatalf("an idle peer was moved by another's handshakes to a shared address (now at %v)", stats[b].Endpoint)
	}
	if !movedA {
		t.Fatal("the peer whose handshakes went unanswered was not moved")
	}

	// The socket's view per peer: a datagram that isn't an initiation
	// counts for the address alone.
	if got := p.sentTo(b, x, true); !got.IsZero() {
		t.Fatalf("an initiation for one peer counted for the other (%v)", got)
	}
	p.noteSent(x, []byte{4, 0, 0, 0}, now)
	if got := p.sentTo(b, x, true); !got.IsZero() {
		t.Fatal("a transport datagram counted for a peer sharing the address")
	}
	if got := p.sentTo(b, x, false); !got.Equal(now) {
		t.Fatal("a send to an address one peer is at was not counted")
	}
}
