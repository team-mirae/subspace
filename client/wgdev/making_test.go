// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// Initiations made at once, one for a packet that waits and one for a new
// PSK: the one the device notes as in flight is the one the handshake
// has the state of, so the response to it is taken. Otherwise the peer is
// tried again only RekeyTimeout later.
func TestInitiationsMadeAtOnce(t *testing.T) {
	n := newMemNet()
	n.via = func(from, to netip.AddrPort, _ []byte) (netip.AddrPort, netip.AddrPort, bool) { return from, to, false }
	a, b := memPair(t, n, Options{}, Options{})
	defer a.dev.Close()
	defer b.dev.Close()
	psk := wireguard.PresharedKey{7}
	p := a.dev.peer(b.key.Public())
	// Something else that wants the peer now and then, as its packets do:
	// one who has made an initiation waits, and another passes.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		spin := func(d time.Duration) {
			for t0 := time.Now(); time.Since(t0) < d; {
			}
		}
		for {
			select {
			case <-stop:
				return
			default:
			}
			p.mu.Lock()
			spin(50 * time.Microsecond)
			p.mu.Unlock()
			spin(20 * time.Microsecond)
		}
	}()
	lost := 0
	const rounds = 1000
	for range rounds {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 4 {
			wg.Go(func() {
				<-start
				p.initiate(initForced)
			})
		}
		close(start)
		wg.Wait()
		p.mu.Lock()
		init := p.pendingInit
		p.mu.Unlock()
		// The peer's answer, from a responder that has seen nothing yet.
		l, err := wireguard.NewLocal(b.key)
		if err != nil {
			t.Fatal(err)
		}
		r := l.NewPeer(a.key.Public())
		r.SetPresharedKey(psk)
		if _, err := l.ConsumeInitiation(init, func(wireguard.PublicKey) *wireguard.Peer { return r }); err != nil {
			t.Fatal(err)
		}
		resp, _, err := r.CreateResponse(1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.hs.ConsumeResponse(resp); err != nil {
			lost++
		}
	}
	if lost != 0 {
		t.Fatalf("the response to the initiation in flight was refused in %d of %d rounds", lost, rounds)
	}
}
