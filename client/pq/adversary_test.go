// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"math/rand/v2"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// inFlight is a frame between the two nodes of an attacked pair.
type inFlight struct {
	to    int // 0 lo, 1 hi
	relay bool
	frame []byte
}

// attacked is a pair whose traffic someone on the path has in hand: every
// frame waits in queue until a step of the attack delivers, drops, copies or
// replays it.
type attacked struct {
	*net2
	queue []inFlight
	seen  []inFlight // the last frames that went by, for replays
	psks  [2][]wireguard.PresharedKey
}

var elsewhere = [...]netip.AddrPort{netip.MustParseAddrPort("203.0.113.66:4000"), netip.MustParseAddrPort("192.0.2.1:999"), netip.MustParseAddrPort("192.0.2.2:999")}

func (a *attacked) nodes() [2]*simNode { return [2]*simNode{a.lo, a.hi} }

// collect moves what the nodes sent into the queue.
func (a *attacked) collect() {
	a.mu.Lock()
	sent := a.sent
	a.sent = [2][]wire{}
	a.mu.Unlock()
	for from, ws := range sent {
		for _, w := range ws {
			f := inFlight{to: 1 - from, relay: w.to == a.virt[1-from], frame: w.frame}
			if !f.relay && w.to != a.nodes()[1-from].addr {
				continue // to an address nobody is at (one the attacker sent from)
			}
			a.queue = append(a.queue, f)
			a.seen = append(a.seen, f)
			if len(a.seen) > 64 {
				a.seen = a.seen[1:]
			}
		}
	}
}

// deliver hands f to the node it is for, from the peer's address or from
// another one.
func (a *attacked) deliver(f inFlight, from netip.AddrPort) {
	n := a.nodes()[f.to]
	switch {
	case from.IsValid():
		n.arrive(f.frame, from)
	case f.relay:
		inject(n.m, f.frame, a.virt[1-f.to])
	default:
		n.arrive(f.frame, a.nodes()[1-f.to].addr)
	}
	a.collect()
}

func (a *attacked) deliverAll() {
	for i := 0; len(a.queue) > 0; i++ {
		if i > 5000 {
			a.t.Fatal("messages still in flight after 5000 deliveries")
		}
		f := a.queue[0]
		a.queue = a.queue[1:]
		a.deliver(f, netip.AddrPort{})
	}
}

// second lets a second pass with nobody in the way.
func (a *attacked) second() {
	a.tick()
	a.collect()
	a.deliverAll()
	a.advance(time.Second)
}

// step is one move of the attacker (or of the pair).
func (a *attacked) step(b byte) {
	arg := int(b >> 4)
	switch b & 15 {
	case 0, 1:
		a.advance(time.Duration(arg+1) * 250 * time.Millisecond)
		a.tick()
		a.collect()
		a.deliverAll()
	case 2, 3:
		a.advance(time.Duration(arg+1) * 250 * time.Millisecond)
		a.tick()
		a.collect()
	case 4, 5:
		if len(a.queue) > 0 {
			i := arg % len(a.queue)
			f := a.queue[i]
			a.queue = append(a.queue[:i:i], a.queue[i+1:]...)
			a.deliver(f, netip.AddrPort{})
		}
	case 6:
		if len(a.queue) > 0 {
			i := arg % len(a.queue)
			a.queue = append(a.queue[:i:i], a.queue[i+1:]...)
		}
	case 7:
		for _, f := range append([]inFlight(nil), a.queue...) {
			a.deliver(f, elsewhere[arg%len(elsewhere)])
		}
	case 8:
		for i := range 4 {
			if k := len(a.seen) - 1 - arg*4 - i; k >= 0 {
				a.deliver(a.seen[k], netip.AddrPort{})
			}
		}
	case 9:
		for i := range 4 {
			if k := len(a.seen) - 4 - arg*4 + i; k >= 0 {
				a.deliver(a.seen[k], elsewhere[arg%len(elsewhere)])
			}
		}
	case 10:
		x := a.nodes()
		x[arg&1].m.Renew(x[1-arg&1].st.WG)
	case 11:
		a.nodes()[arg&1].m.KickAll()
	case 12:
		a.queue = nil
	case 13:
		for range arg + 1 {
			a.second()
		}
	case 14:
		// Nothing gets through one way for a while.
		for range 2 * (arg + 1) {
			a.advance(time.Second)
			a.tick()
			a.collect()
			for i := 0; len(a.queue) > 0 && i < 1000; i++ {
				f := a.queue[0]
				a.queue = a.queue[1:]
				if f.to == arg&1 {
					a.deliver(f, netip.AddrPort{})
				}
			}
		}
	case 15:
		switch arg {
		case 0, 1:
			a.restart(arg)
		case 2, 3, 4, 5:
			a.setClock(arg&1, time.Duration(arg)*30*time.Second)
		case 6, 7:
			a.nodes()[arg&1].m.Seen(a.nodes()[1-arg&1].st.WG)
		default:
			a.forge(arg - 7)
		}
	}
}

// restart is a daemon that starts over: the same keys, nothing else.
func (a *attacked) restart(i int) {
	n, peer := a.nodes()[i], a.nodes()[1-i]
	old := n.m
	old.mu.Lock()
	p := old.peers[peer.st.WG].Peer
	key := wireguard.PrivateKey(old.wgPriv.Bytes())
	via, isRelay, before, unsealed := old.via, old.isRelay, old.before, old.unsealed
	old.mu.Unlock()
	old.Close()
	m, err := newManager(n.st, netip.MustParseAddrPort("127.0.0.1:0"), n.sink.install, nil, n.now)
	if err != nil {
		a.t.Fatal(err)
	}
	a.t.Cleanup(m.Close)
	m.mu.Lock()
	m.manual, m.before, m.unsealed = true, before, unsealed
	m.mu.Unlock()
	m.SetVia(via)
	m.SetIsRelay(isRelay)
	if err := m.SetIdentity(key); err != nil {
		a.t.Fatal(err)
	}
	m.SetPeers([]Peer{p})
	remember(a.t, m)
	n.m = m
}

// setClock puts a node's wall clock forward, up to ten minutes in all. (Not
// back: until its clock has caught up with the last Init it sent, a node's
// Inits are replays to its peer, as they should be, and the pair waits for
// the peer's.)
func (a *attacked) setClock(i int, d time.Duration) {
	n := a.nodes()[i]
	n.mu.Lock()
	defer n.mu.Unlock()
	n.slept = min(n.slept+d, 10*time.Minute)
}

// forge puts fragments nobody made ahead of the frames in flight: for the
// place of each, under the id of its message, from the address it comes
// from.
func (a *attacked) forge(n int) {
	for _, f := range append([]inFlight(nil), a.queue...) {
		for i := range n {
			bad := f
			bad.frame = bytes.Clone(f.frame)
			bad.frame[len(bad.frame)-1-i] ^= 0x55
			a.deliver(bad, netip.AddrPort{})
		}
	}
}

func (a *attacked) installed(i int) []wireguard.PresharedKey {
	x := a.nodes()
	x[i].sink.mu.Lock()
	defer x[i].sink.mu.Unlock()
	return append([]wireguard.PresharedKey(nil), x[i].sink.psks[x[1-i].st.WG]...)
}

var makeNet sync.Mutex

// netOfForm is newNet for a pair of its own form, whatever allTagged and
// allSealed say: for tests that run in parallel.
func netOfForm(t *testing.T, tagged, sealed bool) *net2 {
	makeNet.Lock()
	defer makeNet.Unlock()
	was, wasSealed := allTagged, allSealed
	defer func() { allTagged, allSealed = was, wasSealed }()
	allTagged, allSealed = tagged, sealed
	return newNet(t, nil)
}

// attackPair runs moves against a pair of the forms the first byte says,
// and checks what must hold whoever is on the path: once they are gone the
// pair agrees within what its backoff allows and goes on rotating, and no
// PSK is ever replaced by an older one. It returns how long the pair took to
// agree again.
func attackPair(t *testing.T, moves []byte) time.Duration {
	needSleepClock(t)
	kind := byte(0)
	if len(moves) > 0 {
		kind, moves = moves[0], moves[1:]
	}
	a := &attacked{net2: netOfForm(t, kind&1 != 0, kind&3 == 3)}
	if kind&3 == 3 && kind&12 == 4 {
		a.lo.m.unsealed, a.hi.m.peers[a.lo.st.WG].Sealed = true, false
	}
	if kind&3 == 3 && kind&12 == 8 {
		a.hi.m.unsealed, a.lo.m.peers[a.hi.st.WG].Sealed = true, false
	}
	for _, b := range moves[:min(len(moves), 300)] {
		a.step(b)
	}
	// The attacker is gone, and with it what it held back.
	a.queue = nil
	// (A PSK from before, about to end, is no agreement to go on with.)
	fresh := func() bool {
		return a.agreed() && a.lo.now().Sub(a.lo.m.Established(a.hi.st.WG)) <= Rotate+lateStart
	}
	el := time.Duration(0)
	for ; !fresh(); el += time.Second {
		if el > maxRetryEvery+time.Minute {
			t.Fatalf("no common PSK %v after the attack ended", el)
		}
		a.second()
	}
	for i := range 150 {
		a.second()
		if !a.agreed() {
			t.Fatalf("the ends disagree %d s after they agreed, with nobody in the way", i)
		}
	}
	l, h := a.installed(0), a.installed(1)
	last := -1
	for i, p := range l {
		for j, q := range h {
			if p != q {
				continue
			}
			if j <= last {
				t.Fatalf("PSK %d of the lower end is %d of the higher, after %d: an older one replaced a newer one", i, j, last)
			}
			last = j
		}
	}
	return el
}

// FuzzPairUnderAttack: see attackPair.
func FuzzPairUnderAttack(f *testing.F) {
	for i := range 16 { // every value of the bits attackPair reads the form from
		f.Add(randomMoves(1, uint64(i)))
	}
	f.Fuzz(func(t *testing.T, moves []byte) {
		t.Parallel() // the seeds; it says nothing while fuzzing
		attackPair(t, moves)
	})
}

func randomMoves(seed, i uint64) []byte {
	rng := rand.New(rand.NewPCG(seed, i))
	moves := make([]byte, 20+rng.IntN(200))
	for j := range moves {
		moves[j] = byte(rng.Uint32())
	}
	moves[0] = byte(i)
	return moves
}
