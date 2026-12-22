// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// A restarted node that may only answer its peer (the map gives it no
// address) gets its PSK from the peer's next Init, at once, also while
// somebody sends it the peer's Inits from before the restart.
func TestRestartedNodeAnswersAmongRecordedInits(t *testing.T) {
	a := &attacked{net2: netOfForm(t, true, true)}
	peer := func(n *simNode, at ...netip.AddrPort) []Peer {
		return []Peer{{WG: n.st.WG, SPK: n.st.Public(), Endpoints: at, RespTag: true, Sealed: true}}
	}
	a.lo.m.SetPeers(peer(a.hi, a.hi.addr))
	a.hi.m.SetPeers(peer(a.lo))
	var tape [][]inFlight // the frames of each Init
	for range 600 {
		a.tick()
		a.collect()
		var init []inFlight
		for _, f := range a.queue {
			if len(f.frame) > keyx.ConfSize+sealedOverhead {
				init = append(init, f)
			}
		}
		if len(init) > 0 {
			tape = append(tape, init)
		}
		a.deliverAll()
		a.advance(time.Second)
	}
	if len(tape) < 15 {
		t.Fatalf("%d Inits in ten minutes", len(tape))
	}
	// (Later, so that all of them are dated too long ago to be new.)
	for range 150 {
		a.second()
	}
	a.restart(1)
	a.lo.m.Renew(a.hi.st.WG)
	_, before := a.hi.sink.last(a.lo.st.WG)
	for n, frames := range tape {
		for _, f := range frames {
			a.deliver(f, elsewhere[0])
		}
		a.tick()
		a.collect()
		a.deliverAll()
		if _, after := a.hi.sink.last(a.lo.st.WG); after > before {
			if !a.agreed() {
				t.Fatal("the restarted node installed a PSK the peer doesn't hold")
			}
			return
		}
		if n == 3 {
			t.Fatalf("no PSK %d s after the peer began the exchange", n)
		}
		a.advance(time.Second)
	}
}

// A daemon restart (subspace update re-executes the daemon) makes a new
// manager with the node's keys and no PSKs, while the peer still holds the
// one from before. The pair must agree on a new PSK at once, whichever of
// the two holds the lower key: connections into a userspace node wait for
// it (test/mesh: "a daemon restart on a userspace node keeps the
// connections into it").
func TestRestartedNodeGetsAPSKAtOnce(t *testing.T) {
	for _, restartedIsLower := range []bool{true, false} {
		var a, b *Manager
		var sa, sb *keyx.Static
		var ka, kb *sink
		var privB wireguard.PrivateKey
		for {
			a, sa, ka, _ = managerWithIdentity(t)
			b, sb, kb, privB = managerWithIdentity(t)
			if (bytes.Compare(sb.WG[:], sa.WG[:]) < 0) == restartedIsLower {
				break
			}
			a.Close()
			b.Close()
		}
		addrB := ep(b)
		a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{addrB}}})
		b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public(), Endpoints: []netip.AddrPort{ep(a)}}})
		waitFor(t, func() bool {
			pa, na := ka.last(sb.WG)
			pb, nb := kb.last(sa.WG)
			return na > 0 && nb > 0 && pa == pb
		})
		before, _ := ka.last(sb.WG)

		// b restarts on the same port with the same keys. (More than a
		// second later: a responder takes one Init a second from a peer.)
		time.Sleep(minInitInterval + 100*time.Millisecond)
		b.Close()
		kb2 := &sink{psks: map[wireguard.PublicKey][]wireguard.PresharedKey{}}
		b2, err := newManager(sb, addrB, kb2.install, nil, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b2.Close)
		if err := b2.SetIdentity(privB); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		b2.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public(), Endpoints: []netip.AddrPort{ep(a)}}})
		ok := false
		for time.Since(start) < 15*time.Second {
			pa, _ := ka.last(sb.WG)
			pb, nb := kb2.last(sa.WG)
			if nb > 0 && pa == pb && pa != before {
				ok = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		took := time.Since(start)
		if !ok {
			t.Fatalf("restarted node holds the lower key=%v: no common PSK %v after its restart", restartedIsLower, took.Round(time.Millisecond))
		}
		if took > 3*time.Second {
			t.Errorf("restarted node holds the lower key=%v: a common PSK took %v after its restart", restartedIsLower, took.Round(time.Millisecond))
		}
		t.Logf("restarted node holds the lower key=%v: common PSK after %v", restartedIsLower, took.Round(time.Millisecond))
	}
}

// Renew replaces a PSK that is fresh, from either side: what the daemon
// calls when the map shows that a peer's daemon restarted.
func TestRenewReplacesAFreshPSK(t *testing.T) {
	a, sa, ka, _ := managerWithIdentity(t)
	b, sb, kb, _ := managerWithIdentity(t)
	// Only a knows where b is, as the higher of a pair where b may only
	// answer (finding #37).
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}}})
	b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public()}})
	agreed := func(not wireguard.PresharedKey) func() bool {
		return func() bool {
			pa, na := ka.last(sb.WG)
			pb, nb := kb.last(sa.WG)
			return na > 0 && nb > 0 && pa == pb && pa != not
		}
	}
	waitFor(t, agreed(wireguard.PresharedKey{}))
	first, _ := ka.last(sb.WG)
	time.Sleep(minInitInterval + 100*time.Millisecond)

	start := time.Now()
	a.Renew(sb.WG)
	waitFor(t, agreed(first))
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("Renew took %v to replace a fresh PSK", took.Round(time.Millisecond))
	}
	// Once is once: the new PSK stays until its rotation.
	second, n := ka.last(sb.WG)
	time.Sleep(1500 * time.Millisecond)
	if again, m := ka.last(sb.WG); again != second || m != n {
		t.Fatalf("Renew kept replacing the PSK (%d installs, then %d)", n, m)
	}
}
