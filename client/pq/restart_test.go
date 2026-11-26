// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/pqpsk"
	"github.com/team-mirae/subspace/core/wireguard"
)

// A daemon restart (subspace update re-executes the daemon) makes a new
// manager with the node's keys and no PSKs, while the peer still holds the
// one from before. The pair must agree on a new PSK at once, whichever of
// the two holds the lower key: connections into a userspace node wait for
// it (test/mesh: "a daemon restart on a userspace node keeps the
// connections into it").
func TestRestartedNodeGetsAPSKAtOnce(t *testing.T) {
	for _, restartedIsLower := range []bool{true, false} {
		var a, b *Manager
		var sa, sb *pqpsk.Static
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
