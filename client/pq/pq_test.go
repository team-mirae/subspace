// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/pqpsk"
	"github.com/team-mirae/subspace/core/wireguard"
)

type sink struct {
	mu   sync.Mutex
	psks map[wireguard.PublicKey][]wireguard.PresharedKey
}

func (s *sink) install(k wireguard.PublicKey, psk wireguard.PresharedKey, _ bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.psks[k] = append(s.psks[k], psk)
}

func (s *sink) last(k wireguard.PublicKey) (wireguard.PresharedKey, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.psks[k]
	if len(l) == 0 {
		return wireguard.PresharedKey{}, 0
	}
	return l[len(l)-1], len(l)
}

func manager(t *testing.T, clock ...func() time.Time) (*Manager, *pqpsk.Static, *sink) {
	k, _ := wireguard.GeneratePrivateKey(nil)
	st, _ := pqpsk.GenerateStatic(k.Public())
	s := &sink{psks: map[wireguard.PublicKey][]wireguard.PresharedKey{}}
	now := time.Now
	if len(clock) > 0 {
		now = clock[0]
	}
	m, err := newManager(st, netip.MustParseAddrPort("127.0.0.1:0"), s.install, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m, st, s
}

func ep(m *Manager) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), m.Port())
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func TestBothSidesAgree(t *testing.T) {
	a, sa, ka := manager(t)
	b, sb, kb := manager(t)
	// Each knows the other (as from the signed map), both with endpoints:
	// both start an exchange at once; the tie-break must still give one PSK.
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}}})
	b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public(), Endpoints: []netip.AddrPort{ep(a)}}})
	waitFor(t, func() bool {
		pa, na := ka.last(sb.WG)
		pb, nb := kb.last(sa.WG)
		return na > 0 && nb > 0 && pa == pb
	})
	if a.Established(sb.WG).IsZero() || b.Established(sa.WG).IsZero() {
		t.Fatal("not marked established")
	}
}

func TestOneSidedEndpoint(t *testing.T) {
	// Only a knows where b is (b is behind NAT from a's view and vice
	// versa): b learns a's address from a's init and answers there.
	a, sa, ka := manager(t)
	b, sb, kb := manager(t)
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}}})
	b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public()}})
	waitFor(t, func() bool {
		pa, na := ka.last(sb.WG)
		pb, nb := kb.last(sa.WG)
		return na > 0 && nb > 0 && pa == pb && !pa.IsZero()
	})
}

func TestRotationAndExpiry(t *testing.T) {
	clock := time.Now()
	var mu sync.Mutex
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	a, sa, ka := manager(t, now)
	b, sb, _ := manager(t, now)
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}}})
	b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public(), Endpoints: []netip.AddrPort{ep(a)}}})
	waitFor(t, func() bool { _, n := ka.last(sb.WG); return n > 0 })
	first, n0 := ka.last(sb.WG)
	// After the rotation interval the designated initiator rekeys.
	mu.Lock()
	clock = clock.Add(Rotate + RetryEvery)
	mu.Unlock()
	waitFor(t, func() bool { p, n := ka.last(sb.WG); return n > n0 && p != first })

	// b goes away: after MaxPSKAge a installs a random PSK (fail closed).
	b.Close()
	_, n1 := ka.last(sb.WG)
	mu.Lock()
	clock = clock.Add(MaxPSKAge + time.Minute)
	mu.Unlock()
	waitFor(t, func() bool { _, n := ka.last(sb.WG); return n > n1 })
	if !a.Established(sb.WG).IsZero() {
		t.Fatal("expired PSK still marked established")
	}
}

func TestUnknownPeerIgnored(t *testing.T) {
	a, sa, ka := manager(t)
	b, sb, kb := manager(t)
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}}})
	b.SetPeers(nil) // b doesn't know a
	time.Sleep(1500 * time.Millisecond)
	if _, n := kb.last(sa.WG); n != 0 {
		t.Fatal("b installed a PSK for an unknown peer")
	}
	if _, n := ka.last(sb.WG); n != 0 {
		t.Fatal("a completed an exchange b refused")
	}
}
