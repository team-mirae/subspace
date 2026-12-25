// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// Where a relay carried the key exchange of a pair without a session, the
// first handshake goes through it as well, not to each direct candidate
// before, and the search for a direct path begins with it.
func TestHandshakeBeginsWhereTheExchangeWasAnswered(t *testing.T) {
	c := aps("203.0.113.7:41820", "203.0.113.7:50123")
	start := func(relays ...string) *sim {
		s := newSim(t, c, relays...)
		s.p.punches = true
		return s
	}
	s := start("aws")
	ep, ok := s.p.AnsweredByRelay(s.k, s.now)
	if !ok || ep != s.virt() {
		t.Fatalf("got %v, %v; want the peer's relay address", ep, ok)
	}
	s.st.Endpoint = ep
	if got := s.p.probeTargets(s.now)[s.k]; len(got) != len(c) {
		t.Fatalf("candidates probed at once: %v, want %v", got, c)
	}
	s.tick(true, false)
	if len(s.moves) != 0 {
		t.Fatalf("the handshake was taken off the relay after a second: %v", s.moves)
	}
	s.handshake()
	for range 60 {
		s.tick(true, true)
	}
	if len(s.moves) != 0 || s.pp().good != s.virt() {
		t.Fatalf("moves %v, good %v: want it to stay on the relay that works", s.moves, s.pp().good)
	}
	if _, ok := s.p.AnsweredByRelay(s.k, s.now); ok {
		t.Fatal("a change for a peer that is on the relay already")
	}

	// If the relay doesn't carry WireGuard, the candidates get their turn as
	// after any relay.
	s = start("aws")
	s.st.Endpoint, _ = s.p.AnsweredByRelay(s.k, s.now)
	s.run(40, 5)
	if len(s.moves) == 0 || s.moves[0] != c[0] {
		t.Fatalf("moves %v, want the first candidate after a relay that carries nothing", s.moves)
	}

	for name, s := range map[string]*sim{
		"a session's endpoint is changed": func() *sim {
			s := start("aws")
			s.handshake()
			return s
		}(),
		"a node that can't look for a direct path is put on a relay": func() *sim {
			s := start("aws")
			s.p.punches = false
			return s
		}(),
		"a relay that isn't there is chosen": start(),
	} {
		if ep, ok := s.p.AnsweredByRelay(s.k, s.now); ok {
			t.Errorf("%s: %v", name, ep)
		}
	}
	if _, ok := start("aws").p.AnsweredByRelay(Key{77}, time.Now()); ok {
		t.Error("an endpoint for a peer that isn't one")
	}

	// A session that ended long ago is none.
	s = start("aws")
	s.handshake()
	s.now = s.now.Add(wireguard.RejectAfterTime + time.Second)
	if ep, ok := s.p.AnsweredByRelay(s.k, s.now); !ok || ep != s.virt() {
		t.Fatalf("after the session: %v, %v", ep, ok)
	}
}

// A peer that answers no probes (kernel WireGuard) gets from the relay to its
// direct address by copies alone. When it begins on the relay, because that
// answered the exchange, its last candidate has a copy within seconds too.
func TestCopiesTakeEveryCandidateFirst(t *testing.T) {
	c := aps("203.0.113.7:41820", "198.51.100.7:41820", "10.8.0.7:41820", "10.7.0.7:41820")
	for i, works := range c {
		s := newSim(t, c, "aws")
		s.p.punches = true
		s.m.relays["aws"].udpOK = time.Now()
		s.p.SetPeerInfo(map[Key]PeerInfo{s.k: {NoPunch: true}})
		ep, ok := s.p.AnsweredByRelay(s.k, s.now)
		if !ok {
			t.Fatal("the relay's answer changed nothing")
		}
		s.st.Endpoint = ep
		s.handshake()
		sec := 0
		for ; sec < 300; sec++ {
			_, also, _ := s.p.relayFor(s.k, true, s.now)
			if also == works {
				break
			}
			s.tick(true, true)
		}
		if sec > i+1 {
			t.Errorf("candidate %d of %d gets its first copy after %d s", i+1, len(c), sec)
		}
	}
}
