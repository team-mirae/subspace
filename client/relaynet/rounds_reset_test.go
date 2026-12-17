// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"slices"
	"testing"
	"time"
)

// A punch call from a peer that starts its search over (after a silence
// longer than any wait between rounds) starts this node's rounds over too;
// calls that are the peer's rounds going on change nothing, so two nodes
// without a direct path don't keep each other at the first wait.
func TestCallAfterSilenceStartsRoundsOver(t *testing.T) {
	c := aps("203.0.113.7:41820")
	s := newSim(t, c, "aws")
	s.p.mu.Lock()
	s.p.peers[s.k].mode = ModeRelay
	s.p.mu.Unlock()
	now := time.Unix(1_800_000_000, 0)
	start := now
	// rounds asks every 30 s for d, with a call from the peer at the
	// seconds in calls; it returns the seconds at which the peer was probed.
	rounds := func(d time.Duration, calls ...int) (at []int) {
		for end := now.Add(d); now.Before(end); now = now.Add(30 * time.Second) {
			if slices.Contains(calls, int(now.Sub(start)/time.Second)) {
				s.p.called(s.k, now)
			}
			if s.p.probeTargets(now)[s.k] != nil {
				at = append(at, int(now.Sub(start)/time.Second))
			}
		}
		return at
	}
	// The peer's first call ever, with its rounds going on (30 s, 1 m,
	// 2 m, then every 5 m): only the first starts anything over.
	if got, want := rounds(20*time.Minute, 0, 30, 90, 210, 510, 810, 1110), []int{0, 30, 90, 210, 510, 810, 1110}; !slices.Equal(got, want) {
		t.Fatalf("calls with the rounds: probed at %v s, want %v", got, want)
	}
	// The peer's calls stop for longer than any wait (its last was at
	// 1110 s), then one comes: the rounds, due every 5 m, start over.
	start = now
	if got, want := rounds(11*time.Minute, 420), []int{210, 420, 450, 510, 630}; !slices.Equal(got, want) {
		t.Fatalf("call after silence: probed at %v s, want %v", got, want)
	}
}

// A round with nothing to send (no candidates, its call owed until the peer
// is heard) doesn't make the next wait longer.
func TestOwedRoundDoesNotBackOff(t *testing.T) {
	s := newSim(t, nil, "aws")
	s.p.mu.Lock()
	pp := s.p.peers[s.k]
	pp.mode, pp.relay = ModeRelay, "aws"
	s.p.punches = true
	s.p.info[s.k] = PeerInfo{Call: true}
	s.p.mu.Unlock()
	now := time.Unix(1_800_000_000, 0)
	for range 10 {
		if r := s.p.rounds(now); len(r) != 0 {
			t.Fatalf("a round went out with nothing to send: %+v", r)
		}
		now = now.Add(30 * time.Second)
	}
	s.p.mu.Lock()
	defer s.p.mu.Unlock()
	if pp.probeStep != 0 || !pp.callOwed {
		t.Fatalf("after rounds with nothing sent: step %d, owed %v", pp.probeStep, pp.callOwed)
	}
}

// Leaving the relay clears the waits between copies as well as rounds.
func TestLeavingRelayResetsCopies(t *testing.T) {
	s := newSim(t, aps("203.0.113.7:41820"), "aws")
	s.p.mu.Lock()
	pp := s.p.peers[s.k]
	pp.mode, pp.copyStep, pp.copyAt = ModePunched, 3, time.Unix(1_900_000_000, 0)
	s.p.mu.Unlock()
	s.p.rounds(time.Unix(1_800_000_000, 0))
	s.p.mu.Lock()
	defer s.p.mu.Unlock()
	if pp.copyStep != 0 || !pp.copyAt.IsZero() {
		t.Fatalf("copies after leaving the relay: step %d at %v", pp.copyStep, pp.copyAt)
	}
}
