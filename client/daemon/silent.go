// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"time"

	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Kernel WireGuard takes an initiation only if it is dated later than every
// one it took from the peer before, whatever the time is, and it forgets that
// date only with the peer. A peer whose time had been ahead, and is right
// again, is refused until the date has come: for hours, or for good. (The
// userspace datapath has a rule for it: core/wireguard.) The kernel doesn't
// say that it refuses anybody, but it shows: the peer's handshakes stop,
// while its key exchanges, which are dated by the same clock and are the
// daemon's to judge, complete. Then the peer is removed and configured again.
//
// A pair with nothing to say looks the same to the kernel. It loses nothing:
// its last session has ended by then, and it is done once, for a peer
// configured again has received nothing until its next handshake.
const (
	// silentAfter is how old a peer's last handshake is by then: no session
	// is left, and an initiation that is taken has had time to be answered.
	silentAfter = wireguard.RejectAfterTime + 2*wireguard.RekeyTimeout
	// silentAtOnce is how many peers one look configures again: each reads
	// the whole device.
	silentAtOnce = 4
)

// silentPeers is what the datapath last said of each peer, and since when
// its last handshake has been that.
type silentPeers map[wireguard.PublicKey]struct {
	handshake time.Time
	rx        uint64
	since     time.Time
}

// look takes the datapath's stats at now and returns the peers to configure
// again. established is when a peer's last key exchange completed.
func (p silentPeers) look(now time.Time, stats map[wireguard.PublicKey]datapath.Stats, established func(wireguard.PublicKey) time.Time) []wireguard.PublicKey {
	for k := range p {
		if _, ok := stats[k]; !ok {
			delete(p, k)
		}
	}
	var again []wireguard.PublicKey
	for k, st := range stats {
		was, ok := p[k]
		quiet := ok && st.RxBytes == was.rx // (or a handshake may be under way)
		if !ok || !st.LastHandshake.Equal(was.handshake) {
			was.handshake, was.since, quiet = st.LastHandshake, now, false
		}
		was.rx = st.RxBytes
		p[k] = was
		if !quiet || st.RxBytes == 0 || len(again) == silentAtOnce || wireguard.Elapsed(now, was.since) < silentAfter {
			continue
		}
		if at := established(k); at.After(was.since) && wireguard.Elapsed(now, at) < keyx.MaxAge {
			again = append(again, k)
		}
	}
	return again
}

// remakeSilent is the path loop's look for such peers.
func (s *session) remakeSilent(p silentPeers, stats map[wireguard.PublicKey]datapath.Stats, now time.Time) {
	for _, k := range p.look(now, stats, s.pq.Established) {
		s.d.log.Debug("a peer's handshakes stopped while its key exchanges complete; configuring it again", "peer", k.String())
		if err := s.dp.DropSessions(k); err != nil {
			s.d.log.Warn("configuring a silent peer again; applying the map again", "peer", k.String(), "err", err)
			s.retryApplyNow()
			continue
		}
		s.mu.Lock()
		st := stats[k]
		addStats(&st, s.remade[k])
		s.remade[k] = st
		s.mu.Unlock()
	}
}

// addStats adds to a peer's stats what it had before remakeSilent (zero: it
// was not configured again).
func addStats(st *datapath.Stats, before datapath.Stats) {
	st.RxBytes += before.RxBytes
	st.TxBytes += before.TxBytes
	if st.LastHandshake.IsZero() {
		st.LastHandshake = before.LastHandshake
	}
}

// addRemadeLocked adds to the datapath's stats what remakeSilent took from
// them: that a peer was configured again is nothing for the status to show,
// nor for the coordinator to hear of (observed). s.mu is held.
func (s *session) addRemadeLocked(stats map[wireguard.PublicKey]datapath.Stats) {
	for k, before := range s.remade {
		if st, ok := stats[k]; ok {
			addStats(&st, before)
			stats[k] = st
		} else {
			delete(s.remade, k) // no peer any more
		}
	}
}
