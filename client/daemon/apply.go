// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/meshdns"
	"github.com/team-mirae/subspace/client/pq"
	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/wireguard"
)

// A map that couldn't be applied in full is applied again after
// applyRetryMin, then after twice as long each time, up to applyRetryMax.
// Failed closed, the limit is applyRetryClosed: what failed then may be the
// removal of every peer.
const (
	applyRetryMin    = 2 * time.Second
	applyRetryMax    = 5 * time.Minute
	applyRetryClosed = 30 * time.Second
)

// applyTimes are those for one session (tests shorten them; a zero value
// is the constant).
type applyTimes struct {
	first, most, closed time.Duration
}

func (t applyTimes) orDefault() applyTimes {
	if t.first <= 0 {
		t.first = applyRetryMin
	}
	if t.most <= 0 {
		t.most = applyRetryMax
	}
	if t.closed <= 0 {
		t.closed = applyRetryClosed
	}
	return t
}

// apply makes m, a verified map, the session's map and configures the
// datapath, the relays, the PQ exchange and the DNS stub from it.
func (s *session) apply(m *api.NetMap) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = ""
	s.applyLocked(m)
}

// reapply applies the session's map again: what failed the last time is
// tried again, and what depends on this machine's own state (its
// addresses) is worked out anew.
func (s *session) reapply() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.netmap != nil {
		s.applyLocked(s.netmap)
	}
}

// failClosed replaces the session's map with its closed form (closedMap),
// whatever its lease says: the coordinator rejected the node. Once it is in
// place, another call changes nothing.
func (s *session) failClosed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.netmap == nil || !s.lapsed {
		s.applyLocked(closedMap(s.netmap, time.Now()))
	}
}

// expireLease applies the closed form of the session's map if its lease
// has run out and that hasn't been done yet, and reports whether it did.
// Check and apply are one step under the lock: a map that arrived in
// between is not replaced by the closed form of the one before it.
func (s *session) expireLease(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.netmap == nil || s.lapsed || s.leaseValidLocked(now) {
		return false
	}
	s.d.log.Warn("network map lease expired; removing all peers until the coordinator answers")
	s.applyLocked(closedMap(s.netmap, s.netmap.LeaseExpires))
	return true
}

// leaseValidLocked reports whether the lease of the session's map still
// runs. It is over when either clock says so: the wall clock has reached
// the map's LeaseExpires, or as much time as the lease had left when the
// map arrived has passed on the monotonic clock. A wall clock set back
// (by hand, by a bad time source) used to keep a lapsed lease alive for as
// long as it was wrong, and with it peers the coordinator may have revoked
// since (finding #126). s.mu is held.
func (s *session) leaseValidLocked(now time.Time) bool {
	return s.netmap != nil && now.Before(s.netmap.LeaseExpires) && wireguard.Elapsed(now, s.leaseAt) < s.leaseLeft
}

// leaseEndLocked is when the lease of the session's map is over as things
// stand, for whoever sets a timer for it. s.mu is held.
func (s *session) leaseEndLocked(now time.Time) time.Time {
	return now.Add(s.leaseLeft - wireguard.Elapsed(now, s.leaseAt))
}

// applyLocked is apply with s.mu held.
//
// Each step that configures the system reports whether it worked. What
// didn't is remembered, shown in status, and tried again from the
// maintenance loop after a wait that doubles (retryApply): a step that
// failed used to be a line in the log and then nothing until the next map,
// up to half a lease away, and a failed-closed map whose peers couldn't be
// removed left them in place (finding #112).
func (s *session) applyLocked(m *api.NetMap) {
	now := time.Now()
	if m != s.netmap {
		// Another map: its lease runs from now, by both clocks.
		s.netmap, s.leaseAt, s.leaseLeft = m, now, m.LeaseExpires.Sub(now)
	}
	live := s.leaseValidLocked(now)
	open := live && !m.Quarantined // peers and relays are configured
	s.lapsed = !live
	var failed []string
	fail := func(what string, err error) {
		failed = append(failed, what+": "+err.Error())
	}

	// Everything a map says about addresses is held to the mesh's ranges,
	// and those to being private: each address becomes a route into the
	// tunnel, and one outside them would take traffic that was never the
	// mesh's (finding #111).
	ranges := meshRanges(m.MeshRanges)
	inMesh := func(a netip.Addr) bool {
		return a.IsValid() && slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	var outside []string // what the map names that is not in the mesh
	switch {
	case !m.Self.MeshIP4.IsValid() || m.Self.MeshIP4 == s.addr:
	case !inMesh(m.Self.MeshIP4):
		outside = append(outside, "this node's address "+m.Self.MeshIP4.String())
	default:
		if err := s.dp.SetAddress(m.Self.MeshIP4); err != nil {
			fail("setting the mesh address", err)
		} else {
			s.addr = m.Self.MeshIP4
		}
	}
	// The mesh's ranges go to the tunnel whatever follows (finding #28).
	if len(ranges) > 0 {
		if err := s.dp.SetMeshRanges(ranges); err != nil {
			fail("routing the mesh ranges to the tunnel", err)
		}
	}
	var peers []datapath.Peer
	var pqPeers []pq.Peer
	keep := map[wireguard.PublicKey]bool{}
	cands := map[relaynet.Key][]netip.AddrPort{}
	byKey := map[wireguard.PublicKey]string{}
	// Behind NAT (no public address on this host), keep mappings open so
	// peers can keep reaching us (spec §8 NAT traversal).
	var keepalive time.Duration
	if behindNAT(localEndpoints(s.dp.Port())) {
		keepalive = 25 * time.Second
	}
	if open {
		for _, p := range m.Peers {
			var pk wireguard.PublicKey
			copy(pk[:], p.WGPublicKey)
			var allowed []netip.Prefix
			for _, a := range []netip.Addr{p.MeshIP4, p.MeshIP6} {
				switch {
				case !a.IsValid():
				case !inMesh(a):
					outside = append(outside, "peer "+p.NodeID+"'s address "+a.String())
				default:
					allowed = append(allowed, netip.PrefixFrom(a, a.BitLen()))
				}
			}
			if len(allowed) == 0 {
				continue // a peer with no address in the mesh is no peer
			}
			keep[pk] = true
			byKey[pk] = p.NodeID
			eps := usableEndpoints(p.Endpoints, ranges)
			best := pickEndpoint(eps, m.Self.PublicAddr, localPrefixes())
			cands[relaynet.Key(pk)] = append([]netip.AddrPort{best}, eps...)
			peers = append(peers, datapath.Peer{PublicKey: pk, PSK: s.pskFor(pk), AllowedIPs: allowed, Keepalive: keepalive})
			// The relay path for PQ messages first: it works whenever a relay
			// does; direct addresses follow.
			pqEps := []netip.AddrPort{s.paths.Virtual(relaynet.Key(pk), relaynet.VirtualPQPort)}
			for _, e := range eps {
				if p.PQPort != 0 {
					pqEps = append(pqEps, netip.AddrPortFrom(e.Addr(), p.PQPort))
				}
			}
			pqPeers = append(pqPeers, pq.Peer{WG: pk, SPK: p.MLKEMStatic, Endpoints: pqEps, AuthInit: pqAuthInit(p.ClientVersion)})
		}
	}
	for k := range s.psks {
		if !keep[k] {
			delete(s.psks, k)
		}
	}
	s.byKey = byKey
	s.paths.SetPeers(cands)
	for i := range peers {
		peers[i].Endpoint = s.paths.Initial(relaynet.Key(peers[i].PublicKey))
	}
	if open {
		s.rel.Update(m.Relays, m.Tickets)
	} else {
		s.rel.Update(nil, nil)
	}
	if s.fwd != nil {
		fk := map[relaynet.Key]bool{}
		for k := range keep {
			fk[relaynet.Key(k)] = true
		}
		s.fwd.Retain(fk)
	}
	if err := s.dp.SetPeers(peers); err != nil {
		fail("configuring the peers", err)
	}
	if err := s.dp.SetInbound(m.Inbound); err != nil {
		fail("configuring the filter", err)
	}
	s.pq.SetPeers(pqPeers)
	s.mapErr = ""
	if len(outside) > 0 {
		// Said once per set, and shown in status: a coordinator that sends
		// such a map is broken, or not the coordinator.
		if said := strings.Join(outside, ", "); said != s.outsideSaid {
			s.d.log.Error("the network map names addresses outside the mesh's private ranges; they are ignored", "ranges", ranges, "addresses", said)
			s.outsideSaid = said
		}
		s.mapErr = "the network map names addresses outside the mesh's private ranges, which are ignored: " + strings.Join(outside, ", ")
	}
	// The names the mesh's search domains made resolvable are remembered
	// from the last map that was live. Failed closed (the lease over, the
	// node quarantined or rejected) they are answered NXDOMAIN by the stub
	// instead of going, as bare names, to the system's own resolvers, where
	// whoever answers for the local network could name an address of their
	// own for them (finding #111).
	if open {
		s.closedNames = meshdns.ShortNames(m)
	}
	if s.dns != nil && m.MeshDomain != "" {
		// Failed closed, the stub keeps the mesh domain but has no names
		// in it: a stale answer would point at an address with no peer.
		dm := m
		if !open && len(m.DNS) > 0 {
			c := *m
			c.DNS = nil
			dm = &c
		}
		if open {
			s.dns.SetClosedNames(nil)
		} else {
			s.dns.SetClosedNames(s.closedNames)
		}
		s.dns.Update(dm)
		if key := s.dnsWant(m); key != s.dnsKey {
			if err := s.installDNS(m); err != nil {
				if err.Error() != s.dnsSaid {
					s.d.log.Warn("installing the DNS hook", "method", s.dnsHook.Name(), "err", err)
					s.dnsSaid = err.Error()
				} else {
					s.d.log.Debug("installing the DNS hook", "method", s.dnsHook.Name(), "err", err)
				}
				s.dnsErr = err.Error()
				failed = append(failed, "") // tried again with the rest; dnsErr says why
			} else {
				s.dnsKey, s.dnsErr, s.dnsSaid = key, "", ""
			}
		}
	}
	s.applied(failed, !open, now)
	poke(s.sshPoke)
	poke(s.maintPoke)
}

// applied records how an apply went: which steps failed (an empty entry is
// one that says so elsewhere), and when to try again. s.mu is held.
func (s *session) applied(failed []string, closed bool, now time.Time) {
	steps := len(failed)
	said := strings.Join(slices.DeleteFunc(failed, func(f string) bool { return f == "" }), "; ")
	if steps == 0 {
		if s.applyTries > 0 {
			s.d.log.Info("the network map is applied in full now")
		}
		s.applyErr, s.applySaid, s.applyTries, s.applyRetryAt = "", "", 0, time.Time{}
		return
	}
	times := s.applyTimes.orDefault()
	most := times.most
	if closed {
		most = times.closed
	}
	wait := min(times.first<<min(s.applyTries, 16), most)
	s.applyTries++
	s.applyRetryAt = now.Add(wait)
	s.applyErr = ""
	if said != "" {
		s.applyErr = "the network map is not applied in full (trying again): " + said
		// Each distinct failure once at this level, not once per try.
		if said != s.applySaid {
			s.d.log.Error("the network map is not applied in full; trying again", "failed", said, "in", wait)
			s.applySaid = said
		} else {
			s.d.log.Debug("the network map is not applied in full; trying again", "failed", said, "in", wait)
		}
	}
}
