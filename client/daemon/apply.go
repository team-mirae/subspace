// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/filter"
	"github.com/team-mirae/subspace/client/meshdns"
	"github.com/team-mirae/subspace/client/pq"
	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/release"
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

// natKeepalive is WireGuard's persistent keepalive toward a peer that may
// open connections to this node while it is behind NAT.
const natKeepalive = 25 * time.Second

// natted reports whether this host is behind NAT: none of its addresses is
// public.
func (s *session) natted() bool {
	if s.behindNAT != nil {
		return s.behindNAT()
	}
	return behindNAT(localEndpoints(s.dp.Port()))
}

// opensHere reports, for the peers of a map, whether the map lets a peer
// open connections to this node: an inbound rule names it, or has one of
// its mesh addresses among its sources.
func opensHere(m *api.NetMap) func(p *api.Peer) bool {
	ids := map[string]bool{}
	single := map[netip.Addr]bool{}
	var wide []netip.Prefix
	for _, r := range m.Inbound {
		if r.Peer != "" {
			ids[r.Peer] = true
		}
		for _, src := range r.Sources {
			if src.IsSingleIP() {
				single[src.Addr()] = true
			} else if src.IsValid() {
				wide = append(wide, src)
			}
		}
	}
	return func(p *api.Peer) bool {
		if ids[p.NodeID] {
			return true
		}
		for _, a := range []netip.Addr{p.MeshIP4, p.MeshIP6} {
			if a.IsValid() && (single[a] || slices.ContainsFunc(wide, func(w netip.Prefix) bool { return w.Contains(a) })) {
				return true
			}
		}
		return false
	}
}

// peerSince reports whether a peer's client is release since or later, or
// a build made after one (vX.Y.Z-N-g<commit>), going by the version the map
// has for it. What a release brought is used with a peer only then: a
// version that is unknown (not reported since the coordinator started;
// never sent for a peer this node may not open connections to) or not
// placed among the releases ("dev") gets the form every client takes.
func peerSince(version, since string) bool {
	return release.Since(version, since)
}

// capsAware reports whether the map's coordinator states each peer's wire
// forms (api.Peer.Caps, v0.5.11): any peer carrying one means it does, and
// then a peer with none gets the old forms.
func capsAware(m *api.NetMap) bool {
	for i := range m.Peers {
		if len(m.Peers[i].Caps) > 0 {
			return true
		}
	}
	return false
}

// peerHas reports whether this node may use the v0.5.8 form cap with p:
// by the coordinator's Caps when the map carries them (aware), otherwise
// by the version the map has for the peer.
func peerHas(p *api.Peer, aware bool, cap string) bool {
	if aware {
		for _, c := range p.Caps {
			if c == cap {
				return true
			}
		}
		return false
	}
	return peerSince(p.ClientVersion, "v0.5.8")
}

// peerLists reports whether the map lists cap for p. Unlike peerHas there is
// no going by the peer's version: this is for a form a peer has only on its
// own word (api.PeerCapPQRespTag, api.PeerCapPQSealed), which the coordinator
// passes on or not.
func peerLists(p *api.Peer, cap string) bool {
	return slices.Contains(p.Caps, cap)
}

// pqEndpoints is where the PQ exchange may reach a peer: the addresses of
// its WireGuard candidates at its PQ port, and then the path through a
// relay (the peer's virtual address). The manager is told which addresses
// are relay paths (wirePQ) and never leaves an exchange to those alone
// while the peer has addresses of its own. The relay path used to be put
// first here, and one relay that carried half an exchange kept every later
// attempt to itself (findings #38, #97). A peer without a PQ port in the
// map (one this node may not open connections to) has the relay path only,
// until its own messages show where it is.
func pqEndpoints(cands []netip.AddrPort, pqPort uint16, relay netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	if pqPort != 0 {
		for _, c := range cands {
			if a := netip.AddrPortFrom(c.Addr(), pqPort); !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return append(out, relay)
}

// retryApplyNow has the maintenance loop apply the session's map again at
// once: something that the map configured was undone.
func (s *session) retryApplyNow() {
	s.mu.Lock()
	s.applyRetryAt = time.Now()
	s.mu.Unlock()
	poke(s.maintPoke)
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
	if s.ctx.Err() != nil {
		// The session is over (close): a map that arrives now, or a retry
		// that comes due, must not put back what close takes away.
		return
	}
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
	s.links.mesh.Store(&ranges)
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
	info := map[relaynet.Key]relaynet.PeerInfo{}
	var startedOver []wireguard.PublicKey // peers whose session token changed
	tranches := map[relaynet.Key]string{}
	// Where this node is, for the order a peer's addresses are tried in:
	// the subnets it is on, and the addresses others see it at (the
	// coordinator's view, and the mappings relays saw).
	here := relaynet.Local{Subnets: localPrefixes()}
	if m.Self.PublicAddr.IsValid() {
		here.Public = append(here.Public, m.Self.PublicAddr.Unmap())
	}
	if s.sock != nil {
		mapped, _ := s.rel.Mapped()
		for _, a := range mapped {
			if ip := a.Addr().Unmap(); !slices.Contains(here.Public, ip) {
				here.Public = append(here.Public, ip)
			}
		}
	}
	// A persistent keepalive holds this node's NAT mapping open for a peer
	// that may open a connection here at any time. So: only behind NAT (no
	// public address on this host), and only toward the peers the map lets
	// open connections to this node. A peer this node only ever opens
	// connections to is reached when there is something to send; every
	// peer used to get a packet every 25 seconds (findings W3).
	natted := s.natted()
	opens := opensHere(m)
	testers := map[relaynet.Key]bool{} // the peers that may test their routes here
	// A mesh address belongs to one node. If the map gives one to two
	// peers, or to a peer and this node, neither peer gets it: packets from
	// it couldn't be told apart, and the datapaths would disagree on where
	// packets to it go (the kernel's last peer, the userspace device's
	// first).
	holders := map[netip.Addr]int{}
	for _, a := range []netip.Addr{m.Self.MeshIP4, m.Self.MeshIP6} {
		if a.IsValid() {
			holders[a] = 2
		}
	}
	if open {
		for i := range m.Peers {
			for _, a := range []netip.Addr{m.Peers[i].MeshIP4, m.Peers[i].MeshIP6} {
				if a.IsValid() {
					holders[a]++
				}
			}
		}
	}
	var shared []string // peers left out for an address another node holds
	// The exit node the user chose (subspace exit): exitNode is its entry
	// in the map, if the map has it for this node, and exitPeer its name
	// once it is configured as the peer that carries internet traffic.
	pick := s.d.chosenExit()
	want := pick.name
	exitNode, exitWhy := exitChoice(m, open, want)
	if exitNode != nil {
		// The choice was of a machine, not of a name: under another node
		// id the name is another machine's (the exit was enrolled again,
		// or another exit took the name), and it carries this node's
		// traffic only once the user has chosen it again.
		switch id := *s.d.exitID.Load(); {
		case id == "":
			s.d.exitID.Store(&exitNode.NodeID) // chosen before it was seen: this is it
		case id != exitNode.NodeID:
			exitNode, exitWhy = nil, "the exit node "+want+" is now another node (it was enrolled again, or another node took the name): choose it again to use it (subspace exit "+want+")"
		}
	}
	exitPeer, exitAt := "", -1
	_, canExit := exitCapable(s.dp)
	if open {
		aware := capsAware(m)
		for i := range m.Peers {
			p := &m.Peers[i]
			var pk wireguard.PublicKey
			copy(pk[:], p.WGPublicKey)
			key := relaynet.Key(pk)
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
			if i := slices.IndexFunc(allowed, func(a netip.Prefix) bool { return holders[a.Addr()] > 1 }); i >= 0 {
				shared = append(shared, "peer "+p.NodeID+"'s address "+allowed[i].Addr().String())
				continue
			}
			keep[pk] = true
			byKey[pk] = p.NodeID
			// The peer's session token (only peers this node may open
			// connections to come with one). Another one than the map
			// before had: its daemon started over, and holds no PSK and no
			// session with this node any more. One seen for the first
			// time, or none, says nothing. So a client from before v0.5.8,
			// which sends none, is not seen to start over, except when it
			// is updated: its version, which the same maps carry, is then
			// another one, and its first token alone would say nothing.
			over := false
			if p.Instance != "" {
				if was, ok := s.instances[pk]; ok && was != p.Instance {
					over = true
				}
				s.instances[pk] = p.Instance
			}
			if p.ClientVersion != "" {
				if was, ok := s.versions[pk]; ok && was != p.ClientVersion {
					over = true
				}
				s.versions[pk] = p.ClientVersion
			}
			if over {
				startedOver = append(startedOver, pk)
			}
			// A peer this node may not open connections to comes with its
			// keys and mesh addresses and nothing else (v0.5.8): no
			// candidates, so its endpoint is the relay path until its own
			// handshake shows where it is; no tranche, so any relay may
			// carry it; no version, so it is spoken to in the old forms.
			eps := usableEndpoints(p.Endpoints, ranges)
			cands[key] = eps
			// (Punch calls go by the peer's release, as frame types do:
			// core/relayproto.)
			info[key] = relaynet.PeerInfo{Punch2: peerHas(p, aware, api.PeerCapPunch2), Call: peerSince(p.ClientVersion, "v0.5.16"), MappedOnly: p.CallMappedOnly}
			if p.Tranche != "" {
				tranches[key] = p.Tranche
			}
			if opens(p) {
				testers[key] = true
			}
			var keepalive time.Duration
			if natted && opens(p) {
				keepalive = natKeepalive
			}
			if canExit && p == exitNode {
				// The chosen exit: the peer added below carries the node's
				// internet traffic (its share of IPv4 is set after the loop).
				exitAt = len(peers)
				exitPeer = p.Name
				if natted {
					keepalive = natKeepalive
				}
			}
			peers = append(peers, datapath.Peer{PublicKey: pk, PSK: s.pskFor(pk), AllowedIPs: allowed, Keepalive: keepalive})
			// The larger PQ fragments only to a peer known to take them, and
			// the exchange with the response tag, and in sealed frames, only
			// with one that lists it.
			// On the userspace datapath WireGuard's own direct path to the
			// peer is a way for the exchange too, one to start on only with
			// a peer that lists it.
			px := pq.Peer{WG: pk, SPK: p.MLKEMStatic, LargeFragments: peerHas(p, aware, api.PeerCapPQLargeFragments),
				RespTag:   peerLists(p, api.PeerCapPQRespTag),
				Sealed:    peerLists(p, api.PeerCapPQSealed),
				Endpoints: pqEndpoints(eps, p.PQPort, s.paths.Virtual(key, relaynet.VirtualPQPort))}
			if s.sock != nil {
				px.WGPath, px.WGPort = s.paths.Virtual(key, relaynet.VirtualPQWGPort), peerLists(p, api.PeerCapPQWGPort)
			}
			pqPeers = append(pqPeers, px)
		}
	}
	if exitAt >= 0 {
		// The exit carries what an exit forwards to: IPv4 without the mesh
		// ranges and the other ranges that are not the internet
		// (SetExitRoute routes it into the tunnel). It is sent nothing else
		// and heard under nothing else but its own address: every mesh
		// address stays with the peer that holds it, and one that no peer
		// holds leads nowhere.
		peers[exitAt].ExitIPs = filter.ExitRoutes(ranges)
	}
	for k := range s.psks {
		if !keep[k] {
			delete(s.psks, k)
		}
	}
	for k := range s.instances {
		if !keep[k] {
			delete(s.instances, k) // a peer that left: should it come back, its token is new to this node
		}
	}
	for k := range s.versions {
		if !keep[k] {
			delete(s.versions, k)
		}
	}
	for k := range s.restarted {
		if !keep[k] {
			delete(s.restarted, k)
		}
	}
	s.byKey = byKey
	s.links.testers.Store(&testers)
	s.paths.SetOrders(s.ordersLocked(), time.Now())
	s.paths.SetLocal(here)
	s.paths.SetPeerInfo(info)
	s.paths.SetPeers(cands)
	for i := range peers {
		peers[i].Endpoint = s.paths.Initial(relaynet.Key(peers[i].PublicKey))
		peers[i].Candidates = cands[relaynet.Key(peers[i].PublicKey)]
	}
	// Each relay registers with its own ticket bundle when the map has one
	// (it names only the peers that relay serves), and is used only for
	// peers in the tranches it serves (findings #38, #103).
	s.rel.SetPeerTranches(tranches)
	if open {
		s.rel.UpdateTickets(m.Relays, m.Tickets, m.RelayTickets)
	} else {
		s.rel.UpdateTickets(nil, nil, nil)
	}
	if f := s.fwd.Load(); f != nil {
		fk := map[relaynet.Key]bool{}
		for k := range keep {
			fk[relaynet.Key(k)] = true
		}
		f.Retain(fk)
	}
	if err := s.dp.SetPeers(peers); err != nil {
		fail("configuring the peers", err)
	}
	if err := s.dp.SetInbound(m.Inbound); err != nil {
		fail("configuring the filter", err)
	}
	if exitNode != nil && exitPeer == "" && exitWhy == "" {
		exitWhy = "the map's exit node " + want + " is not among this node's peers (see the errors above)"
	}
	// The nodes this node forwards for as an exit node: mesh addresses,
	// like every other address a map names.
	var exitClients []netip.Addr
	if open && m.Self.Exit {
		for _, a := range m.ExitClients {
			if a.Is4() && inMesh(a) {
				exitClients = append(exitClients, a)
			} else {
				outside = append(outside, "exit client "+a.String())
			}
		}
	}
	s.applyExitLocked(exitClients, pick, exitPeer, exitWhy, ranges, fail)
	s.pq.SetPeers(pqPeers)
	// A peer that started over can't always start the PQ exchange itself:
	// toward peers it may only answer, the map gives it no address (finding
	// #37). So this node, which has one, replaces the PSK now instead of at
	// its next rotation, up to half a minute away. When that PSK is installed
	// this side also starts the WireGuard handshake (installPSK): the peer
	// may have no address for this node any more, and a connection on which
	// only the peer has something to say would wait for this node to speak.
	for _, pk := range startedOver {
		s.d.log.Info("a peer's daemon started over; replacing the PSK with it", "peer", pk.String())
		s.restarted[pk] = true
		s.pq.Renew(pk)
	}
	s.mapErr = ""
	// Said once per set, and shown in status: a coordinator that sends such
	// a map is broken, or not the coordinator.
	said := strings.Join(outside, ", ") + "|" + strings.Join(shared, ", ")
	if len(outside) > 0 {
		if said != s.outsideSaid {
			s.d.log.Error("the network map names addresses outside the mesh's private ranges; they are ignored", "ranges", ranges, "addresses", strings.Join(outside, ", "))
		}
		s.mapErr = "the network map names addresses outside the mesh's private ranges, which are ignored: " + strings.Join(outside, ", ")
	}
	if len(shared) > 0 {
		if said != s.outsideSaid {
			s.d.log.Error("the network map gives one mesh address to more than one node; the peers holding it are left out", "peers", strings.Join(shared, ", "))
		}
		if s.mapErr != "" {
			s.mapErr += "; "
		}
		s.mapErr += "the network map gives one mesh address to more than one node; left out: " + strings.Join(shared, ", ")
	}
	s.outsideSaid = said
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
	// The end of the node's keys is said in the log as it comes near, once
	// at 30 days, at 7, at one and when it has come: a node nobody looks at
	// (a relay, a gate) has no status that anyone reads (finding #94).
	if level, text := keyExpiry(m.Self.Name, m.Self.KeyExpiresAt, now); level != s.keyWarned {
		if level > s.keyWarned {
			s.d.log.Warn(text)
		}
		s.keyWarned = level
	}
	poke(s.sshPoke)
	poke(s.maintPoke)
	poke(s.pathPoke) // other peers, other candidates: the path loop looks now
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
