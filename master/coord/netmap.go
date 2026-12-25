// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"crypto/ed25519"
	"errors"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/release"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Candidate list limits (per peer, in a map).
const (
	maxReportedEndpoints   = 16 // what a node reports for itself
	maxObservedPerPeer     = 8  // added from other nodes' observations
	maxObservedPerObserver = 2  // of those, from any one observing node
	maxCandidates          = 24 // the whole list
	maxObservedReport      = 64 // observations accepted per sync
)

// FQDN returns a node's mesh name: <node>.<tranche>.<mesh_domain>. For a
// relay this is its identity, <name>.relay.<mesh_domain>.
func (c *Coordinator) FQDN(n model.Node, t model.Tranche) string {
	return n.Name + "." + t.Name + "." + c.Deploy.MeshDomain
}

// BuildNetMap computes the network map for one node from a consistent view
// (spec §3c peer visibility, §4), with its relay tickets signed. A node that
// isn't active gets a map with no peers and Quarantined set: it keeps only
// its coordinator connection. It decodes the store for this one map: the
// node API builds from the shared view (mesh.go).
func (c *Coordinator) BuildNetMap(r store.Reader, nodeID string, version uint64) (*api.NetMap, error) {
	now := c.Now().UTC()
	mv := c.newMeshView(r, now)
	m, plan, err := c.buildNetMap(mv, nodeID, version, now)
	if err != nil {
		return nil, err
	}
	fillKEM(m, mv, nil)
	return m, c.signTickets(m, plan)
}

// fillKEM puts the peers' ML-KEM keys into a built map, which names them
// by hash: the key itself, except for the peers byHash selects, whose keys
// the receiving node holds already. A peer's key (ECDH P-521 and
// ML-KEM-1024) is 1701 bytes, most of its entry and of a map, and it never
// changes for a node id: sent once, a hash stands for it (finding G2).
// hashed is how many keys the map still names by hash.
func fillKEM(m *api.NetMap, mv *meshView, byHash func(nodeID string) bool) (hashed int) {
	for i := range m.Peers {
		p := &m.Peers[i]
		if byHash != nil && byHash(p.NodeID) && len(p.MLKEMHash) != 0 {
			hashed++
			continue
		}
		p.MLKEMStatic, p.MLKEMHash = mv.snap.Nodes[p.NodeID].MLKEMStatic, nil
	}
	return hashed
}

// ticketPlan is what a map's relay tickets will say. Signing them is put
// off until the map is known to be sent: most builds end at "nothing
// changed for this node", and each used to cost a signature first.
type ticketPlan struct {
	src  model.Node
	dsts [][]byte // exactly the map's WireGuard peer set, reply-only peers included
	// key is the ticket key the bundles will be signed with: a new one
	// (rotation) makes the map new for the node.
	key []byte
	// relays: one bundle for each relay in the map, with the peers that
	// relay serves.
	relays []relayBundle
}

type relayBundle struct {
	name, nodeID string
	dsts         [][]byte
}

// signTickets signs a map's tickets, valid no longer than the map: one
// bundle per relay, made for that relay and listing only the peers it
// serves (RelayTickets), and the bundle for any relay with every peer
// (Tickets), which relays and clients from before v0.5.8 use. A relay
// shown the first learns only the peers it may carry traffic for, and the
// bundle is of no use at another relay (findings #38, #103).
func (c *Coordinator) signTickets(m *api.NetMap, plan *ticketPlan) error {
	if plan == nil || c.CA.TicketKey() == nil {
		return nil
	}
	t := api.Tickets{SrcNode: plan.src.ID, SrcKey: plan.src.WGPublicKey, Dsts: plan.dsts, Issued: m.Issued, Expires: m.LeaseExpires}
	var err error
	if m.Tickets, err = c.CA.SignTickets(&t); err != nil {
		return err
	}
	for _, rb := range plan.relays {
		t.Relay, t.Dsts = rb.nodeID, rb.dsts
		st, err := c.CA.SignTickets(&t)
		if err != nil {
			return err
		}
		if m.RelayTickets == nil {
			m.RelayTickets = map[string]*api.SignedTickets{}
		}
		m.RelayTickets[rb.name] = st
	}
	return nil
}

// buildNetMap computes the network map for one node from a view, without
// its relay tickets (plan is nil when it gets none: a quarantined node) and
// with its peers' ML-KEM keys named by hash (fillKEM puts the keys in). In
// that form it is digested: a map is built far more often than sent, and
// the keys are most of it.
func (c *Coordinator) buildNetMap(mv *meshView, nodeID string, version uint64, now time.Time) (*api.NetMap, *ticketPlan, error) {
	c.mapBuilds.Add(1)
	snap, dyn := mv.snap, mv.dyn
	self, ok := snap.Nodes[nodeID]
	if !ok {
		return nil, nil, errors.New("node not found")
	}
	st := snap.Tranches[self.TrancheID]
	if st.Relay {
		return nil, nil, errors.New("relays are not mesh peers and get no network map")
	}
	owner := snap.Users[self.OwnerUserID]
	m := &api.NetMap{
		Version: version, Issued: now, LeaseExpires: now.Add(api.NetMapLeaseValid), MeshDomain: c.Deploy.MeshDomain,
		Self: api.Self{
			NodeID: self.ID, Name: self.Name, FQDN: c.FQDN(self, st), Tranche: st.Name, TrancheLevel: st.Level,
			Exposed: st.Exposed, Owner: owner.Username, MeshIP4: self.MeshIP4, MeshIP6: self.MeshIP6,
			Prefix4: st.Subnet4, KeyExpiresAt: self.KeyExpiresAt, Exit: len(self.ExitUsers) > 0,
		},
		Peers: []api.Peer{}, Inbound: []api.InboundRule{}, DNS: []api.DNSRecord{}, SearchDomains: []string{},
		MeshRanges: c.Deploy.MeshCIDR,
	}
	// selfToken: this node's session sends a token (v0.5.8), so it copes
	// with peers that come as keys and mesh addresses only (see below).
	selfToken := false
	if ds, ok := dyn[self.ID]; ok {
		m.Self.PublicAddr = ds.Public
		selfToken = ds.Instance != ""
	}
	m.DNS = append(m.DNS, api.DNSRecord{Name: m.Self.FQDN, Addr: self.MeshIP4})
	zones := map[string]bool{st.Name + "." + c.Deploy.MeshDomain: true}

	m.RevokedSerials = mv.revoked
	m.DNSUpstreams = snap.DNSUpstreams

	if !snap.Active(&self) {
		m.Quarantined = true
		return m, nil, nil // no peers, no relays, no tickets
	}
	selfSSH := dyn[self.ID].SSHPort
	var peerTranches []string               // tranche id of each of m.Peers
	reach := map[string]bool{self.ID: true} // nodes this node may open connections to
	// Who this node's peers are, and with what grants, is the policy's
	// answer for the snapshot (meshView.visible, kept per snapshot); what
	// follows adds the live state to it.
	for _, ve := range mv.visible(&self) {
		other := snap.Nodes[ve.id]
		useExit, serveExit := ve.useExit, ve.serveExit
		out, in := withSSHPort(ve.out, dyn[other.ID].SSHPort), withSSHPort(ve.in, selfSSH)
		ot := snap.Tranches[other.TrancheID]
		// A peer this node may not open connections to (it only answers
		// one that may open them here) gets what answering needs: the
		// peer's keys and mesh addresses, and nothing else. Its name,
		// tranche, addresses, ports and client version would tell an edge
		// or gate host where the core machines of its users are, what they
		// are called and what they run, kept current as they roam (finding
		// #37). The peer's own handshake brings its address, and relays
		// cover two nodes that are both behind NAT.
		//
		// That takes two nodes that both send a session token (v0.5.8): a
		// node without the peer's address can't start the key exchange
		// after it starts over, and it is the token that has the peer
		// start it. A client before v0.5.8 neither sends one nor acts on
		// one, and one that holds the lower key keeps an exchange of its
		// own waiting that it can send nowhere, and answers no other
		// while it waits: such a pair had no tunnel for minutes. So a pair
		// with an older client in it gets the entry as before, until
		// WithholdFromOldClients says no such client is left.
		ods, live := dyn[other.ID]
		bare := c.WithholdFromOldClients || (selfToken && live && ods.Instance != "")
		p := api.Peer{NodeID: other.ID, WGPublicKey: other.WGPublicKey, MLKEMHash: mv.kemHash[other.ID],
			MeshIP4: other.MeshIP4, MeshIP6: other.MeshIP6, MayOpen: !out.Empty(), Exit: useExit}
		if serveExit {
			m.ExitClients = append(m.ExitClients, other.MeshIP4)
		}
		if p.MayOpen || !bare || useExit {
			p.Name, p.FQDN, p.Tranche, p.Ports = other.Name, c.FQDN(other, ot), ot.Name, out.Ranges()
			// A gate host that may only answer this node is given none of
			// its addresses, and is to be told none in a punch call either.
			p.CallMappedOnly = ot.Gate && in.Empty()
			if live {
				p.Endpoints, p.PQPort, p.SSHPort = candidates(ods, mv.observed[other.ID]), ods.PQPort, ods.SSHPort
				p.ClientVersion = mv.versions[ods.Version].told
				// The peer can't tell this node that it started over (it
				// may have no address for it): its token does.
				if p.MayOpen || useExit {
					p.Instance = ods.Instance
				}
			}
		}
		p.Caps = c.peerCaps(bare, ods, live, mv.versions[ods.Version].since058)
		m.Peers = append(m.Peers, p)
		peerTranches = append(peerTranches, other.TrancheID)
		if !in.Empty() {
			src := []netip.Prefix{netip.PrefixFrom(other.MeshIP4, 32)}
			if other.MeshIP6.IsValid() {
				src = append(src, netip.PrefixFrom(other.MeshIP6, 128))
			}
			m.Inbound = append(m.Inbound, api.InboundRule{Peer: other.ID, Sources: src, Ports: in.Ranges()})
		}
		// Names resolve only for nodes this node may reach (spec §0
		// split-horizon DNS).
		if p.MayOpen {
			reach[other.ID] = true
			m.DNS = append(m.DNS, api.DNSRecord{Name: p.FQDN, Addr: other.MeshIP4})
			zones[ot.Name+"."+c.Deploy.MeshDomain] = true
		}
	}
	if c.customDNS(snap, &self, reach, zones, m) {
		zones[c.Deploy.MeshDomain] = true // short names for records right under the mesh domain
	}
	for z := range zones {
		m.SearchDomains = append(m.SearchDomains, z)
	}
	m.SearchDomains = c.orderSearchDomains(m.SearchDomains, st, snap)

	// Tickets: exactly the WireGuard peer set above, reply-only peers
	// included, valid no longer than the map; and for each relay, the peers
	// in the tranches it serves.
	plan := &ticketPlan{src: self, dsts: [][]byte{}}
	if k := c.CA.TicketKey(); k != nil {
		plan.key = k.Public().(ed25519.PublicKey)
	}
	visible := map[string]bool{st.Name: true}
	for _, p := range m.Peers {
		plan.dsts = append(plan.dsts, p.WGPublicKey)
		if p.Tranche != "" {
			visible[p.Tranche] = true
		}
	}
	for _, rl := range mv.relays {
		n, ok := snap.Nodes[rl.NodeID]
		if !ok || rl.Status != model.RelayActive || !snap.Active(&n) {
			continue
		}
		if len(rl.Serves) > 0 && !slices.Contains(rl.Serves, self.TrancheID) {
			continue
		}
		ar := api.Relay{Name: n.Name, NodeID: n.ID, Identity: c.FQDN(n, snap.Tranches[n.TrancheID]), Priority: rl.Priority}
		for _, e := range rl.Endpoints {
			ar.Endpoints = append(ar.Endpoints, api.RelayEndpoint{Transport: e.Transport, Host: e.Host, Port: e.Port})
		}
		// Only the tranches this node sees (its own, and its peers' as the
		// map names them): the others are no business of this node's.
		for _, tid := range rl.Serves {
			if name := snap.Tranches[tid].Name; visible[name] {
				ar.Serves = append(ar.Serves, name)
			}
		}
		sort.Strings(ar.Serves)
		m.Relays = append(m.Relays, ar)
		rb := relayBundle{name: n.Name, nodeID: n.ID, dsts: [][]byte{}}
		for i, p := range m.Peers {
			if len(rl.Serves) == 0 || slices.Contains(rl.Serves, peerTranches[i]) {
				rb.dsts = append(rb.dsts, p.WGPublicKey)
			}
		}
		plan.relays = append(plan.relays, rb)
	}
	// By priority then name.
	sort.Slice(m.Relays, func(i, j int) bool {
		if m.Relays[i].Priority != m.Relays[j].Priority {
			return m.Relays[i].Priority < m.Relays[j].Priority
		}
		return m.Relays[i].Name < m.Relays[j].Name
	})
	return m, plan, nil
}

// orderSearchDomains orders a node's search domains as a resolver should
// try them: the node's own tranche first, then the other tranches from the
// most trusted level (0) down, by name within a level, and the mesh domain
// itself last. Tried in name order, a short name could resolve in a less
// trusted tranche that sorted first before the node's own.
func (c *Coordinator) orderSearchDomains(zones []string, self model.Tranche, snap *policy.Snapshot) []string {
	level := map[string]int{}
	for _, t := range snap.Tranches {
		level[t.Name+"."+c.Deploy.MeshDomain] = t.Level
	}
	own := self.Name + "." + c.Deploy.MeshDomain
	rank := func(z string) (int, int) {
		switch {
		case z == own:
			return 0, 0
		case z == c.Deploy.MeshDomain:
			return 2, 0
		}
		if l, ok := level[z]; ok {
			return 1, l
		}
		return 2, 0
	}
	slices.SortFunc(zones, func(a, b string) int {
		ra, la := rank(a)
		rb, lb := rank(b)
		if ra != rb {
			return ra - rb
		}
		if la != lb {
			return la - lb
		}
		return strings.Compare(a, b)
	})
	return zones
}

// peerCaps are the wire forms a node may use with a peer (api.Peer.Caps).
// When the deployment declares that no client before v0.5.8 is left
// (WithholdFromOldClients) every peer has every form. A bare entry (a
// peer the node may only answer) is made only for two clients that both
// send session tokens, which v0.5.8 brought: it has them too. Otherwise
// they follow what the peer reports itself: what a peer claims changes
// only the forms of its own pairs. since058 is what its version says
// (clientVersion).
//
// api.PeerCapPQRespTag and api.PeerCapPQSealed are apart from those: only on
// the peer's own word in a report this coordinator holds, whatever the
// deployment declares and whatever the entry is. A node sends a peer that
// has them nothing but the Init2 form of the key exchange, and nothing but
// sealed frames, which a client without them never answers, and clients
// that are not this one (other platforms) get them at their own pace. A
// peer not heard from since this coordinator started is without them until
// its first report, and its pairs use the older forms meanwhile.
// api.PeerCapPQWGPort is the same: which of a peer's ports takes the key
// exchange is for the peer to say, and a wrong word costs its own pairs one
// more copy of a message, never the exchange (the other ways stay).
func (c *Coordinator) peerCaps(bare bool, ds nodeState, live, since058 bool) []string {
	var caps []string
	if bare || (live && ds.Instance != "" && since058) {
		caps = []string{api.PeerCapPunch2, api.PeerCapPQLargeFragments}
	}
	if live && ds.PQRespTag {
		caps = append(caps, api.PeerCapPQRespTag)
	}
	if live && ds.PQSealed {
		caps = append(caps, api.PeerCapPQSealed)
	}
	if live && ds.PQWGPort {
		caps = append(caps, api.PeerCapPQWGPort)
	}
	return caps
}

// OldClients names the nodes (relays aside: they have no mesh address)
// whose last reported client is a release before v0.5.8: what keeps
// -withhold-from-old-clients from being turned on without leaving them
// minutes without a tunnel after a restart (finding #37). Clients that
// report no release (development builds) count as current, as in the map.
// The version a node reported in a sync since the coordinator started
// counts; the stored one is what it enrolled with, which an update never
// changes, so it stands only for a node not heard from yet.
func (c *Coordinator) OldClients() []string {
	live := c.ClientVersions()
	var out []string
	c.Store.View(func(v *store.View) error {
		for _, n := range store.Rows(v, db.Nodes) {
			version := n.ClientVersion
			if lv, ok := live[n.ID]; ok {
				version = lv
			}
			if _, err := release.ParseVersion(version); err == nil && n.MeshIP4.IsValid() && !versionSince(version, "v0.5.8") {
				out = append(out, n.Name)
			}
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// clientVersion is what maps need of a reported client version. It is worked
// out once per view and version (meshView.versions): every map asks it of
// every peer.
type clientVersion struct {
	told     string // as peers are told of it (buildVersion)
	since058 bool   // v0.5.8 or later (versionSince)
}

func readVersion(version string) clientVersion {
	return clientVersion{told: buildVersion(version), since058: versionSince(version, "v0.5.8")}
}

// buildVersion is a reported client version as peers are told of it: only one
// with the form of a build's (release.ParseBuild), or else none. Peers can do
// nothing with another, and a node's own words don't belong in their maps.
func buildVersion(version string) string {
	if _, err := release.ParseBuild(version); err != nil {
		return ""
	}
	return version
}

// versionSince reports whether a reported client version is release since
// or later, or a build made after one (not "dev", not unknown).
func versionSince(version, since string) bool {
	return release.Since(version, since)
}

// observedIndex collects, per node, the addresses other nodes see it at
// that count as candidates (confirms). An observation counts only if the
// observer is an active mesh node that may exchange traffic with the
// observed one, so nodes can't plant candidates for strangers.
func (mv *meshView) observedIndex() map[string][]netip.AddrPort {
	snap, dyn := mv.snap, mv.dyn
	idx := map[string][]netip.AddrPort{}
	observers := make([]string, 0, len(dyn))
	for id := range dyn {
		observers = append(observers, id)
	}
	sort.Strings(observers) // deterministic order across maps
	// Each observer contributes at most maxObservedPerObserver addresses
	// per peer, and the slots are filled round robin across observers, so
	// one node can't fill a peer's slots with addresses of its choosing.
	per := map[string][][]netip.AddrPort{} // peer -> one list per observer
	for _, oid := range observers {
		o, ok := snap.Nodes[oid]
		if !ok || !snap.Active(&o) || snap.IsRelay(&o) {
			continue
		}
		mine := map[string][]netip.AddrPort{}
		var peers []string
		for _, ob := range dyn[oid].Observed {
			p, ok := snap.Nodes[ob.Peer]
			if !ok || p.ID == o.ID || slices.Contains(mine[p.ID], ob.Addr) || len(mine[p.ID]) >= maxObservedPerObserver {
				continue
			}
			pd, ok := dyn[p.ID]
			if !ok || !pd.confirms(ob.Addr) {
				continue
			}
			if !mv.mayTalk(&o, &p) {
				continue
			}
			if mine[p.ID] == nil {
				peers = append(peers, p.ID)
			}
			mine[p.ID] = append(mine[p.ID], ob.Addr)
		}
		for _, pid := range peers {
			per[pid] = append(per[pid], mine[pid])
		}
	}
	for pid, lists := range per {
		for round := range maxObservedPerObserver {
			for _, l := range lists {
				if round < len(l) && !slices.Contains(idx[pid], l[round]) && len(idx[pid]) < maxObservedPerPeer {
					idx[pid] = append(idx[pid], l[round])
				}
			}
		}
	}
	return idx
}

// confirms reports whether a peer's observation of the node at a is one of
// the addresses the node reported itself, port included: an interface
// address, its public address with its WireGuard port, or a mapping a relay
// showed it on the address its syncs come from. An observation confirms;
// it never adds. (Until v0.5.7 it added a port to any host the node was
// known at. On a shared public address, an office NAT or a VPN exit, that
// let a peer behind the same address offer its own mapping as the node's,
// and observations were tried before the node's real mapping: finding
// #36.) What it can still add is a mapping the node reported but that
// isn't taken on the node's word, because its NAT isn't known to keep
// mappings (mappedCandidates): a peer that reached the node there shows it
// does.
func (s *nodeState) confirms(a netip.AddrPort) bool {
	a = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
	pub := s.Public.Unmap()
	if slices.Contains(s.Endpoints, a) || s.Public.IsValid() && s.WGPort != 0 && a == netip.AddrPortFrom(pub, s.WGPort) {
		return true
	}
	return s.Public.IsValid() && a.Addr() == pub && slices.ContainsFunc(s.Mapped, func(m netip.AddrPort) bool {
		return netip.AddrPortFrom(m.Addr().Unmap(), m.Port()) == a
	})
}

// sharedSpace is the address space carriers share behind their NATs (RFC
// 6598): no public address, like the private ranges.
var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

// publicAddr reports whether a is an address of the public internet, as
// far as an endpoint goes: not private (RFC 1918, fc00::/7) and not a
// carrier's shared space.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	return !a.IsPrivate() && !sharedSpace.Contains(a)
}

// atSource reports whether a is where the node's syncs come from: that
// IPv4 address, or an address in that IPv6 /64 (a host has all of one).
func (s *nodeState) atSource(a netip.Addr) bool {
	pub, a := s.Public.Unmap(), a.Unmap()
	if !pub.IsValid() {
		return false
	}
	if pub.Is4() || a.Is4() {
		return a == pub
	}
	p, _ := pub.Prefix(64)
	return p.Contains(a)
}

// candidates orders a peer's endpoints (docs/relay.md, not sorted): what
// the node reported, in its order (default-route address first); then its
// own mappings as relays saw them, if its NAT is endpoint-independent; then
// the public address the coordinator sees, with its WireGuard port; last,
// what its peers confirm (confirms).
func candidates(ds nodeState, observed []netip.AddrPort) []netip.AddrPort {
	mapped := ds.mappedCandidates()
	out := make([]netip.AddrPort, 0, len(ds.Endpoints)+len(observed)+len(mapped)+1)
	add := func(e netip.AddrPort) {
		if e.IsValid() && !slices.Contains(out, e) && len(out) < maxCandidates {
			out = append(out, e)
		}
	}
	for _, e := range ds.Endpoints {
		// A public address is passed on only where the node itself is
		// seen: on its word alone, its peers would send their handshakes
		// to any host and port it names (round 11). One a peer confirms
		// comes back below; private addresses (a LAN the peers may share)
		// are the node's to say.
		if publicAddr(e.Addr()) && !ds.atSource(e.Addr()) {
			continue
		}
		add(e)
	}
	for _, e := range mapped {
		add(e)
	}
	if ds.Public.IsValid() && ds.WGPort != 0 {
		add(netip.AddrPortFrom(ds.Public, ds.WGPort))
	}
	for _, e := range observed {
		add(e)
	}
	return out
}

// nodeAndTranche loads a node and its tranche.
func nodeAndTranche(r store.Reader, id string) (model.Node, model.Tranche, bool) {
	n, ok := store.Get(r, db.Nodes, id)
	if !ok {
		return n, model.Tranche{}, false
	}
	t, ok := store.Get(r, db.Tranches, n.TrancheID)
	return n, t, ok
}

// KeyLifetime is how long node keys stay valid before re-authorization
// (spec §8 "Node key expiry"); shorter for exposed tranches.
func KeyLifetime(t model.Tranche) time.Duration {
	if t.Exposed {
		return 90 * 24 * time.Hour
	}
	return 180 * 24 * time.Hour
}

// withSSHPort adds a node's managed sshd port to a grant that includes
// tcp/22: SSH is authorized as tcp/22 (spec §7), wherever sshd listens.
func withSSHPort(g policy.PortSet, port uint16) policy.PortSet {
	if port == 0 || port == 22 || !g.Contains("tcp", 22) {
		return g
	}
	var p policy.PortSet
	p.Add(model.PortRange{Proto: "tcp", From: port, To: port})
	return g.Union(p)
}

// revokedSerials lists every certificate to reject (hex serials): all
// certificates of a node that isn't active (its node and service
// certificates), certificates retired before expiry (issued for an
// owner or tranche a node no longer has), and the certificates of deleted
// nodes. Nodes, midway and relays all get this list (network map, gate
// config, relay sync). ends is when the first of them expires and leaves
// the list (zero: none will).
func revokedSerials(snap *policy.Snapshot, now time.Time) (serials []string, ends time.Time) {
	var out []string
	add := func(c model.IssuedCert) {
		if c.Serial == "" || !now.Before(c.NotAfter) {
			return
		}
		out = append(out, c.Serial)
		if ends.IsZero() || c.NotAfter.Before(ends) {
			ends = c.NotAfter
		}
	}
	for _, n := range snap.Nodes {
		if !snap.Active(&n) {
			// Every certificate on record, superseded node certificates
			// included (finding #49); the current one whatever its
			// recorded expiry (rows from before node_cert_not_after was
			// kept have none).
			for _, c := range n.LiveCerts(now, now.Add(ca.LeafLifetime)) {
				add(c)
			}
		}
		for _, c := range n.RevokedCerts {
			add(c)
		}
	}
	for _, c := range snap.RetiredCerts {
		add(c)
	}
	sort.Strings(out)
	return slices.Compact(out), ends
}

// RetireNode records what must outlive a node about to be deleted: its
// unexpired certificates, revoked until they expire (RetireNodeCerts), and
// its WireGuard key, denylisted at relays until the tickets it was last
// issued have expired. Tombstones past their end are pruned.
func RetireNode(tx *store.Tx, n model.Node) error {
	if err := RetireNodeCerts(tx, n); err != nil {
		return err
	}
	now := tx.Now()
	for _, tb := range store.List(tx, db.Tombstones) {
		if !now.Before(tb.Until) {
			if err := store.Delete(tx, db.Tombstones, tb.NodeID); err != nil {
				return err
			}
		}
	}
	if _, ok := store.Get(tx, db.Renewals, n.ID); ok {
		if err := store.Delete(tx, db.Renewals, n.ID); err != nil {
			return err
		}
	}
	if t, ok := store.Get(tx, db.Tranches, n.TrancheID); ok && t.Relay {
		return nil // a relay's WireGuard key is a placeholder: it registers nowhere
	}
	// The addresses the node leaves behind (its own, and any it gave up in
	// a move not long ago) stay out of use as long as the row does.
	var left []netip.Addr
	if n.MeshIP4.IsValid() {
		left = append(left, n.MeshIP4)
	}
	for _, h := range n.HeldIP4 {
		if now.Before(h.Until) {
			left = append(left, h.IP)
		}
	}
	// So do its name and the names it gave up not long ago, from other
	// owners' nodes (db.NameHeld).
	n.HoldName("", now, now.Add(NameHold))
	return store.Put(tx, db.Tombstones, db.TombstoneRow{NodeID: n.ID, NodeName: n.Name, WGPublicKey: n.WGPublicKey, TrancheID: n.TrancheID,
		HeldIP4: left, HeldNames: n.HeldNames, OwnerUserID: n.OwnerUserID, DeletedAt: now, Until: now.Add(api.NetMapLeaseValid)})
}

// RetireNodeCerts records the unexpired certificates of a node about to be
// deleted (its node certificates, superseded ones included, its service
// certificates and those already retired), so revokedSerials keeps listing
// them until they expire, and prunes rows whose certificates have expired.
func RetireNodeCerts(tx *store.Tx, n model.Node) error {
	now := tx.Now()
	for _, r := range store.List(tx, db.RetiredCerts) {
		if !now.Before(r.NotAfter) {
			if err := store.Delete(tx, db.RetiredCerts, r.Serial); err != nil {
				return err
			}
		}
	}
	// Node records from before node_cert_not_after was kept get the
	// longest node certificate lifetime.
	certs := slices.Concat(n.LiveCerts(now, now.Add(ca.LeafLifetime)), n.RevokedCerts)
	for _, c := range certs {
		if c.Serial == "" || !now.Before(c.NotAfter) {
			continue
		}
		row := db.RetiredCertRow{Serial: c.Serial, NotAfter: c.NotAfter, NodeID: n.ID, NodeName: n.Name, RetiredAt: now}
		if err := store.Put(tx, db.RetiredCerts, row); err != nil {
			return err
		}
	}
	return nil
}

// customDNS adds the operator-defined records (master dns) that self
// may see, keeping the split-horizon rule that a node learns nothing about
// nodes it may not reach (spec §0):
//   - a record limited to tranches reaches only nodes in them;
//   - a name under a tranche zone only nodes that see that zone, and a
//     name under a node's FQDN only nodes that may reach that node;
//   - a node target answers only for nodes that may reach it (the others
//     get the record's remaining targets, or no record).
//
// Overrides of outside names (not under the mesh domain) follow the same
// rules: they sit under no tranche zone or node, so only -tranches limits
// them.
//
// It reports whether any record right under the mesh domain (outside every
// tranche zone) was added.
func (c *Coordinator) customDNS(snap *policy.Snapshot, self *model.Node, reach map[string]bool, zones map[string]bool, m *api.NetMap) bool {
	if len(snap.DNSRecords) == 0 {
		return false
	}
	trancheZone := map[string]string{} // zone -> tranche id
	for _, t := range snap.Tranches {
		trancheZone[t.Name+"."+c.Deploy.MeshDomain] = t.ID
	}
	nodeFQDN := map[string]string{} // fqdn -> node id
	for _, n := range snap.Nodes {
		if t, ok := snap.Tranches[n.TrancheID]; ok {
			nodeFQDN[c.FQDN(n, t)] = n.ID
		}
	}
	// under finds the nearest enclosing name of name in set.
	under := func(name string, set map[string]string) (id, parent string, ok bool) {
		for rest := name; ; {
			_, parent, ok = strings.Cut(rest, ".")
			if !ok {
				return "", "", false
			}
			if id, ok = set[parent]; ok {
				return id, parent, true
			}
			rest = parent
		}
	}
	apex := false
	for _, r := range snap.DNSRecords {
		if len(r.Tranches) > 0 && !slices.Contains(r.Tranches, self.TrancheID) {
			continue
		}
		_, zone, inZone := under(r.Name, trancheZone)
		if inZone && !zones[zone] {
			continue
		}
		if owner, _, ok := under(r.Name, nodeFQDN); ok && !reach[owner] {
			continue
		}
		var answers []netip.Addr
		for _, id := range r.Nodes {
			if n, ok := snap.Nodes[id]; ok && reach[id] && snap.Active(&n) {
				answers = append(answers, n.MeshIP4)
				if n.MeshIP6.IsValid() {
					answers = append(answers, n.MeshIP6)
				}
			}
		}
		answers = append(answers, r.Addrs...)
		for _, a := range answers {
			m.DNS = append(m.DNS, api.DNSRecord{Name: r.Name, Addr: a})
		}
		if len(answers) > 0 && !inZone && validate.Within(r.Name, c.Deploy.MeshDomain) {
			apex = true
		}
	}
	return apex
}
