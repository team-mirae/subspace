// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"errors"
	"net/netip"
	"sort"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// FQDN returns a node's mesh name: <node>.<tranche>.<mesh_domain>.
func (c *Coordinator) FQDN(n model.Node, t model.Tranche) string {
	return n.Name + "." + t.Name + "." + c.Deploy.MeshDomain
}

// BuildNetMap computes the network map for one node from a consistent view
// (spec §3c peer visibility, §4). A node that isn't active gets a map with
// no peers and Quarantined set: it keeps only its coordinator connection.
func (c *Coordinator) BuildNetMap(r store.Reader, nodeID string, version uint64) (*api.NetMap, error) {
	now := c.Now().UTC()
	snap := Snapshot(r, now)
	self, ok := snap.Nodes[nodeID]
	if !ok {
		return nil, errors.New("node not found")
	}
	st := snap.Tranches[self.TrancheID]
	owner := snap.Users[self.OwnerUserID]
	m := &api.NetMap{
		Version: version, Issued: now, LeaseExpires: now.Add(api.NetMapLeaseValid), MeshDomain: c.Deploy.MeshDomain,
		Self: api.Self{
			NodeID: self.ID, Name: self.Name, FQDN: c.FQDN(self, st), Tranche: st.Name, TrancheLevel: st.Level,
			Exposed: st.Exposed, Owner: owner.Username, MeshIP4: self.MeshIP4, MeshIP6: self.MeshIP6,
			Prefix4: st.Subnet4, KeyExpiresAt: self.KeyExpiresAt,
		},
		Peers: []api.Peer{}, Inbound: []api.InboundRule{}, DNS: []api.DNSRecord{}, SearchDomains: []string{},
	}
	if ds, ok := c.state(self.ID); ok {
		m.Self.PublicAddr = ds.Public
	}
	m.DNS = append(m.DNS, api.DNSRecord{Name: m.Self.FQDN, Addr: self.MeshIP4})
	zones := map[string]bool{st.Name + "." + c.Deploy.MeshDomain: true}

	for _, n := range snap.Nodes {
		if !snap.Active(&n) && n.CertSerial != "" {
			m.RevokedSerials = append(m.RevokedSerials, n.CertSerial)
		}
	}
	sort.Strings(m.RevokedSerials)

	if !snap.Active(&self) {
		m.Quarantined = true
		return m, nil
	}
	ids := make([]string, 0, len(snap.Nodes))
	for id := range snap.Nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		other := snap.Nodes[id]
		if id == self.ID {
			continue
		}
		out := snap.Grants(&self, &other)
		in := snap.Grants(&other, &self)
		var selfSSH, otherSSH uint16
		if ds, ok := c.state(self.ID); ok {
			selfSSH = ds.SSHPort
		}
		if ds, ok := c.state(other.ID); ok {
			otherSSH = ds.SSHPort
		}
		out, in = withSSHPort(out, otherSSH), withSSHPort(in, selfSSH)
		if out.Empty() && in.Empty() {
			continue // not visible at all: no keys, no address, no name
		}
		ot := snap.Tranches[other.TrancheID]
		p := api.Peer{
			NodeID: other.ID, Name: other.Name, FQDN: c.FQDN(other, ot), Tranche: ot.Name,
			WGPublicKey: other.WGPublicKey, MLKEMStatic: other.MLKEMStatic,
			MeshIP4: other.MeshIP4, MeshIP6: other.MeshIP6, MayOpen: !out.Empty(), Ports: out.Ranges(),
		}
		if ds, ok := c.state(other.ID); ok {
			p.Endpoints, p.PQPort, p.SSHPort = ds.Endpoints, ds.PQPort, ds.SSHPort
		}
		m.Peers = append(m.Peers, p)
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
			m.DNS = append(m.DNS, api.DNSRecord{Name: p.FQDN, Addr: other.MeshIP4})
			zones[ot.Name+"."+c.Deploy.MeshDomain] = true
		}
	}
	for z := range zones {
		m.SearchDomains = append(m.SearchDomains, z)
	}
	sort.Strings(m.SearchDomains)
	return m, nil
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

// keyLifetime is how long node keys stay valid before re-authorization
// (spec §8 "Node key expiry"); shorter for exposed tranches.
func keyLifetime(t model.Tranche) time.Duration {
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
