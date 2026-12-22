// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// mapRows are the rows of the store that maps are made from, as store.Rows
// gives them: shared, by id, and each the same value for as long as no
// commit changes it. So two of them, read at different times, say what
// changed between them, and a commit costs what it changed and not what the
// store holds.
type mapRows struct {
	tranches []*model.Tranche
	users    []*model.User
	nodes    []*model.Node
	groups   []*model.Group
	pinholes []*model.Pinhole
	routes   []*model.Route
	policy   *db.PolicyRow // nil: none
	records  []*model.DNSRecord
	dns      *db.DNSSettingsRow // nil: the defaults
	relays   []*model.Relay
	retired  []*db.RetiredCertRow

	upstreams []netip.AddrPort // what dns says (db.DNSUpstreams)

	// others are the versions of the watched tables that are read for no
	// view: the deployment, the host's settings and the CA keys. They change
	// rarely and by hand, and may decide anything, so a commit to one has
	// every map built, as it always had. (The one watched table that is
	// nowhere in here holds the tombstones: relays read them, maps don't.
	// TestEveryWatchedTableCounts knows what each is.)
	others [3]uint64
}

func readMapRows(r store.Reader) mapRows {
	m := mapRows{
		tranches: store.Rows(r, db.Tranches),
		users:    store.Rows(r, db.Users),
		nodes:    store.Rows(r, db.Nodes),
		groups:   store.Rows(r, db.Groups),
		pinholes: store.Rows(r, db.Pinholes),
		routes:   store.Rows(r, db.Routes),
		records:  store.Rows(r, db.DNSRecords),
		relays:   store.Rows(r, db.Relays),
		retired:  store.Rows(r, db.RetiredCerts),
	}
	m.policy, _ = store.Look(r, db.Policies, db.PolicyID)
	m.dns, _ = store.Look(r, db.DNSSettings, db.DNSSettingsID)
	m.upstreams = db.DNSUpstreams(r)
	m.others = [3]uint64{version(r, db.Config), version(r, db.HostState), version(r, db.Keys)}
	return m
}

func version[T any](r store.Reader, t *store.Table[T]) uint64 {
	v, _ := store.TableVersion(r, t) // not known only to a transaction that wrote to t
	return v
}

// snapshot is the policy evaluation input these rows make. It shares what
// the rows point to: nothing in it may be modified.
func (m *mapRows) snapshot(now time.Time) *policy.Snapshot {
	s := &policy.Snapshot{Tranches: byID(m.tranches, db.Tranches), Users: byID(m.users, db.Users), Nodes: byID(m.nodes, db.Nodes),
		Groups: values(m.groups), Pinholes: values(m.pinholes), Routes: values(m.routes), DNSRecords: values(m.records),
		DNSUpstreams: m.upstreams, Now: now}
	for _, c := range m.retired {
		s.RetiredCerts = append(s.RetiredCerts, model.IssuedCert{Serial: c.Serial, NotAfter: c.NotAfter})
	}
	if m.policy != nil {
		s.Policy = m.policy.Policy
	}
	return s
}

func byID[T any](rows []*T, t *store.Table[T]) map[string]T {
	m := make(map[string]T, len(rows))
	for _, r := range rows {
		m[t.ID(r)] = *r
	}
	return m
}

func values[T any](rows []*T) []T {
	out := make([]T, len(rows))
	for i, r := range rows {
		out[i] = *r
	}
	return out
}

// sameRules reports whether m and o differ in nothing the rules read
// (policy.Snapshot's Grants and MayUseExit) but the nodes: what the rules
// say of two nodes that the two have alike is then the same.
func (m *mapRows) sameRules(o *mapRows) bool {
	return slices.EqualFunc(m.tranches, o.tranches, func(a, b *model.Tranche) bool { return a == b || sameTranche(a, b) }) &&
		slices.Equal(m.users, o.users) && slices.Equal(m.groups, o.groups) &&
		slices.Equal(m.pinholes, o.pinholes) && slices.Equal(m.routes, o.routes) && m.policy == o.policy
}

// sameElsewhere reports whether m and o are alike in what every map takes
// from the store besides the rules' answers, the nodes and the revoked
// certificates.
func (m *mapRows) sameElsewhere(o *mapRows) bool {
	return slices.Equal(m.records, o.records) && m.dns == o.dns && slices.Equal(m.relays, o.relays) && m.others == o.others
}

// sameTranche reports whether two rows of one tranche differ in nothing but
// the address handed out last, which each enrollment moves (AllocIP4) and
// nothing but the next one reads.
func sameTranche(a, b *model.Tranche) bool {
	x, y := *a, *b
	x.LastIP4, y.LastIP4 = netip.Addr{}, netip.Addr{}
	return x == y
}

// sameInMaps reports whether two rows of one node say the same as far as
// maps and the rules go. A field counts unless paperwork leaves it out, so
// one added to model.Node does until somebody finds out that it needn't.
func sameInMaps(a, b *model.Node) bool {
	return reflect.DeepEqual(withoutPaperwork(a), withoutPaperwork(b))
}

// withoutPaperwork is n without what routine commits change and no map and
// no rule reads: its certificates, which every renewal replaces (what maps
// say of certificates is which ones are revoked, and that list is compared
// by itself, meshView.follow), and which key last approved something for
// it. TestPaperworkIsInNoMap holds the list against the maps.
func withoutPaperwork(n *model.Node) model.Node {
	m := *n
	m.CertSerial, m.CertNotAfter = "", time.Time{}
	m.PrevCertSerial, m.PrevCertNotAfter, m.PrevCertUntil = "", time.Time{}, time.Time{}
	m.NodeCerts, m.ServiceCerts, m.RevokedCerts = nil, nil, nil
	m.LastCredentialID, m.LastCredentialAt = "", time.Time{}
	return m
}
