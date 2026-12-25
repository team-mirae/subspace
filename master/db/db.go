// SPDX-License-Identifier: BSD-2-Clause

// Package db is master's schema: the tables of docs/spec.md §3 on top of
// server/store, with every cross-row rule the spec states enforced at commit
// time rather than by convention in command handlers.
package db

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/store"
)

// Table handles, valid after package initialization.
var (
	Schema      *store.Schema
	Config      *store.Table[ConfigRow]
	HostState   *store.Table[HostStateRow]
	Users       *store.Table[model.User]
	Credentials *store.Table[model.Credential]
	Sessions    *store.Table[model.Session]
	Groups      *store.Table[model.Group]
	Tranches    *store.Table[model.Tranche]
	Nodes       *store.Table[model.Node]
	Pinholes    *store.Table[model.Pinhole]
	Routes      *store.Table[model.Route]
	RegLinks    *store.Table[RegistrationLink]
	Keys        *store.Table[ca.Key]
	Policies    *store.Table[PolicyRow]
	SSHLogs     *store.Table[SSHLogRow]
	Relays      *store.Table[model.Relay]
	RelayUsage  *store.Table[RelayUsageRow]
	// RetiredCerts keeps the certificates of deleted nodes revoked until
	// they expire (node delete removes the node record, and with it the
	// only other record of them).
	RetiredCerts *store.Table[RetiredCertRow]
	// Tombstones keep the WireGuard keys of deleted nodes denylisted at
	// relays until the tickets those nodes were last issued have expired.
	Tombstones *store.Table[TombstoneRow]
	// Renewals holds, per node, the certificate its last renewal issued
	// until the node is seen using it, so a renewal asked again gets the
	// same certificate.
	Renewals *store.Table[RenewalRow]
	// Restores holds the one row that says the store was restored from a
	// backup, and when.
	Restores *store.Table[RestoreRow]
	// DNSRecords are operator-defined DNS names (master dns): mesh
	// names and overrides of outside names.
	DNSRecords *store.Table[model.DNSRecord]
	// DNSSettings holds the network-wide DNS settings (one row).
	DNSSettings *store.Table[DNSSettingsRow]
)

// DNSSettingsRow is the network-wide DNS configuration. Without a row the
// defaults apply (DefaultDNSUpstreams).
type DNSSettingsRow struct {
	ID string `json:"id"` // always DNSSettingsID
	// Upstreams are the resolvers every node sends non-mesh queries to, in
	// order, before falling back to its own; empty with Off set means nodes
	// keep using their own resolvers only (and nothing takes over the
	// system's DNS).
	Upstreams []netip.AddrPort `json:"upstreams,omitempty"`
	Off       bool             `json:"off,omitempty"`
	Comment   string           `json:"comment,omitempty"`
	UpdatedBy string           `json:"updated_by"`
	UpdatedAt time.Time        `json:"updated_at"`
}

// DNSSettingsID is the id of the single DNS settings row.
const DNSSettingsID = "dns"

// MaxDNSUpstreams bounds the fallback resolver list.
const MaxDNSUpstreams = 8

// DefaultDNSUpstreams: Google Public DNS, then Cloudflare.
var DefaultDNSUpstreams = []netip.AddrPort{
	netip.MustParseAddrPort("8.8.8.8:53"), netip.MustParseAddrPort("8.8.4.4:53"),
	netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("1.0.0.1:53"),
}

// DNSUpstreams returns the resolvers nodes should use before their own:
// the configured list, the defaults if none is configured, or nil if
// turned off.
func DNSUpstreams(r store.Reader) []netip.AddrPort {
	row, ok := store.Get(r, DNSSettings, DNSSettingsID)
	switch {
	case !ok:
		return slices.Clone(DefaultDNSUpstreams)
	case row.Off:
		return nil
	}
	return slices.Clone(row.Upstreams)
}

func (r *DNSSettingsRow) validate() error {
	if r.ID != DNSSettingsID {
		return fmt.Errorf("dns settings id must be %q", DNSSettingsID)
	}
	if r.Off && len(r.Upstreams) > 0 {
		return errors.New("dns upstreams are either off or a list, not both")
	}
	if !r.Off && len(r.Upstreams) == 0 {
		return errors.New("dns upstreams: give at least one resolver, or turn them off")
	}
	if len(r.Upstreams) > MaxDNSUpstreams {
		return fmt.Errorf("at most %d dns upstreams", MaxDNSUpstreams)
	}
	seen := map[netip.AddrPort]bool{}
	for _, u := range r.Upstreams {
		a := u.Addr()
		if !u.IsValid() || u.Port() == 0 || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.Is4In6() {
			return fmt.Errorf("dns upstream %v is not usable", u)
		}
		if seen[u] {
			return fmt.Errorf("dns upstream %v listed twice", u)
		}
		seen[u] = true
	}
	if len(r.Comment) > model.MaxDNSCommentBytes {
		return fmt.Errorf("comment is longer than %d bytes", model.MaxDNSCommentBytes)
	}
	return nil
}

// RelayServiceUser owns every relay node (docs/relay.md). It is created on
// demand, has no credentials, can never sign in and is never an admin.
const RelayServiceUser = "svc-relay"

// RelayUsageRow is the last usage report a relay sent (persisted now and
// then, so `relay list` has something to show after a restart).
type RelayUsageRow struct {
	NodeID string               `json:"node_id"`
	Report api.RelaySyncRequest `json:"report"`
	At     time.Time            `json:"at"`
}

// RetiredCertRow is an unexpired certificate of a deleted node. Rows are
// pruned once the certificate expires.
type RetiredCertRow struct {
	Serial    string    `json:"serial"` // hex, as in NetMap.RevokedSerials
	NotAfter  time.Time `json:"not_after"`
	NodeID    string    `json:"node_id"`
	NodeName  string    `json:"node_name"`
	RetiredAt time.Time `json:"retired_at"`
}

// TombstoneRow is what is kept of a deleted node for relays: its WireGuard
// key, denylisted until Until. A deleted node is in no snapshot, so nothing
// else names its key, and the tickets it was last issued are good at every
// relay for up to a map lease after the deletion (finding #50). Rows are
// pruned once Until has passed.
type TombstoneRow struct {
	NodeID      string `json:"node_id"`
	NodeName    string `json:"node_name"`
	WGPublicKey []byte `json:"wg_pubkey"`
	// TrancheID is the tranche the node was in (since v0.5.11): only relays
	// serving it are sent the key. Empty in older rows: every relay.
	TrancheID string `json:"tranche_id,omitempty"`
	// HeldIP4 lists the mesh addresses the node left behind: no other node
	// is given one of them while the row lasts. Empty in older rows.
	HeldIP4 []netip.Addr `json:"held_ip4,omitempty"`
	// HeldNames are the names the node left behind (its own, and any it
	// gave up in a rename not long ago), and OwnerUserID whose it was: no
	// other owner's node takes one of them before its time. Empty in
	// older rows: nothing is held.
	HeldNames   []model.HeldName `json:"held_names,omitempty"`
	OwnerUserID string           `json:"owner_user_id,omitempty"`
	DeletedAt   time.Time        `json:"deleted_at"`
	Until       time.Time        `json:"until"`
}

// RenewalRow is a node's last certificate renewal: the chain that was
// issued, kept until the node renews again (or the chain expires). Its
// answer may not have reached the node, or a request with the certificate
// from before may still be on its way: a node that asks again with the
// certificate it asked with before gets this chain, not a refusal and not
// another certificate (finding #93: the answer could be lost on the way,
// and the node was then locked out for good).
type RenewalRow struct {
	NodeID   string    `json:"node_id"`
	From     string    `json:"from"`   // serial (hex) of the certificate the renewal was asked with
	Serial   string    `json:"serial"` // serial of the certificate issued
	Chain    [][]byte  `json:"chain"`  // DER: node certificate, intermediate
	NotAfter time.Time `json:"not_after"`
	At       time.Time `json:"at"`
}

// RestoreRow says that the store was restored from a backup (master
// restore), and when. Nodes that renewed their certificate after the
// backup was taken hold one the restored store has never heard of: for a
// while after At such a certificate is adopted when its node renews with
// it (finding #93).
type RestoreRow struct {
	ID  string    `json:"id"` // always RestoreID
	At  time.Time `json:"at"`
	Seq uint64    `json:"seq"` // the backup's store sequence
}

// RestoreID is the id of the single restore row.
const RestoreID = "restore"

// MarkRestored records that the store was just restored from a backup at
// store sequence seq. master restore calls it.
//
// It also removes every session, and every registration link that the backup
// holds as unused: which of them were ended or used after the backup was taken
// is not known any more. Nor are the nodes that were enrolled since then: the
// addresses they were given are passed over (passNewer).
//
// A rule that is newer than the backup must not keep the store from being
// restored, and a row is checked against all of them whenever it is written. So
// nothing is written but the tranches, each in a commit of its own. The errors
// of those that break a rule (a name reserved since) are in asIs. They stay as
// they were, and give out no address, because that takes a write as well.
func MarkRestored(s *store.Store, actor store.Actor, seq uint64) (asIs []error, err error) {
	var tranches []model.Tranche
	s.View(func(v *store.View) error { tranches = store.List(v, Tranches); return nil })
	for _, t := range tranches {
		if !t.Subnet4.IsValid() {
			continue // the relays'
		}
		err := s.Update(actor, "restore", func(tx *store.Tx) error {
			passNewer(&t, store.Rows(tx, Nodes))
			return store.Put(tx, Tranches, t)
		})
		if errors.Is(err, store.ErrConstraint) {
			asIs = append(asIs, fmt.Errorf("tranche %s: %w", t.Name, err))
		} else if err != nil {
			return nil, err
		}
	}
	return asIs, s.Update(actor, "restore", func(tx *store.Tx) error {
		for _, x := range store.List(tx, Sessions) {
			if err := store.Delete(tx, Sessions, x.ID); err != nil {
				return err
			}
		}
		for _, l := range store.Filter(tx, RegLinks, func(l *RegistrationLink) bool { return l.UsedAt.IsZero() }) {
			if err := store.Delete(tx, RegLinks, l.ID); err != nil {
				return err
			}
		}
		return store.Put(tx, Restores, RestoreRow{ID: RestoreID, At: tx.Now(), Seq: seq})
	})
}

// restoreSkip is how many addresses of a tranche a restore passes over at
// least, or a quarter of them where that is less.
const restoreSkip = 256

// passNewer moves the round in which t's addresses are given out
// (coord.AllocIP4) on by restoreSkip. The next ones in it are what nodes got
// that were enrolled after the backup, and peers may still hold flows, rules
// or known_hosts lines for those: like the address of a deleted node they are
// not for the next one. It goes on by a random part of another quarter of the
// tranche, because the same backup may be restored again: the nodes that were
// enrolled in between are as unknown then.
func passNewer(t *model.Tranche, nodes []*model.Node) {
	last := t.LastIP4
	for _, n := range nodes { // an older tranche doesn't say: the highest in use
		if !t.LastIP4.IsValid() && t.Subnet4.Contains(n.MeshIP4) && (!last.IsValid() || last.Less(n.MeshIP4)) {
			last = n.MeshIP4
		}
	}
	if !t.Subnet4.Contains(last) {
		last = t.Subnet4.Addr()
	}
	a, b, size := last.As4(), t.Subnet4.Addr().As4(), uint32(1)<<(32-t.Subnet4.Bits())
	base := binary.BigEndian.Uint32(b[:])
	var r [4]byte
	rand.Read(r[:])
	quarter := size / 4
	at := (binary.BigEndian.Uint32(a[:]) - base + min(restoreSkip, quarter) + binary.BigEndian.Uint32(r[:])%max(quarter, 1)) % size
	binary.BigEndian.PutUint32(a[:], base+at)
	t.LastIP4 = netip.AddrFrom4(a)
}

// RestoredAt returns when the store was last restored from a backup.
func RestoredAt(r store.Reader) (time.Time, bool) {
	row, ok := store.Get(r, Restores, RestoreID)
	return row.At, ok
}

// SSHLogRow records one SSH certificate issuance (spec §7 "Audit").
type SSHLogRow struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"` // user | host
	NodeID     string   `json:"node_id"`
	TargetID   string   `json:"target_id,omitempty"`
	Principals []string `json:"principals"`
	KeyID      string   `json:"key_id"`
	Touch      bool     `json:"touch,omitempty"`
	// TouchWindow: no touch for this certificate itself; an earlier one
	// for the same login covered it (the record's actor is that touch).
	TouchWindow bool      `json:"touch_window,omitempty"`
	Issued      time.Time `json:"issued"`
	Expires     time.Time `json:"expires"`
}

// PolicyRow holds the access policy (spec §3 "policy"). There is one row.
type PolicyRow struct {
	ID     string        `json:"id"` // always "policy"
	Policy policy.Policy `json:"policy"`
	// NodeNames holds, for each node the policy names (by id), the name it
	// had when the policy was set. The policy means the nodes; these are
	// for the next time the file it came from, which has names, is set
	// (coord.CheckNamesNotMoved). Rows from before it was recorded have none.
	NodeNames map[string]string `json:"node_names,omitempty"`
}

// NewPolicyRow is the row that stores p, set now.
func NewPolicyRow(r store.Reader, p policy.Policy) PolicyRow {
	row := PolicyRow{ID: PolicyID, Policy: p}
	for _, id := range policyRefs(&row, "node") {
		if n, ok := store.Get(r, Nodes, id); ok {
			if row.NodeNames == nil {
				row.NodeNames = map[string]string{}
			}
			row.NodeNames[id] = n.Name
		}
	}
	return row
}

// PolicyID is the id of the single policy row.
const PolicyID = "policy"

// RegistrationLink is a one-time link for registering a hardware key
// (spec §3a). Only a hash of the token is stored, so a copy of the store
// doesn't yield usable links.
type RegistrationLink struct {
	ID        string    `json:"id"` // hex SHA-256 of the token
	UserID    string    `json:"user_id"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	UsedAt    time.Time `json:"used_at,omitzero"`
}

// ConfigRow holds the deployment variables written at init (spec §0).
type ConfigRow struct {
	ID string `json:"id"` // always "deployment"
	validate.Deployment
	// HardwareKeys says whether the hardware-key rule for superadmins and
	// admins is enforced (spec §3a "Key policy"): HardwareKeysEnforce or
	// HardwareKeysWarn. Empty in a store written before the setting
	// existed, until master serve records one at its next start
	// (MigrateHardwareKeys); until then the rule is not enforced.
	HardwareKeys string `json:"hardware_keys,omitempty"`
}

// Values of ConfigRow.HardwareKeys.
const (
	// HardwareKeysEnforce: superadmins and admins register and sign in
	// with attested hardware keys only.
	HardwareKeysEnforce = "enforce"
	// HardwareKeysWarn: the rule is worked out and reported (at start, in
	// master status, at each such sign-in) but refuses nothing.
	HardwareKeysWarn = "warn"
)

// CheckHardwareKeys reports whether mode is a value an operator may set.
func CheckHardwareKeys(mode string) error {
	if mode != HardwareKeysEnforce && mode != HardwareKeysWarn {
		return fmt.Errorf("hardware_keys %q: want %s or %s", mode, HardwareKeysEnforce, HardwareKeysWarn)
	}
	return nil
}

// HardwareKeys returns the recorded setting ("" if none was recorded yet).
func HardwareKeys(r store.Reader) string {
	c, _ := store.Get(r, Config, ConfigID)
	return c.HardwareKeys
}

// ConfigID is the id of the single config row.
const ConfigID = "deployment"

// HostStateRow records host-level settings last seen at startup, so changes
// to .env between restarts leave an audit trail (spec §3b).
type HostStateRow struct {
	ID                  string `json:"id"` // always "host"
	ClassicalAuthSunset string `json:"classical_auth_sunset"`
}

// HostStateID is the id of the single host-state row.
const HostStateID = "host"

// NewID returns a random 128-bit identifier as 26 lowercase base32 chars.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
}

func one(id string) []string { return []string{id} }

func init() {
	s := store.NewSchema()
	Schema = s

	Config = store.Define(s, &store.Table[ConfigRow]{
		Name: "config",
		ID:   func(c *ConfigRow) string { return c.ID },
		Validate: func(c *ConfigRow) error {
			if c.ID != ConfigID {
				return fmt.Errorf("config id must be %q", ConfigID)
			}
			if c.HardwareKeys != "" {
				if err := CheckHardwareKeys(c.HardwareKeys); err != nil {
					return err
				}
			}
			return c.Deployment.Check()
		},
		Check: func(r store.Reader, old, new *ConfigRow) error {
			// Changing deployment variables (the dual-RP window) isn't
			// supported yet; they are fixed at init. relay_domain and
			// gate_domain are the exceptions: relay_domain is set when
			// relays are set up (milestone 8), and gate_domain only names
			// where routes are published. The root CA names the
			// gate_domain it was made with among its excluded names, but
			// it permits nothing outside mesh_domain anyway, and
			// gate_domain can't be inside mesh_domain (Deployment.Check).
			if old != nil {
				o, n := old.Deployment, new.Deployment
				o.RelayDomain, n.RelayDomain = "", ""
				o.GateDomain, n.GateDomain = "", ""
				if !slices.Equal(o.MeshCIDR, n.MeshCIDR) || (o.ControlHost != n.ControlHost || o.RPID != n.RPID || o.MeshDomain != n.MeshDomain) {
					return errors.New("deployment variables other than relay_domain and gate_domain can't be changed yet")
				}
				if new.RelayDomain != old.RelayDomain {
					if err := new.Deployment.CheckNewRelayDomain(); err != nil {
						return err
					}
				}
				if g := new.GateDomain; g != old.GateDomain {
					// A DNS override at or above the new gate domain
					// would answer for its routes (checkDNSRecord).
					for _, rec := range store.Rows(r, DNSRecords) {
						if validate.Within(g, rec.Name) {
							return fmt.Errorf("dns name %q would override the gate domain %s; delete it first", rec.Name, g)
						}
					}
				}
				// A writer that builds the row anew must not drop the
				// setting: an empty one reads as "not enforced".
				if old.HardwareKeys != "" && new.HardwareKeys == "" {
					return errors.New("hardware_keys can't be unset once recorded")
				}
			}
			return nil
		},
	})

	HostState = store.Define(s, &store.Table[HostStateRow]{
		Name: "hoststate",
		ID:   func(h *HostStateRow) string { return h.ID },
	})

	Tranches = store.Define(s, &store.Table[model.Tranche]{
		Name:     "tranche",
		ID:       func(t *model.Tranche) string { return t.ID },
		Validate: (*model.Tranche).Validate,
		Unique: []store.Unique[model.Tranche]{
			{Name: "name", Key: func(t *model.Tranche) (string, bool) { return t.Name, true }},
		},
		Check: checkTranche,
	})

	Users = store.Define(s, &store.Table[model.User]{
		Name:     "user",
		ID:       func(u *model.User) string { return u.ID },
		Validate: (*model.User).Validate,
		Unique: []store.Unique[model.User]{
			{Name: "username", Key: func(u *model.User) (string, bool) { return u.Username, true }},
		},
		Refs: []store.Ref[model.User]{
			{Name: "enroll_tranches", Table: "tranche", IDs: func(u *model.User) []string { return u.EnrollTranches }},
		},
		Check: checkUser,
	})

	// Credentials, sessions and registration links feed no network map and
	// no relay or gate configuration: they are Unwatched, so a sign-in or a
	// renamed key doesn't make every waiting node rebuild its map (findings
	// #43, #104). Every table is classified in TestEveryTableIsClassified.
	Credentials = store.Define(s, &store.Table[model.Credential]{
		Name:      "credential",
		Unwatched: true,
		ID:        func(c *model.Credential) string { return c.ID },
		Validate:  (*model.Credential).Validate,
		Unique: []store.Unique[model.Credential]{{
			Name: "rp_id+credential_id",
			Key: func(c *model.Credential) (string, bool) {
				return c.RPID + " " + base64.RawURLEncoding.EncodeToString(c.CredentialID), true
			},
		}},
		Refs: []store.Ref[model.Credential]{
			{Name: "user", Table: "user", IDs: func(c *model.Credential) []string { return one(c.UserID) }},
		},
		Check: func(r store.Reader, old, new *model.Credential) error {
			if isRelayServiceUser(r, new.UserID) {
				return errors.New(RelayServiceUser + " can't have credentials")
			}
			if old != nil && (old.UserID != new.UserID || old.COSEAlg != new.COSEAlg ||
				string(old.CredentialID) != string(new.CredentialID) || string(old.PublicKey) != string(new.PublicKey) || old.RPID != new.RPID) {
				return errors.New("a credential's user, rp_id, id, algorithm and key are immutable")
			}
			if old != nil && old.Status == model.CredentialRemoved && new.Status != model.CredentialRemoved {
				return errors.New("a removed credential can't be restored")
			}
			return nil
		},
	})

	Sessions = store.Define(s, &store.Table[model.Session]{
		Name:      "session",
		Unwatched: true,
		ID:        func(x *model.Session) string { return x.ID },
		Validate:  (*model.Session).Validate,
		Refs: []store.Ref[model.Session]{
			{Name: "user", Table: "user", IDs: func(x *model.Session) []string { return one(x.UserID) }},
			{Name: "credential", Table: "credential", IDs: func(x *model.Session) []string { return one(x.CredentialID) }},
		},
		Check: func(r store.Reader, _, new *model.Session) error {
			c, ok := store.Get(r, Credentials, new.CredentialID)
			if !ok {
				return nil // reported as a foreign-key error
			}
			if c.UserID != new.UserID {
				return errors.New("session credential belongs to another user")
			}
			if want := authClass(&c); new.AuthClass != want {
				return fmt.Errorf("auth_class %q doesn't match the credential (%s)", new.AuthClass, want)
			}
			return nil
		},
	})

	Groups = store.Define(s, &store.Table[model.Group]{
		Name:     "group",
		ID:       func(g *model.Group) string { return g.ID },
		Validate: (*model.Group).Validate,
		Unique: []store.Unique[model.Group]{
			{Name: "name", Key: func(g *model.Group) (string, bool) { return g.Name, true }},
		},
		Refs: []store.Ref[model.Group]{
			{Name: "members", Table: "user", IDs: func(g *model.Group) []string { return g.Members }},
		},
	})

	Nodes = store.Define(s, &store.Table[model.Node]{
		Name:     "node",
		ID:       func(n *model.Node) string { return n.ID },
		Validate: (*model.Node).Validate,
		Unique: []store.Unique[model.Node]{
			{Name: "name", Key: func(n *model.Node) (string, bool) { return n.Name, true }},
			{Name: "mesh_ip4", Key: func(n *model.Node) (string, bool) { return n.MeshIP4.String(), n.MeshIP4.IsValid() }},
			{Name: "mesh_ip6", Key: func(n *model.Node) (string, bool) { return n.MeshIP6.String(), n.MeshIP6.IsValid() }},
			{Name: "wg_pubkey", Key: func(n *model.Node) (string, bool) { return string(n.WGPublicKey), true }},
		},
		Refs: []store.Ref[model.Node]{
			{Name: "owner", Table: "user", IDs: func(n *model.Node) []string { return one(n.OwnerUserID) }},
			{Name: "tranche", Table: "tranche", IDs: func(n *model.Node) []string { return one(n.TrancheID) }},
		},
		Check: checkNode,
	})

	Pinholes = store.Define(s, &store.Table[model.Pinhole]{
		Name:     "pinhole",
		ID:       func(p *model.Pinhole) string { return p.ID },
		Validate: (*model.Pinhole).Validate,
		Refs: []store.Ref[model.Pinhole]{
			{Name: "from_node", Table: "node", IDs: func(p *model.Pinhole) []string { return one(p.FromNodeID) }},
			{Name: "from_tranche", Table: "tranche", IDs: func(p *model.Pinhole) []string { return one(p.FromTrancheID) }},
			{Name: "to_node", Table: "node", IDs: func(p *model.Pinhole) []string { return one(p.ToNodeID) }},
			{Name: "created_by", Table: "user", IDs: func(p *model.Pinhole) []string { return one(p.CreatedBy) }},
		},
		Check: checkPinhole,
	})

	RegLinks = store.Define(s, &store.Table[RegistrationLink]{
		Name:      "reglink",
		Unwatched: true,
		ID:        func(l *RegistrationLink) string { return l.ID },
		Validate: func(l *RegistrationLink) error {
			if len(l.ID) != 64 || !l.ExpiresAt.After(l.CreatedAt) {
				return errors.New("registration link needs a token hash and a future expiry")
			}
			return nil
		},
		Refs: []store.Ref[RegistrationLink]{
			{Name: "user", Table: "user", IDs: func(l *RegistrationLink) []string { return one(l.UserID) }},
		},
		Check: func(r store.Reader, old, new *RegistrationLink) error {
			if isRelayServiceUser(r, new.UserID) {
				return errors.New(RelayServiceUser + " can't register keys")
			}
			if old != nil && (!old.UsedAt.IsZero() || old.UserID != new.UserID || !old.ExpiresAt.Equal(new.ExpiresAt)) {
				return errors.New("a registration link can only be marked used, once")
			}
			return nil
		},
		// The token hash is not secret, but keep audit rows minimal.
		Redact: func(l *RegistrationLink) any {
			return map[string]any{"user_id": l.UserID, "expires_at": l.ExpiresAt, "used": !l.UsedAt.IsZero()}
		},
	})

	Keys = store.Define(s, &store.Table[ca.Key]{
		Name: "key",
		ID:   func(k *ca.Key) string { return k.ID },
		Validate: func(k *ca.Key) error {
			switch k.Purpose {
			case ca.PurposeRoot, ca.PurposeIdentity:
			case ca.PurposeIntermediate, ca.PurposeSSHUserCA, ca.PurposeSSHHostCA:
				if k.TrancheID == "" {
					return errors.New("tranche keys need a tranche")
				}
			case ca.PurposeRouteAssert, ca.PurposeRelayTicket:
			default:
				return fmt.Errorf("unknown key purpose %q", k.Purpose)
			}
			if len(k.Sealed) == 0 || len(k.PublicKey) == 0 {
				return errors.New("key needs a public key and a sealed private key")
			}
			return nil
		},
		Refs: []store.Ref[ca.Key]{
			{Name: "tranche", Table: "tranche", IDs: func(k *ca.Key) []string { return one(k.TrancheID) }},
		},
		// Keys are never modified, only added (and old intermediates kept
		// until they expire).
		Check: func(_ store.Reader, old, _ *ca.Key) error {
			if old != nil {
				return errors.New("keys are immutable")
			}
			return nil
		},
		Redact: func(k *ca.Key) any {
			return map[string]any{"purpose": k.Purpose, "tranche_id": k.TrancheID, "not_after": k.NotAfter}
		},
	})

	Policies = store.Define(s, &store.Table[PolicyRow]{
		Name: "policy",
		ID:   func(p *PolicyRow) string { return p.ID },
		Validate: func(p *PolicyRow) error {
			if p.ID != PolicyID {
				return fmt.Errorf("policy id must be %q", PolicyID)
			}
			return p.Policy.Validate()
		},
		Refs: []store.Ref[PolicyRow]{
			{Name: "users", Table: "user", IDs: func(p *PolicyRow) []string { return policyRefs(p, "user") }},
			{Name: "groups", Table: "group", IDs: func(p *PolicyRow) []string { return policyRefs(p, "group") }},
			{Name: "nodes", Table: "node", IDs: func(p *PolicyRow) []string { return policyRefs(p, "node") }},
			{Name: "tranches", Table: "tranche", IDs: func(p *PolicyRow) []string { return policyRefs(p, "tranche") }},
		},
	})

	// Issuance records outlive the nodes they mention, so no foreign keys.
	// A journal table: kept on disk, not in memory or snapshots.
	SSHLogs = store.Define(s, &store.Table[SSHLogRow]{
		Name:    "sshlog",
		ID:      func(l *SSHLogRow) string { return l.ID },
		Journal: true,
	})

	Routes = store.Define(s, &store.Table[model.Route]{
		Name:     "route",
		ID:       func(r *model.Route) string { return r.ID },
		Validate: (*model.Route).Validate,
		Unique: []store.Unique[model.Route]{
			{Name: "host", Key: func(r *model.Route) (string, bool) { return r.Host, true }},
		},
		Refs: []store.Ref[model.Route]{
			{Name: "gate_node", Table: "node", IDs: func(r *model.Route) []string { return one(r.GateNodeID) }},
			{Name: "gate_tranche", Table: "tranche", IDs: func(r *model.Route) []string { return one(r.GateTrancheID) }},
			{Name: "target_node", Table: "node", IDs: func(r *model.Route) []string { return one(r.TargetNodeID) }},
			{Name: "created_by", Table: "user", IDs: func(r *model.Route) []string { return one(r.CreatedBy) }},
			{Name: "allowed_users", Table: "user", IDs: func(r *model.Route) []string { return r.AllowedUsers }},
			{Name: "allowed_groups", Table: "group", IDs: func(r *model.Route) []string { return r.AllowedGroups }},
		},
		Check: checkRoute,
	})

	Relays = store.Define(s, &store.Table[model.Relay]{
		Name:     "relay",
		ID:       func(x *model.Relay) string { return x.NodeID },
		Validate: (*model.Relay).Validate,
		Refs: []store.Ref[model.Relay]{
			{Name: "node", Table: "node", IDs: func(x *model.Relay) []string { return one(x.NodeID) }},
			{Name: "serves", Table: "tranche", IDs: func(x *model.Relay) []string { return x.Serves }},
		},
		Check: checkRelay,
	})

	// Usage reports outlive nothing important; no foreign keys, so deleting
	// a relay's node never trips over them (node delete removes them too).
	// Unwatched: a report is shown by relay list and feeds no map.
	RelayUsage = store.Define(s, &store.Table[RelayUsageRow]{
		Name:      "relayusage",
		Unwatched: true,
		ID:        func(u *RelayUsageRow) string { return u.NodeID },
	})
	RetiredCerts = store.Define(s, &store.Table[RetiredCertRow]{
		Name: "retiredcerts",
		ID:   func(r *RetiredCertRow) string { return r.Serial },
	})

	// No foreign keys: the node is gone.
	Tombstones = store.Define(s, &store.Table[TombstoneRow]{
		Name: "tombstone",
		ID:   func(r *TombstoneRow) string { return r.NodeID },
		Validate: func(r *TombstoneRow) error {
			if len(r.WGPublicKey) != 32 || !r.Until.After(r.DeletedAt) {
				return errors.New("a tombstone needs the node's WireGuard key and an end after its start")
			}
			return nil
		},
	})

	// No foreign key to the node: deleting a node must not trip over a
	// renewal it never collected (node delete removes the row too).
	Renewals = store.Define(s, &store.Table[RenewalRow]{
		Name: "renewal",
		// Read only when a node renews: no map, relay or gate configuration
		// depends on it (the node row, written with it, is what they read).
		Unwatched: true,
		ID:        func(r *RenewalRow) string { return r.NodeID },
		Validate: func(r *RenewalRow) error {
			if r.From == "" || r.Serial == "" || len(r.Chain) == 0 {
				return errors.New("a renewal needs both serials and the chain")
			}
			return nil
		},
		// The chain is public, but audit rows stay small.
		Redact: func(r *RenewalRow) any {
			return map[string]any{"node_id": r.NodeID, "from": r.From, "serial": r.Serial, "not_after": r.NotAfter}
		},
	})
	Restores = store.Define(s, &store.Table[RestoreRow]{
		Name: "restore",
		// Read only when a node renews with a certificate the store doesn't
		// know.
		Unwatched: true,
		ID:        func(r *RestoreRow) string { return r.ID },
		Validate: func(r *RestoreRow) error {
			if r.ID != RestoreID || r.At.IsZero() {
				return fmt.Errorf("the restore row has id %q and a time", RestoreID)
			}
			return nil
		},
	})

	DNSRecords = store.Define(s, &store.Table[model.DNSRecord]{
		Name:     "dnsrecord",
		ID:       func(r *model.DNSRecord) string { return r.Name },
		Validate: (*model.DNSRecord).Validate,
		Refs: []store.Ref[model.DNSRecord]{
			{Name: "nodes", Table: "node", IDs: func(r *model.DNSRecord) []string { return r.Nodes }},
			{Name: "tranches", Table: "tranche", IDs: func(r *model.DNSRecord) []string { return r.Tranches }},
		},
		Check: checkDNSRecord,
	})

	DNSSettings = store.Define(s, &store.Table[DNSSettingsRow]{
		Name:     "dnssettings",
		ID:       func(r *DNSSettingsRow) string { return r.ID },
		Validate: (*DNSSettingsRow).validate,
	})
}

// checkDNSRecord places a record. A mesh name (under mesh_domain) must not
// be a name the mesh already uses (the apex, a node's FQDN, a tranche zone,
// the coordinator's mesh TLS name). Any other name is an override, which
// also covers the names under it, so it must not be, or sit above, a name
// the mesh itself depends on (control_host, webauthn_rp_id, gate_domain,
// relay_domain): that would cut nodes off from the coordinator or relays.
// Literal addresses must be outside mesh_cidr (mesh targets are nodes, so
// the answer follows the node's address), and target nodes must have a
// mesh address (not relays).
func checkDNSRecord(r store.Reader, _, new *model.DNSRecord) error {
	d, err := deployment(r)
	if err != nil {
		return err
	}
	if new.Name == d.MeshDomain {
		return fmt.Errorf("dns name %q is the mesh domain itself", new.Name)
	}
	if !validate.Within(new.Name, d.MeshDomain) {
		if validate.Within(d.MeshDomain, new.Name) {
			return fmt.Errorf("dns name %q contains the mesh domain %s", new.Name, d.MeshDomain)
		}
		for _, f := range []struct{ what, name string }{
			{"the coordinator's host (control_host)", d.ControlHost},
			{"the sign-in domain (webauthn_rp_id)", d.RPID},
			{"the gate domain", d.GateDomain},
			{"the relay domain", d.RelayDomain},
		} {
			if f.name != "" && validate.Within(f.name, new.Name) {
				return fmt.Errorf("dns name %q would override %s %s", new.Name, f.what, f.name)
			}
		}
	}
	if new.Name == "master."+d.MeshDomain {
		return fmt.Errorf("dns name %q is the coordinator's mesh TLS name", new.Name)
	}
	tranches := map[string]*model.Tranche{}
	for _, t := range store.Rows(r, Tranches) {
		tranches[t.ID] = t
		if new.Name == t.Name+"."+d.MeshDomain {
			return fmt.Errorf("dns name %q is tranche %s's zone", new.Name, t.Name)
		}
	}
	for _, n := range store.Rows(r, Nodes) {
		if t, ok := tranches[n.TrancheID]; ok && new.Name == n.Name+"."+t.Name+"."+d.MeshDomain {
			return fmt.Errorf("dns name %q is node %s's name", new.Name, n.Name)
		}
	}
	for _, a := range new.Addrs {
		for _, p := range d.MeshCIDR {
			if p.Contains(a.Unmap()) {
				return fmt.Errorf("dns address %v is inside the mesh range %v: name the node instead", a, p)
			}
		}
	}
	for _, id := range new.Nodes {
		n, ok := store.Get(r, Nodes, id)
		if !ok {
			continue // reported as a foreign-key error
		}
		if !n.MeshIP4.IsValid() {
			return fmt.Errorf("node %s has no mesh address (relays can't be dns targets)", n.Name)
		}
	}
	return nil
}

// isRelayServiceUser reports whether a user id is svc-relay.
func isRelayServiceUser(r store.Reader, userID string) bool {
	u, ok := store.Get(r, Users, userID)
	return ok && u.Username == RelayServiceUser
}

// RelayTranche returns the built-in relay tranche, if it exists.
func RelayTranche(r store.Reader) (model.Tranche, bool) {
	ts := store.Filter(r, Tranches, func(t *model.Tranche) bool { return t.Relay })
	if len(ts) != 1 {
		return model.Tranche{}, false
	}
	return ts[0], true
}

func checkUser(r store.Reader, old, new *model.User) error {
	if old != nil && old.Username != new.Username {
		return errors.New("username is immutable")
	}
	svc := new.Username == RelayServiceUser
	if svc && (len(new.Roles) != 1 || new.Roles[0] != model.RoleUser) {
		return errors.New(RelayServiceUser + " is a service user: member only, never admin")
	}
	for _, id := range new.EnrollTranches {
		t, ok := store.Get(r, Tranches, id)
		if !ok {
			continue // reported as a foreign-key error
		}
		if t.Relay != svc {
			if svc {
				return fmt.Errorf("%s owns relays only, not nodes in tranche %q", RelayServiceUser, t.Name)
			}
			return fmt.Errorf("only %s owns nodes in the relay tranche", RelayServiceUser)
		}
	}
	return nil
}

func checkRelay(r store.Reader, _, new *model.Relay) error {
	n, ok := store.Get(r, Nodes, new.NodeID)
	if !ok {
		return nil // reported as a foreign-key error
	}
	if t, ok := store.Get(r, Tranches, n.TrancheID); !ok || !t.Relay {
		return fmt.Errorf("node %q is not in the relay tranche", n.Name)
	}
	for _, id := range new.Serves {
		if t, ok := store.Get(r, Tranches, id); ok && t.Relay {
			return errors.New("a relay can't serve the relay tranche")
		}
	}
	d, err := deployment(r)
	if err != nil {
		return err
	}
	for _, e := range new.Endpoints {
		if err := validate.RelayHost(e.Host, d.RelayDomain); err != nil {
			return err
		}
	}
	return nil
}

// policyRefs returns the ids of one kind that a policy refers to, so they
// are enforced as foreign keys.
func policyRefs(p *PolicyRow, kind string) []string {
	var out []string
	for _, ref := range p.Policy.Refs() {
		if k, id, _ := strings.Cut(ref, ":"); k == kind {
			out = append(out, id)
		}
	}
	return out
}

func authClass(c *model.Credential) string {
	if c.PQ() {
		return model.AuthPQ
	}
	return model.AuthClassical
}

// deployment returns the config row; tranche and node checks need it.
func deployment(r store.Reader) (validate.Deployment, error) {
	c, ok := store.Get(r, Config, ConfigID)
	if !ok {
		return validate.Deployment{}, errors.New("the coordinator is not initialized (no deployment config)")
	}
	return c.Deployment, nil
}

func checkTranche(r store.Reader, old, new *model.Tranche) error {
	if old != nil && (old.Name != new.Name || old.Level != new.Level || old.Gate != new.Gate || old.Relay != new.Relay ||
		old.Subnet4 != new.Subnet4 || old.Subnet6 != new.Subnet6) {
		// Renaming would re-root every name and cert under it; changing the
		// level would promote or demote every node at once (spec §3c).
		return errors.New("a tranche's name, level, gate and relay flags and subnets are immutable")
	}
	d, err := deployment(r)
	if err != nil {
		return err
	}
	if old == nil {
		// A node named like the tranche would answer for "<tranche>" short
		// names, and "<x>.<tranche>" partial ones, through the search domains
		// of every node that may reach it.
		if len(store.Filter(r, Nodes, func(n *model.Node) bool { return n.Name == new.Name })) > 0 {
			return fmt.Errorf("a node is named %q; a tranche can't take a node's name", new.Name)
		}
	}
	if new.Relay {
		return nil // no subnet (model.Tranche.Validate); one per mesh by its unique name
	}
	if !validate.InMesh(d.MeshCIDR, new.Subnet4) {
		return fmt.Errorf("subnet4 %v is outside mesh_cidr", new.Subnet4)
	}
	if new.Subnet6.IsValid() && !validate.InMesh(d.MeshCIDR, new.Subnet6) {
		return fmt.Errorf("subnet6 %v is outside mesh_cidr", new.Subnet6)
	}
	for _, o := range store.Rows(r, Tranches) {
		if o.ID == new.ID {
			continue
		}
		if o.Subnet4.Overlaps(new.Subnet4) || (new.Subnet6.IsValid() && o.Subnet6.IsValid() && o.Subnet6.Overlaps(new.Subnet6)) {
			return fmt.Errorf("subnet overlaps tranche %q", o.Name)
		}
	}
	return nil
}

func checkNode(r store.Reader, old, new *model.Node) error {
	t, ok := store.Get(r, Tranches, new.TrancheID)
	if !ok {
		return nil // reported as a foreign-key error
	}
	if old == nil || old.Name != new.Name {
		// Checked for new names only: a node that holds a name reserved
		// since keeps it.
		if err := checkNewNodeName(r, t, new.Name); err != nil {
			return err
		}
		if err := checkNameNotHeld(r, new.ID, new.OwnerUserID, new.Name); err != nil {
			return err
		}
		if err := checkRecordNotHidden(r, new.ID, t, new.Name); err != nil {
			return err
		}
	}
	if old == nil || old.Name != new.Name || old.TrancheID != new.TrancheID {
		if err := checkNodeDNSName(r, t, new.Name); err != nil {
			return err
		}
	}
	if t.Relay {
		// Relays are not mesh peers: no mesh address (docs/relay.md).
		if new.MeshIP4.IsValid() || new.MeshIP6.IsValid() {
			return errors.New("relay nodes have no mesh address")
		}
	} else {
		if !t.Subnet4.Contains(new.MeshIP4) || new.MeshIP4 == t.Subnet4.Addr() {
			return fmt.Errorf("mesh_ip4 %v is not a host address in tranche %q (%v)", new.MeshIP4, t.Name, t.Subnet4)
		}
		if new.MeshIP6.IsValid() && (!t.Subnet6.IsValid() || !t.Subnet6.Contains(new.MeshIP6)) {
			return fmt.Errorf("mesh_ip6 %v is not inside tranche %q", new.MeshIP6, t.Name)
		}
	}
	owner, ok := store.Get(r, Users, new.OwnerUserID)
	if !ok {
		return nil
	}
	if t.Relay != (owner.Username == RelayServiceUser) {
		return fmt.Errorf("relay nodes, and only they, are owned by %s", RelayServiceUser)
	}
	ownerChanged := old == nil || old.OwnerUserID != new.OwnerUserID
	if ownerChanged && !slices.Contains(owner.EnrollTranches, new.TrancheID) {
		return fmt.Errorf("user %q may not own nodes in tranche %q", owner.Username, t.Name)
	}
	if ownerChanged {
		// Every node is in the map of each of its owner's other nodes, and
		// every member may enroll: without a bound one member could grow the
		// store and every map without limit.
		owned := store.Filter(r, Nodes, func(n *model.Node) bool { return n.OwnerUserID == new.OwnerUserID })
		if len(owned) > model.MaxNodesPerUser {
			return fmt.Errorf("user %q already owns %d nodes, the most one user may; delete one first", owner.Username, model.MaxNodesPerUser)
		}
	}
	if old == nil {
		return nil
	}
	if old.EnrollCredentialID != "" && old.EnrollCredentialID != new.EnrollCredentialID {
		return errors.New("the key that approved a node's enrollment is immutable")
	}
	if string(old.WGPublicKey) != string(new.WGPublicKey) || string(old.MLKEMStatic) != string(new.MLKEMStatic) {
		// Fresh keys mean a fresh enrollment, which creates a new node.
		return errors.New("a node's keys are immutable; re-enroll for new keys")
	}
	if old.TrancheID != new.TrancheID {
		ot, ok := store.Get(r, Tranches, old.TrancheID)
		if !ok {
			return errors.New("previous tranche is missing")
		}
		switch {
		case t.Relay || ot.Relay:
			return errors.New("nodes can't move into or out of the relay tranche; enroll relays there fresh")
		case t.Gate:
			return errors.New("nodes can't be moved into a gate tranche; enroll midway hosts there fresh")
		case ot.Gate:
			// Routes are the only way out of gate, for the node too: its
			// routes would keep granting it their targets from wherever it
			// went (finding #55).
			return errors.New("nodes can't be moved out of a gate tranche; delete the node and enroll it fresh")
		case t.Level <= ot.Level:
			// Promotion is never done in place: old keys may be compromised.
			return fmt.Errorf("moving %q from %q to %q is not a demotion; re-enroll with fresh keys instead",
				new.Name, ot.Name, t.Name)
		}
		// The routes that publish the node were checked against the tranche
		// it was in; they must hold in the one it moves to.
		for _, rt := range store.Rows(r, Routes) {
			if rt.TargetNodeID == new.ID && !routableTranche(t) {
				return fmt.Errorf("route %q publishes %q, and tranche %q is not routable: delete the route first", rt.Host, new.Name, t.Name)
			}
		}
	}
	return nil
}

// Why a node's new name is refused (CheckNodeName).
var (
	ErrNodeNameInvalid = errors.New("no node may have this name")
	ErrNodeNameTaken   = errors.New("this node name is taken")
)

// nodeNameError is a refused node name: its text says why, and it wraps
// ErrNodeNameInvalid or ErrNodeNameTaken.
type nodeNameError struct {
	kind error
	msg  string
}

func (e *nodeNameError) Error() string { return e.msg }
func (e *nodeNameError) Unwrap() error { return e.kind }

// checkNewNodeName checks name as the new name of a node in tranche t: a
// name a node there may take (validate.NodeName, or RelayNodeName in the
// relay tranche), and no tranche's name.
func checkNewNodeName(r store.Reader, t model.Tranche, name string) error {
	checkName := validate.NodeName
	if t.Relay {
		checkName = validate.RelayNodeName
	}
	if err := checkName(name); err != nil {
		return &nodeNameError{ErrNodeNameInvalid, err.Error()}
	}
	if len(store.Filter(r, Tranches, func(o *model.Tranche) bool { return o.Name == name })) > 0 {
		return &nodeNameError{ErrNodeNameTaken, fmt.Sprintf("node name %q is a tranche's name", name)}
	}
	return nil
}

// checkNodeDNSName checks that no DNS record has the name a node called
// name in tranche t would have.
func checkNodeDNSName(r store.Reader, t model.Tranche, name string) error {
	if d, err := deployment(r); err == nil {
		if _, taken := store.Get(r, DNSRecords, name+"."+t.Name+"."+d.MeshDomain); taken {
			return &nodeNameError{ErrNodeNameTaken, fmt.Sprintf("a dns record named %s.%s.%s exists; delete it or pick another node name", name, t.Name, d.MeshDomain)}
		}
	}
	return nil
}

// hidesRecord reports whether a node called name in a tranche whose zone is
// zone (a tranche's name) answers for the short name of the DNS record
// called record. A short name is tried in every tranche zone a node sees
// and in the mesh domain, in that order (coord's orderSearchDomains), and a
// node answers there for its own name and, as services, for every name
// under it: the node git in edge is git.edge.<mesh>, which "git" finds
// before the operator's git.<mesh>, on every node that may reach it. What a
// record is called is the operator's decision, what a node is called its
// owner's, or that of whoever has root on it.
//
// A record in the node's own zone is another matter: it can't have the
// node's exact name (checkNodeDNSName, checkDNSRecord), and one under that
// name (nas.mac.core.<mesh>) is found as such, before the node is asked.
func hidesRecord(d validate.Deployment, tranche map[string]bool, name, zone, record string) bool {
	short, ok := strings.CutSuffix(record, "."+d.MeshDomain)
	if !ok {
		return false // an outside name: no search domain leads to it
	}
	if i := strings.LastIndexByte(short, '.'); i >= 0 && tranche[short[i+1:]] {
		if short[i+1:] == zone {
			return false
		}
		short = short[:i]
	}
	return validate.Within(short, name)
}

// onlyTarget reports whether the record answers with node id and nothing
// else: under the node's own name it leads to the same place.
func onlyTarget(rec *model.DNSRecord, id string) bool {
	return len(rec.Addrs) == 0 && len(rec.Nodes) == 1 && rec.Nodes[0] == id
}

func trancheNameSet(r store.Reader) map[string]bool {
	out := map[string]bool{}
	for _, t := range store.List(r, Tranches) {
		out[t.Name] = true
	}
	return out
}

// HiddenRecords returns the names of the DNS records whose short names node
// id (empty: one not yet made) in tranche t would answer for under the name
// name (hidesRecord). Relays have no name in the mesh's DNS and hide
// nothing.
func HiddenRecords(r store.Reader, id string, t model.Tranche, name string) (records []string) {
	d, err := deployment(r)
	if err != nil || t.Relay {
		return nil
	}
	zones := trancheNameSet(r)
	for _, rec := range store.List(r, DNSRecords) {
		if hidesRecord(d, zones, name, t.Name, rec.Name) && !onlyTarget(&rec, id) {
			records = append(records, rec.Name)
		}
	}
	return records
}

// NodesHidingRecord returns the nodes that answer for the record's short
// name before it does (HiddenRecords seen from the record): nodes that had
// their name before the record was made, or before names were checked
// against records.
func NodesHidingRecord(r store.Reader, rec *model.DNSRecord) []model.Node {
	d, err := deployment(r)
	if err != nil {
		return nil
	}
	zones, tranches := map[string]bool{}, map[string]model.Tranche{}
	for _, t := range store.List(r, Tranches) {
		zones[t.Name], tranches[t.ID] = true, t
	}
	return store.Filter(r, Nodes, func(n *model.Node) bool {
		t, ok := tranches[n.TrancheID]
		return ok && !t.Relay && hidesRecord(d, zones, n.Name, t.Name, rec.Name) && !onlyTarget(rec, n.ID)
	})
}

// checkRecordNotHidden refuses a new node name that would answer for a DNS
// record's short name.
func checkRecordNotHidden(r store.Reader, id string, t model.Tranche, name string) error {
	if hidden := HiddenRecords(r, id, t, name); len(hidden) > 0 {
		return &nodeNameError{ErrNodeNameTaken, fmt.Sprintf("the dns record %s exists: a node named %q would answer for its short name; delete the record or pick another node name", hidden[0], name)}
	}
	return nil
}

// NameHeld reports whether name was, until not long ago, the name of a node
// of another owner than ownerID (renamed since, or deleted), and until
// when no node of ownerID's may take it. The host that had the name may
// still answer to it: its sshd accepts certificates for <login>@<old FQDN>
// until its daemon has heard of the change, and the next holder of the
// name is who such certificates are issued to (round 11). The same owner
// takes a name back at once. id is the node asking (its own held names
// don't count); empty for one not yet made.
func NameHeld(r store.Reader, id, ownerID, name string) (until time.Time, held bool) {
	now := r.Now()
	hold := func(owner string, h model.HeldName) {
		if owner != ownerID && h.Name == name && now.Before(h.Until) && until.Before(h.Until) {
			until, held = h.Until, true
		}
	}
	for _, o := range store.Rows(r, Nodes) {
		if o.ID == id {
			continue
		}
		for _, h := range o.HeldNames {
			hold(o.OwnerUserID, h)
		}
	}
	for _, tb := range store.Rows(r, Tombstones) {
		if tb.NodeID == id {
			continue
		}
		for _, h := range tb.HeldNames {
			hold(tb.OwnerUserID, h)
		}
	}
	return until, held
}

func checkNameNotHeld(r store.Reader, id, ownerID, name string) error {
	if until, held := NameHeld(r, id, ownerID, name); held {
		return &nodeNameError{ErrNodeNameTaken, fmt.Sprintf("the name %q was another owner's node's until a rename or its deletion, and is kept from other owners until %s; pick another name or wait",
			name, until.UTC().Format(time.RFC3339))}
	}
	return nil
}

// CheckNodeName reports whether node n may take name as its new name:
// everything the store refuses of a new name at commit (checkNode, and the
// unique index on names), with the reason. The error wraps
// ErrNodeNameInvalid or ErrNodeNameTaken. Its text names what holds the
// name, which is for admins: callers that answer others word their own.
func CheckNodeName(r store.Reader, n *model.Node, name string) error {
	t, ok := store.Get(r, Tranches, n.TrancheID)
	if !ok {
		return errors.New("the node's tranche is missing")
	}
	if err := checkNewNodeName(r, t, name); err != nil {
		return err
	}
	if err := checkNodeDNSName(r, t, name); err != nil {
		return err
	}
	if err := checkRecordNotHidden(r, n.ID, t, name); err != nil {
		return err
	}
	if len(store.Filter(r, Nodes, func(o *model.Node) bool { return o.Name == name && o.ID != n.ID })) > 0 {
		return &nodeNameError{ErrNodeNameTaken, fmt.Sprintf("a node named %q already exists", name)}
	}
	return checkNameNotHeld(r, n.ID, n.OwnerUserID, name)
}

// routableTranche reports whether routes may target nodes in t (spec §3e).
func routableTranche(t model.Tranche) bool { return t.Routable && t.Level != 0 && !t.Gate && !t.Relay }

func checkPinhole(r store.Reader, old, new *model.Pinhole) error {
	if old == nil || !old.ExpiresAt.Equal(new.ExpiresAt) {
		if !new.ExpiresAt.After(r.Now()) {
			return errors.New("expires_at must be in the future")
		}
	}
	to, ok := store.Get(r, Nodes, new.ToNodeID)
	if !ok {
		return nil
	}
	toT, ok := store.Get(r, Tranches, to.TrancheID)
	if !ok {
		return nil
	}
	var fromT model.Tranche
	if new.FromNodeID != "" {
		from, ok := store.Get(r, Nodes, new.FromNodeID)
		if !ok {
			return nil
		}
		if fromT, ok = store.Get(r, Tranches, from.TrancheID); !ok {
			return nil
		}
	} else if fromT, ok = store.Get(r, Tranches, new.FromTrancheID); !ok {
		return nil
	}
	if fromT.Relay || toT.Relay {
		return errors.New("relays are not mesh peers; pinholes can't involve them")
	}
	if fromT.Gate {
		return errors.New("routes are the only way out of a gate tranche; pinholes can't start there")
	}
	if fromT.Level <= toT.Level {
		return fmt.Errorf("not needed: %q can already open connections to %q (trust flows downhill)", fromT.Name, toT.Name)
	}
	return nil
}

func checkRoute(r store.Reader, old, new *model.Route) error {
	if new.Status == model.RouteActive && (old == nil || !old.ReviewAt.Equal(new.ReviewAt) || old.Status != new.Status) {
		if !new.ReviewAt.After(r.Now()) {
			return errors.New("review_at must be in the future for an active route")
		}
	}
	if new.GateNodeID != "" {
		g, ok := store.Get(r, Nodes, new.GateNodeID)
		if !ok {
			return nil
		}
		if gt, ok := store.Get(r, Tranches, g.TrancheID); ok && !gt.Gate {
			return fmt.Errorf("gate node %q is not in a gate tranche", g.Name)
		}
	} else if gt, ok := store.Get(r, Tranches, new.GateTrancheID); ok && !gt.Gate {
		return fmt.Errorf("tranche %q is not a gate tranche", gt.Name)
	}
	target, ok := store.Get(r, Nodes, new.TargetNodeID)
	if !ok {
		return nil
	}
	tt, ok := store.Get(r, Tranches, target.TrancheID)
	if !ok {
		return nil
	}
	if !routableTranche(tt) {
		return fmt.Errorf("route target %q is in tranche %q, which is not routable", target.Name, tt.Name)
	}
	return nil
}

// FreeSubnet4 returns the first prefix of the given size inside the mesh's
// IPv4 range that no existing tranche overlaps.
func FreeSubnet4(r store.Reader, bits int) (netip.Prefix, error) {
	d, err := deployment(r)
	if err != nil {
		return netip.Prefix{}, err
	}
	var mesh netip.Prefix
	for _, p := range d.MeshCIDR {
		if p.Addr().Is4() {
			mesh = p
		}
	}
	if bits < mesh.Bits() || bits > 30 {
		return netip.Prefix{}, fmt.Errorf("a /%d doesn't fit in mesh range %v", bits, mesh)
	}
	used := store.Rows(r, Tranches)
	step := uint32(1) << (32 - bits)
	base := mesh.Addr().As4()
	start := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	count := uint32(1) << (bits - mesh.Bits())
	for i := uint32(0); i < count; i++ {
		v := start + i*step
		cand := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), bits)
		free := true
		for _, t := range used {
			if t.Subnet4.Overlaps(cand) {
				free = false
				break
			}
		}
		if free {
			return cand, nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("no free /%d left in %v", bits, mesh)
}
