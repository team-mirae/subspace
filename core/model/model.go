// SPDX-License-Identifier: BSD-2-Clause

// Package model defines the control-plane records of docs/spec.md §3 and
// their single-row validation. Cross-row rules (uniqueness, foreign keys,
// tranche ceilings) are enforced by the coordinator's store schema
// (server/db); clients use these types as wire formats.
package model

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/team-mirae/subspace/core/validate"
)

// UserStatus values.
const (
	UserActive    = "active"
	UserSuspended = "suspended"
)

// Roles, most powerful first (master/identity has the rules). Every user has
// exactly one.
const (
	RoleSuperadmin = "superadmin"
	RoleAdmin      = "admin"
	RoleUser       = "user"
	RoleService    = "service" // a service account: never signs in
)

func roleRank(r string) int {
	switch r {
	case RoleSuperadmin:
		return 3
	case RoleAdmin:
		return 2
	case RoleUser:
		return 1
	case RoleService:
		return 0
	}
	return -1
}

// User is a person or service account. Every node has exactly one owner.
type User struct {
	ID          string   `json:"id"`
	Username    string   `json:"username"` // unique, immutable
	DisplayName string   `json:"display_name,omitempty"`
	Status      string   `json:"status"`
	Roles       []string `json:"roles"`
	// EnrollTranches are tranche ids this user may enroll nodes into.
	EnrollTranches []string  `json:"enroll_tranches,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// Validate checks the user on its own.
func (u *User) Validate() error {
	if err := username(u.Username); err != nil {
		return err
	}
	if u.Status != UserActive && u.Status != UserSuspended {
		return fmt.Errorf("status %q: want active or suspended", u.Status)
	}
	if len(u.Roles) != 1 || roleRank(u.Roles[0]) < 0 {
		return fmt.Errorf("roles %q: want exactly one of superadmin, admin, user, service", u.Roles)
	}
	return noDuplicates("enroll_tranches", u.EnrollTranches)
}

// Role returns the user's role.
func (u *User) Role() string {
	if len(u.Roles) == 0 {
		return ""
	}
	return u.Roles[0]
}

// AtLeast reports whether u's role is r or more powerful (a superadmin is
// also an admin; a service account is none of the person roles).
func (u *User) AtLeast(r string) bool {
	if u.Role() == RoleService {
		return r == RoleService
	}
	return roleRank(u.Role()) >= roleRank(r) && roleRank(r) >= 0
}

// username: 1-32 chars, lowercase letters, digits, '-', '.', '_', starting
// with a letter. Also a valid SSH principal.
func username(s string) error {
	if len(s) == 0 || len(s) > 32 {
		return fmt.Errorf("username %q: must be 1-32 characters", s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || i > 0 && (c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_')
		if !ok {
			return fmt.Errorf("username %q: lowercase letters, digits, '-', '.', '_', starting with a letter", s)
		}
	}
	return nil
}

// COSE algorithm identifiers for the classical signatures accepted today
// (spec §3a). PQ algorithms are added in milestone 13.
const (
	COSEAlgES256 = -7
	COSEAlgEdDSA = -8
)

// IsPQAlg reports whether a COSE algorithm is a post-quantum signature
// algorithm. None are accepted yet, so every credential is classical until
// milestone 13 adds them; the sunset rule (§3b) is keyed on this.
func IsPQAlg(alg int) bool { return false }

// Credential status values.
const (
	CredentialActive  = "active"
	CredentialRetired = "retired" // e.g. classical credentials after the sunset
	// CredentialRemoved marks a key its owner removed. The row is kept so
	// audit records and nodes that name it still resolve; it can never sign
	// in again, and the status is final.
	CredentialRemoved = "removed"
)

// MaxNicknameLen is the longest key nickname, in characters.
const MaxNicknameLen = 64

// CleanNickname checks a key nickname a user typed and returns it trimmed.
// The empty string (no nickname) is allowed.
func CleanNickname(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > MaxNicknameLen {
		return "", fmt.Errorf("a key name is at most %d characters", MaxNicknameLen)
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return "", errors.New("a key name can't contain control characters")
		}
	}
	return s, nil
}

// Credential is a registered WebAuthn hardware key.
type Credential struct {
	ID           string `json:"id"`
	UserID       string `json:"user_id"`
	RPID         string `json:"rp_id"`
	CredentialID []byte `json:"credential_id"`
	COSEAlg      int    `json:"cose_alg"`
	PublicKey    []byte `json:"public_key"` // COSE_Key
	AAGUID       []byte `json:"aaguid,omitempty"`
	// Kind is "hardware" or "passkey" (master/identity.Classify), decided
	// at registration when the master checks attestation; empty when it
	// doesn't (no attestation roots configured: every key counts).
	Kind      string `json:"kind,omitempty"`
	SignCount uint32 `json:"sign_count"`
	Nickname  string `json:"nickname,omitempty"`
	Status    string `json:"status"`
	// Position orders the owner's keys on the account page (ascending;
	// ties, such as keys from before ordering existed, by CreatedAt).
	Position int `json:"position,omitempty"`
	// Flagged holds a reason when the credential is suspect (e.g. its
	// signature counter went backwards, a possible clone). A flagged
	// credential can't sign in until an admin clears or revokes it.
	Flagged    string    `json:"flagged,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
}

// Label names the credential for people: its nickname, or a short form
// of its id when it has none.
func (c *Credential) Label() string { return CredentialLabel(c.ID, c.Nickname) }

// CredentialLabel is Label for a credential that may no longer exist
// (nickname ""): "key-" and the first 6 characters of its id.
func CredentialLabel(id, nickname string) string {
	if nickname != "" {
		return nickname
	}
	if id == "" {
		return ""
	}
	return "key-" + id[:min(6, len(id))]
}

// SortCredentials orders keys as their owner arranged them: by Position,
// then by CreatedAt, then by ID.
func SortCredentials(cs []Credential) {
	sort.Slice(cs, func(i, j int) bool {
		a, b := &cs[i], &cs[j]
		if a.Position != b.Position {
			return a.Position < b.Position
		}
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.Before(b.CreatedAt)
		}
		return a.ID < b.ID
	})
}

// PQ reports whether the credential uses a post-quantum algorithm. It is
// derived from COSEAlg, never stored separately, so it can't drift.
func (c *Credential) PQ() bool { return IsPQAlg(c.COSEAlg) }

// Validate checks the credential on its own.
func (c *Credential) Validate() error {
	switch {
	case c.UserID == "":
		return errors.New("credential needs a user")
	case len(c.CredentialID) == 0 || len(c.CredentialID) > 1023:
		return errors.New("credential id must be 1-1023 bytes")
	case len(c.PublicKey) == 0:
		return errors.New("credential needs a public key")
	case len(c.AAGUID) != 0 && len(c.AAGUID) != 16:
		return errors.New("aaguid must be 16 bytes")
	case c.Status != CredentialActive && c.Status != CredentialRetired && c.Status != CredentialRemoved:
		return fmt.Errorf("status %q: want active, retired or removed", c.Status)
	case c.Position < 0:
		return errors.New("position must not be negative")
	}
	if !IsPQAlg(c.COSEAlg) && c.COSEAlg != COSEAlgES256 && c.COSEAlg != COSEAlgEdDSA {
		return fmt.Errorf("cose_alg %d is not accepted", c.COSEAlg)
	}
	if c.RPID == "localhost" { // master serve --dev
		return nil
	}
	return validate.Domain(c.RPID)
}

// Session auth classes.
const (
	AuthClassical = "classical"
	AuthPQ        = "pq"
)

// Session is a signed-in browser or CLI session.
type Session struct {
	ID           string    `json:"id"`
	UserID       string    `json:"user_id"`
	CredentialID string    `json:"credential_id"`
	AuthClass    string    `json:"auth_class"`
	IssuedAt     time.Time `json:"issued_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// Validate checks the session on its own.
func (s *Session) Validate() error {
	if s.AuthClass != AuthClassical && s.AuthClass != AuthPQ {
		return fmt.Errorf("auth_class %q: want classical or pq", s.AuthClass)
	}
	if !s.ExpiresAt.After(s.IssuedAt) {
		return errors.New("session must expire after it is issued")
	}
	return nil
}

// Group is a named set of users, used in policy and route access lists.
type Group struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Members []string `json:"members"` // user ids
}

// Validate checks the group on its own.
func (g *Group) Validate() error {
	if err := validate.Label(g.Name); err != nil {
		return fmt.Errorf("group %w", err)
	}
	return noDuplicates("members", g.Members)
}

// Tranche is a trust zone (spec §3c). Level 0 is the most trusted.
type Tranche struct {
	ID       string `json:"id"`
	Name     string `json:"name"` // DNS label, the <tranche> in names
	Level    int    `json:"level"`
	Exposed  bool   `json:"exposed"`
	Routable bool   `json:"routable"`
	// Gate marks a midway tranche (spec §3e): exposed, never routable,
	// relays nothing, and its nodes don't talk to each other.
	Gate bool `json:"gate,omitempty"`
	// Relay marks the built-in relay tranche (spec §3f, docs/relay.md):
	// one per mesh, named "relay", lowest trust, exposed, never routable.
	// Its nodes are relays, not mesh peers: no subnet, no mesh address, no
	// WireGuard peers, no DNS records, no SSH CAs, and no flow, pinhole or
	// route may involve them.
	Relay       bool         `json:"relay,omitempty"`
	Description string       `json:"description,omitempty"`
	Subnet4     netip.Prefix `json:"subnet4"`
	Subnet6     netip.Prefix `json:"subnet6,omitzero"`
	CreatedAt   time.Time    `json:"created_at"`
	// LastIP4 is the address handed out last; the next node gets the next
	// free one after it (round robin), so a deleted node's address isn't
	// reused until the subnet wraps around.
	LastIP4 netip.Addr `json:"last_ip4,omitzero"`
	// (Rows written before milestone 8 may still carry may_relay_for; it is
	// obsolete, relays are configured per relay with Relay.Serves, and the
	// field is ignored on load and dropped on the next write.)
}

// Validate checks the tranche on its own.
func (t *Tranche) Validate() error {
	if t.Relay {
		switch {
		case t.Name != RelayTrancheName:
			return fmt.Errorf("the relay tranche must be named %q", RelayTrancheName)
		case !t.Exposed || t.Routable || t.Gate:
			return errors.New("the relay tranche is exposed, never routable, and not a gate")
		case t.Subnet4.IsValid() || t.Subnet6.IsValid():
			return errors.New("the relay tranche has no mesh subnet")
		}
		return nil
	}
	if err := validate.Label(t.Name); err != nil {
		return fmt.Errorf("tranche %w", err)
	}
	if t.Level < 0 || t.Level > 1000 {
		return fmt.Errorf("level %d out of range 0-1000", t.Level)
	}
	if t.Level == 0 && t.Routable {
		return errors.New("level-0 tranches are never routable (spec §3e)")
	}
	if t.Gate && (!t.Exposed || t.Routable) {
		return errors.New("a gate tranche must be exposed and not routable")
	}
	if !t.Subnet4.IsValid() || !t.Subnet4.Addr().Is4() || t.Subnet4 != t.Subnet4.Masked() {
		return fmt.Errorf("subnet4 %v: need a canonical IPv4 prefix", t.Subnet4)
	}
	if t.Subnet6.IsValid() && (!t.Subnet6.Addr().Is6() || t.Subnet6 != t.Subnet6.Masked()) {
		return fmt.Errorf("subnet6 %v: need a canonical IPv6 prefix", t.Subnet6)
	}
	return nil
}

// Node status and datapath values.
const (
	NodeActive      = "active"
	NodeDisabled    = "disabled"
	NodeQuarantined = "quarantined"

	DatapathKernel    = "kernel"
	DatapathUserspace = "userspace"
)

// MaxNodesPerUser is the most nodes one user may own.
const MaxNodesPerUser = 100

// Node is an enrolled machine.
type Node struct {
	ID          string `json:"id"`
	OwnerUserID string `json:"owner_user_id"`
	TrancheID   string `json:"tranche_id"`
	Name        string `json:"name"` // unique mesh-wide
	// MeshIP4 is required for every node except relays (relay-tranche
	// nodes have no mesh address); the store enforces which.
	MeshIP4       netip.Addr `json:"mesh_ip4,omitzero"`
	MeshIP6       netip.Addr `json:"mesh_ip6,omitzero"`
	OS            string     `json:"os,omitempty"`
	Arch          string     `json:"arch,omitempty"`
	Datapath      string     `json:"datapath,omitempty"`
	ClientVersion string     `json:"client_version,omitempty"`
	WGPublicKey   []byte     `json:"wg_pubkey"`           // 32 bytes
	MLKEMStatic   []byte     `json:"mlkem_static_pubkey"` // ML-KEM-768 encapsulation key
	CertSerial    string     `json:"node_cert_serial,omitempty"`
	// CertNotAfter is when the certificate CertSerial expires.
	CertNotAfter time.Time `json:"node_cert_not_after,omitzero"`
	// PrevCertSerial is the certificate the last renewal was asked with
	// (normally the one CertSerial replaced), and PrevCertNotAfter when it
	// expires. Until PrevCertUntil it authenticates the node like the
	// current one: the node holds only that one until the renewal's answer
	// has arrived and been saved. After that, and for RenewGrace after it
	// expired, it is still good for renewing (finding #93).
	PrevCertSerial   string    `json:"prev_cert_serial,omitempty"`
	PrevCertNotAfter time.Time `json:"prev_cert_not_after,omitzero"`
	PrevCertUntil    time.Time `json:"prev_cert_until,omitzero"`
	// NodeCerts are the unexpired node certificates issued to the node, the
	// current one included, so all of them are revoked with it and not
	// only the newest (finding #49). ServiceCerts are the unexpired service
	// certificates issued to it. RevokedCerts are certificates of this
	// node retired before they expire (issued for an owner, tranche or
	// name it no longer has). All are pruned once expired.
	NodeCerts    []IssuedCert `json:"node_certs,omitempty"`
	ServiceCerts []IssuedCert `json:"service_certs,omitempty"`
	RevokedCerts []IssuedCert `json:"revoked_certs,omitempty"`
	// RestrictScope optionally narrows what the node may reach; it can
	// never widen the owner's scope. It lists policy targets by id,
	// comma-separated (self, user:<id>, group:<id>, node:<id>,
	// tranche:<id>): the node opens connections only to nodes one of them
	// matches. Empty means no extra restriction. Set with `master node
	// restrict`.
	RestrictScope string `json:"restrict_scope,omitempty"`
	// ExitUsers, when not empty, make the node an exit node: the nodes of
	// these users (ids) may send internet traffic through it. Set with
	// `master node exit`.
	ExitUsers    []string  `json:"exit_users,omitempty"`
	KeyExpiresAt time.Time `json:"key_expires_at"`
	LastSeen     time.Time `json:"last_seen,omitzero"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	// EnrollCredentialID is the security key (Credential.ID) that approved
	// the node's enrollment; it never changes. LastCredentialID and
	// LastCredentialAt record the most recent key approval for the node
	// (enrollment, then each touch-approved SSH certificate it requests).
	// They are plain ids, not references, so removing a key keeps history.
	EnrollCredentialID string    `json:"enroll_credential_id,omitempty"`
	LastCredentialID   string    `json:"last_credential_id,omitempty"`
	LastCredentialAt   time.Time `json:"last_credential_at,omitzero"`
	// HeldIP4 lists mesh addresses the node gave up when it was moved to
	// another tranche, each until the time before which no other node is
	// given it. Entries past their time are dropped at the next move.
	HeldIP4 []HeldAddr `json:"held_ip4,omitempty"`
	// HeldNames lists the names the node gave up in a rename, each until
	// the time before which no other owner's node takes it: the host may
	// still answer to the old name (its sshd accepts logins for it until
	// the daemon has reconfigured it), and peers may still hold it in a
	// map. Entries past their time are dropped at the next rename.
	HeldNames []HeldName `json:"held_names,omitempty"`
}

// MaxHeldNames bounds Node.HeldNames: the most recent are kept.
const MaxHeldNames = 32

// HeldName is a node name a node no longer has and the time until which
// it is kept from other owners' nodes.
type HeldName struct {
	Name  string    `json:"name"`
	Until time.Time `json:"until"`
}

// HoldName records that the node is giving up its name (it is about to be
// renamed to next), held until until; a held name it takes back is held
// no longer. The caller sets the new name and writes the row.
func (n *Node) HoldName(next string, now, until time.Time) {
	held := n.HeldNames[:0:0]
	for _, h := range n.HeldNames {
		if now.Before(h.Until) && h.Name != next && h.Name != n.Name {
			held = append(held, h)
		}
	}
	if n.Name != "" && n.Name != next {
		held = append(held, HeldName{Name: n.Name, Until: until})
	}
	if len(held) > MaxHeldNames {
		held = held[len(held)-MaxHeldNames:]
	}
	n.HeldNames = held
}

// HeldAddr is a mesh address a node no longer uses and the time until
// which it is kept out of use.
type HeldAddr struct {
	IP    netip.Addr `json:"ip"`
	Until time.Time  `json:"until"`
}

// IssuedCert identifies an X.509 certificate issued to a node.
type IssuedCert struct {
	Serial   string    `json:"serial"` // hex, as in NetMap.RevokedSerials
	NotAfter time.Time `json:"not_after"`
}

// RenewGrace is how long after it expired a node certificate can still be
// renewed: a node that was off, or cut off from the coordinator, for longer
// than a certificate lasts comes back by itself (finding #93).
const RenewGrace = 30 * 24 * time.Hour

// PruneCerts drops expired entries from NodeCerts, ServiceCerts and
// RevokedCerts, and the previous certificate once it is past renewing.
func (n *Node) PruneCerts(now time.Time) {
	expired := func(c IssuedCert) bool { return now.After(c.NotAfter) }
	n.NodeCerts = slices.DeleteFunc(n.NodeCerts, expired)
	n.ServiceCerts = slices.DeleteFunc(n.ServiceCerts, expired)
	n.RevokedCerts = slices.DeleteFunc(n.RevokedCerts, expired)
	if len(n.NodeCerts) == 0 {
		n.NodeCerts = nil
	}
	if len(n.ServiceCerts) == 0 {
		n.ServiceCerts = nil
	}
	if len(n.RevokedCerts) == 0 {
		n.RevokedCerts = nil
	}
	if n.PrevCertSerial != "" && now.After(n.PrevCertNotAfter.Add(RenewGrace)) {
		n.PrevCertSerial, n.PrevCertNotAfter, n.PrevCertUntil = "", time.Time{}, time.Time{}
	}
}

// LiveCerts lists the unexpired certificates issued to the node that are
// on record: its node certificates (current, previous and any other still
// valid) and its service certificates. certNotAfter stands in for the
// current certificate's expiry on rows from before it was recorded.
func (n *Node) LiveCerts(now, certNotAfter time.Time) []IssuedCert {
	var out []IssuedCert
	add := func(c IssuedCert) {
		if c.Serial != "" && now.Before(c.NotAfter) && !slices.ContainsFunc(out, func(x IssuedCert) bool { return x.Serial == c.Serial }) {
			out = append(out, c)
		}
	}
	na := n.CertNotAfter
	if na.IsZero() {
		na = certNotAfter
	}
	add(IssuedCert{Serial: n.CertSerial, NotAfter: na})
	add(IssuedCert{Serial: n.PrevCertSerial, NotAfter: n.PrevCertNotAfter})
	for _, c := range n.NodeCerts {
		add(c)
	}
	for _, c := range n.ServiceCerts {
		add(c)
	}
	return out
}

// RetireCerts revokes every certificate issued to the node that is still
// valid: its node certificates, superseded ones included, and its service
// certificates (its owner, tranche or name is changing; the node renews
// into the new identity). certNotAfter is used when CertNotAfter is
// unknown.
func (n *Node) RetireCerts(now, certNotAfter time.Time) {
	n.PruneCerts(now)
	for _, c := range n.LiveCerts(now, certNotAfter) {
		if !slices.ContainsFunc(n.RevokedCerts, func(x IssuedCert) bool { return x.Serial == c.Serial }) {
			n.RevokedCerts = append(n.RevokedCerts, c)
		}
	}
	n.ServiceCerts = nil
}

// KEMPublicKeySize is the size of a node's static keyx public key under
// sx1: an ML-KEM-1024 encapsulation key and a P-521 point (core/keyx checks
// that the two agree).
const KEMPublicKeySize = 1568 + 133

// Validate checks the node on its own. The name is checked for form only:
// reserved names are refused when a node takes a name (db.checkNewNodeName,
// enrollment, rename), not on every write, so a node that holds one keeps it
// and can still renew its certificate.
func (n *Node) Validate() error {
	if err := validate.LabelSyntax(n.Name); err != nil {
		return fmt.Errorf("node %w", err)
	}
	switch {
	case n.OwnerUserID == "":
		return errors.New("every node needs an owner")
	case n.TrancheID == "":
		return errors.New("every node needs a tranche")
	case n.MeshIP4.IsValid() && !n.MeshIP4.Is4():
		return fmt.Errorf("mesh_ip4 %v is not IPv4", n.MeshIP4)
	case n.MeshIP6.IsValid() && !n.MeshIP6.Is6():
		return fmt.Errorf("mesh_ip6 %v is not IPv6", n.MeshIP6)
	case len(n.WGPublicKey) != 32:
		return errors.New("wg_pubkey must be 32 bytes")
	case len(n.MLKEMStatic) != KEMPublicKeySize:
		return fmt.Errorf("mlkem_static_pubkey must be %d bytes", KEMPublicKeySize)
	case n.KeyExpiresAt.IsZero():
		return errors.New("key_expires_at is required")
	}
	switch n.Status {
	case NodeActive, NodeDisabled, NodeQuarantined:
	default:
		return fmt.Errorf("status %q: want active, disabled or quarantined", n.Status)
	}
	switch n.Datapath {
	case "", DatapathKernel, DatapathUserspace:
	default:
		return fmt.Errorf("datapath %q: want kernel or userspace", n.Datapath)
	}
	for _, ref := range RestrictScopeTargets(n.RestrictScope) {
		kind, id, ok := strings.Cut(ref, ":")
		if ref != "self" && (!ok || id == "" || !slices.Contains([]string{"user", "group", "node", "tranche"}, kind)) {
			return fmt.Errorf("restrict_scope entry %q: want self, user:<id>, group:<id>, node:<id> or tranche:<id>", ref)
		}
	}
	for i, u := range n.ExitUsers {
		if u == "" || slices.Contains(n.ExitUsers[:i], u) {
			return fmt.Errorf("exit_users: empty or repeated user id %q", u)
		}
	}
	return nil
}

// RestrictScopeTargets splits a node's restrict_scope into its targets
// (policy target references, comma-separated); nil for no restriction,
// which is the empty string and nothing else: a scope of blanks is one
// target that matches nothing, as it always was, not a restriction lifted.
func RestrictScopeTargets(scope string) []string {
	if scope == "" {
		return nil
	}
	out := strings.Split(scope, ",")
	for i := range out {
		out[i] = strings.TrimSpace(out[i])
	}
	return out
}

// PortRange is an inclusive range of ports for one protocol.
type PortRange struct {
	Proto string `json:"proto"` // tcp | udp
	From  uint16 `json:"from"`
	To    uint16 `json:"to"`
}

// Validate checks the range.
func (p PortRange) Validate() error {
	if p.Proto != "tcp" && p.Proto != "udp" {
		return fmt.Errorf("proto %q: want tcp or udp", p.Proto)
	}
	if p.From == 0 || p.To < p.From {
		return fmt.Errorf("port range %d-%d is invalid", p.From, p.To)
	}
	return nil
}

// Limits on standing exceptions to the tranche ceiling (spec §3c, §3e).
const (
	MaxPinholeLifetime = 90 * 24 * time.Hour
	MaxRouteReview     = 180 * 24 * time.Hour
)

// Pinhole lets a less-trusted source open connections to one node, for a
// limited time, with a written reason.
type Pinhole struct {
	ID            string      `json:"id"`
	FromNodeID    string      `json:"from_node_id,omitempty"`    // exactly one of
	FromTrancheID string      `json:"from_tranche_id,omitempty"` // these two
	ToNodeID      string      `json:"to_node_id"`
	Ports         []PortRange `json:"ports"`
	Reason        string      `json:"reason"`
	CreatedBy     string      `json:"created_by"` // user id
	CreatedAt     time.Time   `json:"created_at"`
	// RenewedAt is set by each renewal (a fresh step-up action); the 90-day
	// limit counts from the later of CreatedAt and RenewedAt.
	RenewedAt time.Time `json:"renewed_at,omitzero"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Validate checks the pinhole on its own.
func (p *Pinhole) Validate() error {
	if (p.FromNodeID == "") == (p.FromTrancheID == "") {
		return errors.New("a pinhole needs exactly one source: a node or a tranche")
	}
	if p.ToNodeID == "" || p.CreatedBy == "" {
		return errors.New("a pinhole needs a destination node and a creator")
	}
	if len(p.Reason) < 3 {
		return errors.New("a pinhole needs a written reason")
	}
	if len(p.Ports) == 0 {
		return errors.New("a pinhole needs at least one port range")
	}
	for _, r := range p.Ports {
		if err := r.Validate(); err != nil {
			return err
		}
	}
	life := p.ExpiresAt.Sub(later(p.CreatedAt, p.RenewedAt))
	if life <= 0 || life > MaxPinholeLifetime {
		return fmt.Errorf("pinhole lifetime %v: must be positive and at most 90 days", life)
	}
	return nil
}

// Route access modes.
const (
	AccessPublic = "public"
	AccessUser   = "user"
	AccessMesh   = "mesh"
)

// Route status values.
const (
	RouteActive   = "active"
	RouteDisabled = "disabled"
)

// Route publishes one mesh service through midway (spec §3e).
type Route struct {
	ID             string   `json:"id"`
	Host           string   `json:"host"`                      // label under gate_domain
	GateNodeID     string   `json:"gate_node_id,omitempty"`    // exactly one of
	GateTrancheID  string   `json:"gate_tranche_id,omitempty"` // these two
	TargetNodeID   string   `json:"target_node_id"`
	TargetPort     uint16   `json:"target_port"`
	UpstreamScheme string   `json:"upstream_scheme"` // http | https
	Access         string   `json:"access"`
	AllowedUsers   []string `json:"allowed_users,omitempty"`
	AllowedGroups  []string `json:"allowed_groups,omitempty"`
	Paths          []string `json:"paths"`
	Methods        []string `json:"methods,omitempty"`
	BodyLimit      int64    `json:"body_limit,omitempty"`
	Rate           string   `json:"rate,omitempty"`
	Jail           string   `json:"jail,omitempty"`
	Geo            string   `json:"geo,omitempty"`
	DenyAnonymizer bool     `json:"deny_anonymizers,omitempty"`
	// CrossOrigin lets other sites' pages send state-changing requests and
	// WebSocket upgrades to a user or mesh route (v0.5.8). Off by default:
	// midway refuses them unless the browser marks them same-origin
	// (finding #39), which a real cross-origin API has to opt out of.
	CrossOrigin bool `json:"cross_origin,omitempty"`
	// Compress makes midway gzip compressible responses the upstream
	// sent uncompressed (v0.5.8). Only for public routes: compressing
	// pages that mix secrets with reflected input leaks them (BREACH).
	Compress  bool      `json:"compress,omitempty"`
	ReviewAt  time.Time `json:"review_at"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	// RenewedAt is set by each renewal; the 180-day limit counts from the
	// later of CreatedAt and RenewedAt.
	RenewedAt time.Time `json:"renewed_at,omitzero"`
	Status    string    `json:"status"`
}

// Validate checks the route on its own.
func (r *Route) Validate() error {
	if err := validate.Label(r.Host); err != nil {
		return fmt.Errorf("route %w", err)
	}
	if (r.GateNodeID == "") == (r.GateTrancheID == "") {
		return errors.New("a route needs exactly one gate: a midway node or the gate tranche")
	}
	if r.TargetNodeID == "" || r.TargetPort == 0 || r.CreatedBy == "" {
		return errors.New("a route needs a target node, a target port and a creator")
	}
	if r.UpstreamScheme != "http" && r.UpstreamScheme != "https" {
		return fmt.Errorf("upstream_scheme %q: want http or https", r.UpstreamScheme)
	}
	switch r.Access {
	case AccessPublic:
		if len(r.AllowedUsers)+len(r.AllowedGroups) > 0 {
			return errors.New("public routes take no user or group list")
		}
	case AccessUser, AccessMesh:
		if len(r.AllowedUsers)+len(r.AllowedGroups) == 0 {
			return fmt.Errorf("%s routes need at least one allowed user or group", r.Access)
		}
	default:
		return fmt.Errorf("access %q: want public, user or mesh", r.Access)
	}
	if len(r.Paths) == 0 {
		return errors.New("a route with no paths serves nothing; list at least one path prefix")
	}
	for _, p := range r.Paths {
		if len(p) == 0 || p[0] != '/' {
			return fmt.Errorf("path %q must start with /", p)
		}
	}
	if r.BodyLimit < 0 {
		return errors.New("body_limit must not be negative")
	}
	if r.Compress && r.Access != AccessPublic {
		return errors.New("compress is for public routes only: compressing pages that mix secrets with reflected input leaks them")
	}
	if r.Status != RouteActive && r.Status != RouteDisabled {
		return fmt.Errorf("status %q: want active or disabled", r.Status)
	}
	// A disabled route serves nothing, so its rules are checked when it is
	// enabled: a route with a rule from before these checks existed can
	// always be disabled.
	if r.Status == RouteActive {
		if err := r.CheckRules(); err != nil {
			return err
		}
	}
	review := r.ReviewAt.Sub(later(r.CreatedAt, r.RenewedAt))
	if review <= 0 || review > MaxRouteReview {
		return fmt.Errorf("route review date %v after creation or renewal: must be positive and at most 180 days", review)
	}
	return noDuplicates("allowed_users", r.AllowedUsers)
}

// RouteMethods are the HTTP methods a route may allow.
var RouteMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

// CheckRules checks the rules midway parses for itself: rate, jail and
// methods. A value midway couldn't read used to fall back to the default
// or switch the rule off (`5/min` became 20/s, `NaN/s` never limited), so a
// typo weakened a route instead of failing (finding #74). The coordinator
// refuses such a route, and leaves one that is already stored out of the
// gate configuration until it is corrected.
func (r *Route) CheckRules() error {
	if err := CheckRate(r.Rate); err != nil {
		return err
	}
	if err := CheckJail(r.Jail); err != nil {
		return err
	}
	for _, m := range r.Methods {
		// In any case: midway compares methods that way, and routes
		// stored with "get" keep working.
		if !slices.ContainsFunc(RouteMethods, func(known string) bool { return strings.EqualFold(known, m) }) {
			return fmt.Errorf("method %q: want one of %s", m, strings.Join(RouteMethods, ", "))
		}
	}
	return nil
}

// decimal parses a plain decimal number: digits with at most one point, no
// sign, exponent, "Inf" or "NaN".
func decimal(s string) (float64, bool) {
	if s == "" || strings.Count(s, ".") > 1 || strings.Trim(s, "0123456789.") != "" || s == "." {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	return v, err == nil && !math.IsInf(v, 0) && !math.IsNaN(v)
}

// CheckRate checks a route's rate: "" (midway's default), or N/s, N/m or
// N/h with N a positive decimal number of requests per client.
func CheckRate(s string) error {
	if s == "" {
		return nil
	}
	n, unit, ok := strings.Cut(s, "/")
	v, num := decimal(n)
	if !ok || !num || v <= 0 || (unit != "s" && unit != "m" && unit != "h") {
		return fmt.Errorf("rate %q: want N/s, N/m or N/h with N above 0, e.g. 10/s or 600/h", s)
	}
	return nil
}

// maxJail is the longest jail a route may have: a hundred years, which is for
// good. midway looks back over twice the duration, and past 146 years that is
// more than a time.Duration holds.
const maxJail = 100 * 365 * 24 * time.Hour

// CheckJail checks a route's jail: "" (midway's default), or N/D: N
// strikes within the duration D jail a client for D. N is a positive whole
// number and D a positive duration in h, m and s, maxJail at most.
func CheckJail(s string) error {
	if s == "" {
		return nil
	}
	n, d, ok := strings.Cut(s, "/")
	v, err1 := strconv.Atoi(n)
	dur, err2 := time.ParseDuration(d)
	if !ok || err1 != nil || strings.Trim(n, "0123456789") != "" || v <= 0 || err2 != nil || dur <= 0 {
		return fmt.Errorf("jail %q: want N/D with N strikes above 0 and D a duration above 0 in h, m and s, e.g. 20/10m or 5/24h", s)
	}
	if dur > maxJail {
		return fmt.Errorf("jail %q: the duration may be %dh at most", s, int(maxJail.Hours()))
	}
	return nil
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func noDuplicates(field string, l []string) error {
	seen := map[string]bool{}
	for _, v := range l {
		if v == "" {
			return fmt.Errorf("%s contains an empty id", field)
		}
		if seen[v] {
			return fmt.Errorf("%s lists %q twice", field, v)
		}
		seen[v] = true
	}
	return nil
}

// RelayTrancheName is the built-in relay tranche's name (a reserved label,
// so no user tranche can take it).
const RelayTrancheName = "relay"

// Relay status values.
const (
	RelayActive   = "active"
	RelayDisabled = "disabled"
)

// Relay is a relay node's configuration (docs/relay.md). The node itself
// (identity, owner svc-relay) is a Node in the relay tranche.
type Relay struct {
	NodeID    string          `json:"node_id"`
	Priority  uint32          `json:"priority"` // lower is tried first
	Endpoints []RelayEndpoint `json:"endpoints"`
	// Serves limits which tranches' nodes may use this relay (tranche ids);
	// empty means all. A relay sees who talks to whom, so keep it away from
	// tranches whose metadata it shouldn't learn.
	Serves    []string  `json:"serves,omitempty"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// RelayEndpoint is a relay listener. Host must be a name under the
// deployment's relay_domain or an IP literal (validate.RelayHost).
type RelayEndpoint struct {
	Transport string `json:"transport"` // udp | tls
	Host      string `json:"host"`
	Port      uint16 `json:"port"`
}

// Validate checks the relay record on its own (the host-name rule needs the
// deployment and is checked with validate.RelayHost).
func (r *Relay) Validate() error {
	if r.NodeID == "" {
		return errors.New("a relay needs its node")
	}
	switch r.Status {
	case RelayActive, RelayDisabled:
	default:
		return fmt.Errorf("status %q: want active or disabled", r.Status)
	}
	// A newly enrolled relay is disabled and has no endpoints until an admin
	// configures it; only an active relay must be reachable somewhere.
	if r.Status == RelayActive && len(r.Endpoints) == 0 {
		return errors.New("an active relay needs at least one endpoint")
	}
	for _, e := range r.Endpoints {
		if (e.Transport != "udp" && e.Transport != "tls") || e.Host == "" || e.Port == 0 {
			return fmt.Errorf("endpoint %+v: want transport udp|tls, a host and a port", e)
		}
	}
	return noDuplicates("serves", r.Serves)
}

// DNSRecord is an operator-defined DNS name (master dns set). It
// answers A/AAAA queries on every node that receives it in its network map.
// Targets are nodes (by id: the answer follows the node's current mesh
// address) and/or literal addresses outside the mesh range.
//
// The name is either under mesh_domain (a mesh name) or any other name (an
// override): an override answers for the name and every name under it,
// ahead of any resolver, so 0.0.0.0 or :: as its only target blocks a
// domain (e.g. an ad server) on every node that receives it.
type DNSRecord struct {
	Name     string       `json:"name"`            // FQDN, lowercase, no trailing dot; the row id
	Nodes    []string     `json:"nodes,omitempty"` // node ids
	Addrs    []netip.Addr `json:"addrs,omitempty"` // literal A/AAAA answers, outside mesh_cidr
	Tranches []string     `json:"tranches,omitempty"`
	// Tranches limits which nodes receive the record (tranche ids); empty
	// means every node that may see it (see coord's map building).
	Comment   string    `json:"comment,omitempty"` // why it exists
	CreatedBy string    `json:"created_by"`        // store actor, e.g. "host:root"
	CreatedAt time.Time `json:"created_at"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

// DNS record limits.
const (
	MaxDNSTargets      = 16
	MaxDNSCommentBytes = 500
)

// Validate checks the record on its own; placement under mesh_domain and
// collisions are checked with the store (db).
func (r *DNSRecord) Validate() error {
	if r.Name != strings.ToLower(r.Name) || strings.HasSuffix(r.Name, ".") {
		return fmt.Errorf("dns name %q must be lowercase without a trailing dot", r.Name)
	}
	if err := validate.Domain(r.Name); err != nil {
		return fmt.Errorf("dns %w", err)
	}
	n := len(r.Nodes) + len(r.Addrs)
	if n == 0 {
		return errors.New("a dns record needs at least one target (a node or an address)")
	}
	if n > MaxDNSTargets {
		return fmt.Errorf("a dns record has at most %d targets", MaxDNSTargets)
	}
	seen := map[netip.Addr]bool{}
	for _, a := range r.Addrs {
		// 0.0.0.0 and :: are allowed: they block the name.
		if !a.IsValid() || a.Zone() != "" || a.IsMulticast() {
			return fmt.Errorf("dns address %v is not usable", a)
		}
		if a.Is4In6() {
			return fmt.Errorf("dns address %v: write IPv4 addresses as IPv4", a)
		}
		if seen[a] {
			return fmt.Errorf("dns address %v listed twice", a)
		}
		seen[a] = true
	}
	if slices.Contains(r.Nodes, "") || len(slices.Compact(slices.Sorted(slices.Values(r.Nodes)))) != len(r.Nodes) {
		return errors.New("dns record nodes must be distinct and non-empty")
	}
	if len(r.Comment) > MaxDNSCommentBytes {
		return fmt.Errorf("dns comment is longer than %d bytes", MaxDNSCommentBytes)
	}
	for _, c := range r.Comment {
		if unicode.IsControl(c) {
			return errors.New("dns comment must not contain control characters")
		}
	}
	if r.CreatedBy == "" || r.CreatedAt.IsZero() || r.UpdatedBy == "" || r.UpdatedAt.IsZero() {
		return errors.New("a dns record needs created_by/at and updated_by/at")
	}
	return nil
}
