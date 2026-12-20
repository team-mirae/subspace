// SPDX-License-Identifier: BSD-2-Clause

// Package policy evaluates who may open connections to whom (docs/spec.md
// §3 "Effective access", §3c, §4). The coordinator uses it to build each
// node's peer list and inbound filter, and `master policy test` uses it
// to explain decisions, so both always agree.
//
// A new connection from node A to node B on a port is allowed only if:
//  1. tranche ceiling: A's tranche may open connections to B's (same tranche,
//     or A more trusted than B; never from a gate tranche, whatever the
//     levels), or a live pinhole or active route covers exactly this A -> B
//     port (out of a gate tranche: a route only);
//  2. owner scope: a rule grants A's owner (or one of their groups) B on
//     this port; a route counts as its own grant;
//  3. node restriction: A's restrict_scope, if set, includes B.
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
)

// Rule grants access. Subjects and targets name entities by id:
//
//	From: "*" | "user:<id>" | "group:<id>"
//	To:   "*" | "self" | "user:<id>" | "group:<id>" | "node:<id>" | "tranche:<id>"
//
// "self" means nodes owned by the same user as the source node.
type Rule struct {
	From         string            `json:"from"`
	To           string            `json:"to"`
	Ports        []model.PortRange `json:"ports"`
	SSHAs        []string          `json:"ssh_as,omitempty"`
	RequireTouch bool              `json:"require_touch,omitempty"`
	// SSHForwarding lets certificates for this rule's ssh_as principals
	// carry agent, X11 and port forwarding. Without it they get a
	// terminal only.
	SSHForwarding bool `json:"ssh_forwarding,omitempty"`
}

// Policy is the full rule set.
type Policy struct {
	Rules []Rule `json:"rules"`
}

// AllPorts is every TCP and UDP port.
var AllPorts = []model.PortRange{{Proto: "tcp", From: 1, To: 65535}, {Proto: "udp", From: 1, To: 65535}}

// Default lets every user reach their own nodes on every port.
func Default() Policy {
	return Policy{Rules: []Rule{{From: "*", To: "self", Ports: AllPorts}}}
}

// Validate checks rule syntax (references are checked by the coordinator).
func (p Policy) Validate() error {
	for i, r := range p.Rules {
		if err := checkRef(r.From, []string{"user", "group"}, true, false); err != nil {
			return fmt.Errorf("rule %d from: %w", i+1, err)
		}
		if err := checkRef(r.To, []string{"user", "group", "node", "tranche"}, true, true); err != nil {
			return fmt.Errorf("rule %d to: %w", i+1, err)
		}
		if len(r.Ports) == 0 {
			return fmt.Errorf("rule %d grants no ports", i+1)
		}
		if r.SSHForwarding && len(r.SSHAs) == 0 {
			return fmt.Errorf("rule %d: ssh_forwarding needs ssh_as", i+1)
		}
		for _, login := range r.SSHAs {
			if err := validate.LoginName(login); err != nil {
				return fmt.Errorf("rule %d ssh_as: %w", i+1, err)
			}
		}
		for _, pr := range r.Ports {
			if err := pr.Validate(); err != nil {
				return fmt.Errorf("rule %d: %w", i+1, err)
			}
		}
	}
	return nil
}

// CheckNew is what a policy being set must pass on top of Validate. A
// stored policy is held to Validate only, so one written before these
// checks still loads; the master warns about it at start.
func (p Policy) CheckNew() error {
	for i, r := range p.Rules {
		if (len(r.SSHAs) > 0 || r.SSHForwarding) && !r.coversSSH() {
			return fmt.Errorf("rule %d: ssh_as and ssh_forwarding need tcp/22 in the rule's ports", i+1)
		}
	}
	return nil
}

// coversSSH reports whether the rule's ports include tcp/22: only such a
// rule grants SSH logins.
func (r Rule) coversSSH() bool {
	for _, pr := range r.Ports {
		if pr.Proto == "tcp" && pr.From <= 22 && 22 <= pr.To {
			return true
		}
	}
	return false
}

func checkRef(ref string, kinds []string, star, self bool) error {
	if ref == "*" && star || ref == "self" && self {
		return nil
	}
	kind, id, ok := strings.Cut(ref, ":")
	if !ok || id == "" || !slices.Contains(kinds, kind) {
		return fmt.Errorf("%q: want one of * %s or kind:id with kind in %v", ref, map[bool]string{true: "self", false: ""}[self], kinds)
	}
	return nil
}

// Refs returns the "kind:id" references a policy makes, for checking that
// they exist.
func (p Policy) Refs() []string {
	var out []string
	for _, r := range p.Rules {
		for _, x := range []string{r.From, r.To} {
			if strings.Contains(x, ":") {
				out = append(out, x)
			}
		}
	}
	return out
}

// Snapshot is the state policy is evaluated against.
type Snapshot struct {
	Tranches map[string]model.Tranche // by id
	Users    map[string]model.User    // by id
	Nodes    map[string]model.Node    // by id
	Groups   []model.Group
	Policy   Policy
	Pinholes []model.Pinhole
	Routes   []model.Route
	// RetiredCerts are certificates of deleted nodes, revoked until they
	// expire.
	RetiredCerts []model.IssuedCert
	// DNSRecords are the operator-defined mesh DNS names, by name.
	DNSRecords []model.DNSRecord
	// DNSUpstreams is the network-wide fallback resolver list (nil: off).
	DNSUpstreams []netip.AddrPort
	Now          time.Time
}

// Decision explains one evaluation.
type Decision struct {
	Allow bool
	// Step is where evaluation ended: "inactive", "relay", "ceiling",
	// "owner-scope", "restriction" or "allowed".
	Step   string
	Reason string
}

// Active reports whether a node may take part in the mesh at all: it is
// active, its owner is active, and its keys haven't expired. Quarantined
// nodes keep only their coordinator connection (spec §3c).
func (s *Snapshot) Active(n *model.Node) bool {
	u, ok := s.Users[n.OwnerUserID]
	return ok && NodeActive(n, &u, s.Now)
}

// MayUseExit reports whether client may send internet traffic through
// exit: exit is an exit node (ExitUsers) for client's owner, both take
// part in the mesh, and client is an ordinary node of a person: not the
// exit itself, not a relay, not in a gate tranche, and not restricted
// (master node restrict narrows what a node may reach; the internet is
// not among it).
func (s *Snapshot) MayUseExit(client, exit *model.Node) bool {
	if len(exit.ExitUsers) == 0 || client.ID == exit.ID || client.RestrictScope != "" {
		return false
	}
	if !slices.Contains(exit.ExitUsers, client.OwnerUserID) || !s.Active(client) || !s.Active(exit) {
		return false
	}
	ct := s.Tranches[client.TrancheID]
	if ct.Gate || ct.Relay || s.Tranches[exit.TrancheID].Relay {
		return false
	}
	u := s.Users[client.OwnerUserID]
	return u.Role() != model.RoleService
}

// NodeActive is Snapshot.Active for a node and its owner, for callers that
// hold just those two rows.
func NodeActive(n *model.Node, owner *model.User, now time.Time) bool {
	return n.Status == model.NodeActive && now.Before(n.KeyExpiresAt) && owner.Status == model.UserActive
}

// NextExpiry returns the first instant after Now at which the passing of
// time alone changes what this snapshot allows: a pinhole ends, an active
// route reaches its review date, or an active node's keys expire. Maps
// are built from a snapshot, so whoever serves them must build new ones
// then; otherwise the destination keeps accepting on its last map.
func (s *Snapshot) NextExpiry() (time.Time, bool) {
	var next time.Time
	consider := func(t time.Time) {
		if t.After(s.Now) && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	for _, p := range s.Pinholes {
		consider(p.ExpiresAt)
	}
	for _, r := range s.Routes {
		if r.Status == model.RouteActive {
			consider(r.ReviewAt)
		}
	}
	for _, n := range s.Nodes {
		if n.Status == model.NodeActive {
			consider(n.KeyExpiresAt)
		}
	}
	return next, !next.IsZero()
}

// IsRelay reports whether n is in the relay tranche. Relays are not mesh
// peers (docs/relay.md): no flow, pinhole or route ever involves them.
func (s *Snapshot) IsRelay(n *model.Node) bool {
	t, ok := s.Tranches[n.TrancheID]
	return ok && t.Relay
}

func (s *Snapshot) inGroup(userID, groupID string) bool {
	for _, g := range s.Groups {
		if g.ID == groupID {
			return slices.Contains(g.Members, userID)
		}
	}
	return false
}

func (s *Snapshot) subjectMatches(ref, userID string) bool {
	switch {
	case ref == "*":
		return true
	case strings.HasPrefix(ref, "user:"):
		return ref[5:] == userID
	case strings.HasPrefix(ref, "group:"):
		return s.inGroup(userID, ref[6:])
	}
	return false
}

func (s *Snapshot) targetMatches(ref string, src, dst *model.Node) bool {
	switch {
	case ref == "*":
		return true
	case ref == "self":
		return dst.OwnerUserID == src.OwnerUserID
	case strings.HasPrefix(ref, "user:"):
		return dst.OwnerUserID == ref[5:]
	case strings.HasPrefix(ref, "group:"):
		return s.inGroup(dst.OwnerUserID, ref[6:])
	case strings.HasPrefix(ref, "node:"):
		return dst.ID == ref[5:]
	case strings.HasPrefix(ref, "tranche:"):
		return dst.TrancheID == ref[8:]
	}
	return false
}

// The tranche ceiling's verdicts for a source and a destination tranche.
const (
	ceilMissing  = iota // a tranche is missing
	ceilGateSame        // both in one gate tranche
	ceilGateOut         // out of a gate tranche
	ceilSame            // open: same tranche
	ceilDown            // open: toward a less trusted tranche
	ceilUp              // toward a more trusted tranche
)

// ceiling judges the tranche ceiling for src opening connections to dst.
func (s *Snapshot) ceiling(src, dst *model.Node) (verdict int, st, dt model.Tranche) {
	st, ok1 := s.Tranches[src.TrancheID]
	dt, ok2 := s.Tranches[dst.TrancheID]
	switch {
	case !ok1 || !ok2:
		return ceilMissing, st, dt
	case st.ID == dt.ID && st.Gate:
		return ceilGateSame, st, dt
	case st.Gate:
		// Whatever the levels: a second gate tranche, or any tranche given
		// a higher level number than gate, is not downhill from a midway
		// host (finding #55).
		return ceilGateOut, st, dt
	case st.ID == dt.ID:
		return ceilSame, st, dt
	case st.Level < dt.Level:
		return ceilDown, st, dt
	}
	return ceilUp, st, dt
}

// ceilingOpen reports whether the tranche ceiling lets src open
// connections to dst on any port, and why. (Grants asks ceiling itself:
// it is called for every pair of nodes of every map and has no use for
// the sentence.)
func (s *Snapshot) ceilingOpen(src, dst *model.Node) (bool, string) {
	v, st, dt := s.ceiling(src, dst)
	switch v {
	case ceilMissing:
		return false, "tranche missing"
	case ceilGateSame:
		return false, fmt.Sprintf("nodes in gate tranche %q don't talk to each other", st.Name)
	case ceilGateOut:
		return false, fmt.Sprintf("routes are the only way out of gate tranche %q", st.Name)
	case ceilSame:
		return true, fmt.Sprintf("same tranche %q", st.Name)
	case ceilDown:
		return true, fmt.Sprintf("%q (level %d) may open connections to less-trusted %q (level %d)", st.Name, st.Level, dt.Name, dt.Level)
	}
	return false, fmt.Sprintf("%q (level %d) can never open connections to more-trusted %q (level %d)", st.Name, st.Level, dt.Name, dt.Level)
}

// exceptions returns the ports live pinholes and active routes open from
// src to dst (they lift the ceiling for exactly these ports), and
// separately the route ports (which also count as owner scope).
func (s *Snapshot) exceptions(src, dst *model.Node) (pinhole, route PortSet) {
	// Nothing but a route opens out of a gate tranche: the store refuses
	// pinholes that start there, and one that exists anyway doesn't count.
	fromGate := s.Tranches[src.TrancheID].Gate
	for _, p := range s.Pinholes {
		if fromGate || p.ToNodeID != dst.ID || !s.Now.Before(p.ExpiresAt) {
			continue
		}
		if p.FromNodeID == src.ID || p.FromTrancheID != "" && p.FromTrancheID == src.TrancheID {
			pinhole.Add(p.Ports...)
		}
	}
	for _, r := range s.Routes {
		// A route is a grant to a midway host: it counts only while its
		// gate node is in a gate tranche.
		if !fromGate || r.TargetNodeID != dst.ID || r.Status != model.RouteActive || !s.Now.Before(r.ReviewAt) {
			continue
		}
		if r.GateNodeID == src.ID || r.GateTrancheID != "" && r.GateTrancheID == src.TrancheID {
			route.Add(model.PortRange{Proto: "tcp", From: r.TargetPort, To: r.TargetPort})
		}
	}
	return
}

// ownerScope returns the ports policy rules grant src's owner on dst.
func (s *Snapshot) ownerScope(src, dst *model.Node) PortSet {
	var ps PortSet
	for _, r := range s.Policy.Rules {
		if s.subjectMatches(r.From, src.OwnerUserID) && s.targetMatches(r.To, src, dst) {
			ps.Add(r.Ports...)
		}
	}
	return ps
}

func (s *Snapshot) restricted(src, dst *model.Node) bool {
	targets := model.RestrictScopeTargets(src.RestrictScope)
	if targets == nil {
		return false
	}
	for _, t := range targets {
		// "*" would be no restriction at all: it is not a restrict_scope
		// target (model.Node.Validate), and doesn't count as one here.
		if t != "*" && s.targetMatches(t, src, dst) {
			return false
		}
	}
	return true
}

// superadminSSH reports whether src is a superadmin's own device and may
// therefore SSH to any node whatever the policy and tranches say (fixed
// rule: a superadmin reaches every node's SSH, as any login, without a
// touch). Own device means a node in a most-trusted tranche (level 0, not
// exposed, not a gate): a server the superadmin happens to own in cloud or
// edge must not become a no-touch root shell on everyone's laptops.
func (s *Snapshot) superadminSSH(src *model.Node) bool {
	if t := s.Tranches[src.TrancheID]; t.Gate || t.Exposed || t.Level != 0 {
		return false
	}
	u, ok := s.Users[src.OwnerUserID]
	return ok && u.Status == model.UserActive && u.Role() == model.RoleSuperadmin
}

var sshPort = func() PortSet {
	var p PortSet
	p.Add(model.PortRange{Proto: "tcp", From: 22, To: 22})
	return p
}()

// Grants returns every port src may open new connections to on dst.
func (s *Snapshot) Grants(src, dst *model.Node) PortSet {
	if src.ID == dst.ID || !s.Active(src) || !s.Active(dst) || s.IsRelay(src) || s.IsRelay(dst) || s.restricted(src, dst) {
		return PortSet{}
	}
	if s.superadminSSH(src) {
		return s.grants(src, dst).Union(sshPort)
	}
	return s.grants(src, dst)
}

func (s *Snapshot) grants(src, dst *model.Node) PortSet {
	pin, route := s.exceptions(src, dst)
	v, _, _ := s.ceiling(src, dst)
	open := v == ceilSame || v == ceilDown
	if !open && pin.Empty() && route.Empty() {
		return PortSet{} // most pairs that grant nothing: uphill, no exception
	}
	owner := s.ownerScope(src, dst)
	if !route.Empty() {
		owner = owner.Union(route)
	}
	if open {
		return owner
	}
	return owner.Intersect(pin.Union(route))
}

// Check evaluates one connection and explains the result.
func (s *Snapshot) Check(src, dst *model.Node, proto string, port uint16) Decision {
	return s.check(src, dst, proto, port, true)
}

// check is Check; with withRoutes false, gate routes don't count. SSH uses
// that: a route lets midway proxy HTTP to its target and nothing more.
func (s *Snapshot) check(src, dst *model.Node, proto string, port uint16, withRoutes bool) Decision {
	if src.ID == dst.ID {
		return Decision{Step: "inactive", Reason: "source and destination are the same node"}
	}
	for _, n := range []*model.Node{src, dst} {
		if !s.Active(n) {
			return Decision{Step: "inactive", Reason: fmt.Sprintf("node %q is not active (status %s, owner suspended, or keys expired)", n.Name, n.Status)}
		}
	}
	for _, n := range []*model.Node{src, dst} {
		if s.IsRelay(n) {
			return Decision{Step: "relay", Reason: fmt.Sprintf("node %q is a relay; relays are not mesh peers", n.Name)}
		}
	}
	if proto == "tcp" && port == 22 && s.superadminSSH(src) && !s.restricted(src, dst) {
		return Decision{Allow: true, Step: "allowed", Reason: "superadmins reach every node's SSH"}
	}
	pin, route := s.exceptions(src, dst)
	if !withRoutes {
		route = PortSet{}
	}
	open, why := s.ceilingOpen(src, dst)
	if !open {
		if pin.Contains(proto, port) {
			why = "pinhole lifts the tranche ceiling for this port"
		} else if route.Contains(proto, port) {
			why = "route lifts the tranche ceiling for this port"
		} else {
			return Decision{Step: "ceiling", Reason: why + "; no pinhole or route covers " + proto + "/" + fmt.Sprint(port)}
		}
	}
	owner := s.ownerScope(src, dst)
	if !owner.Contains(proto, port) && !route.Contains(proto, port) {
		return Decision{Step: "owner-scope", Reason: why + "; but no policy rule grants the source's owner this port"}
	}
	if s.restricted(src, dst) {
		return Decision{Step: "restriction", Reason: fmt.Sprintf("node %q's restrict_scope excludes %q", src.Name, dst.Name)}
	}
	return Decision{Allow: true, Step: "allowed", Reason: why}
}

// AnyPrincipal in an SSHGrant means every login (superadmins only).
const AnyPrincipal = "*"

// Allows reports whether the grant covers logging in as principal.
func (g SSHGrant) Allows(principal string) bool {
	return slices.Contains(g.Principals, AnyPrincipal) || slices.Contains(g.Principals, principal)
}

// AllowsForwarding reports whether the grant lets principal forward.
func (g SSHGrant) AllowsForwarding(principal string) bool {
	return slices.Contains(g.Forwarding, AnyPrincipal) || slices.Contains(g.Forwarding, principal)
}

// SSHGrant is what policy lets the owner of one node do over SSH on another.
type SSHGrant struct {
	Principals []string // sorted
	Touch      bool     // a hardware-key touch is required
	// Forwarding lists the principals for which a rule also grants agent,
	// X11 and port forwarding (ssh_forwarding).
	Forwarding []string
}

// SSHPrincipals returns the principals the owner of src may log in as on
// dst, and whether a hardware-key touch is required (spec §7). The tranche
// ceiling and TCP 22 must also allow the connection.
func (s *Snapshot) SSHPrincipals(src, dst *model.Node) ([]string, bool, error) {
	g, err := s.SSHAccess(src, dst)
	return g.Principals, g.Touch, err
}

// SSHAccess is SSHPrincipals with the forwarding grants.
//
// A node in a gate tranche gets nothing, and routes don't count: a
// compromised midway is an HTTP client on its routed ports and no more
// (spec §3e), never the holder of a user certificate from another
// tranche's CA, even where a route reaches tcp/22.
func (s *Snapshot) SSHAccess(src, dst *model.Node) (SSHGrant, error) {
	if s.Tranches[src.TrancheID].Gate {
		return SSHGrant{}, fmt.Errorf("node %q is in a gate tranche; gate nodes get no SSH access", src.Name)
	}
	if d := s.check(src, dst, "tcp", 22, false); !d.Allow {
		return SSHGrant{}, errors.New(d.Reason)
	}
	if s.superadminSSH(src) {
		// Any login, no touch, forwarding allowed: AnyPrincipal.
		return SSHGrant{Principals: []string{AnyPrincipal}, Forwarding: []string{AnyPrincipal}}, nil
	}
	var g SSHGrant
	for _, r := range s.Policy.Rules {
		if len(r.SSHAs) == 0 || !s.subjectMatches(r.From, src.OwnerUserID) || !s.targetMatches(r.To, src, dst) {
			continue
		}
		// A rule that doesn't reach tcp/22 grants no logins, whatever
		// other rule opens the port. Its require_touch still counts, so a
		// policy stored with such a rule asks for no less than before.
		g.Touch = g.Touch || r.RequireTouch
		if !r.coversSSH() {
			continue
		}
		for _, p := range r.SSHAs {
			if !slices.Contains(g.Principals, p) {
				g.Principals = append(g.Principals, p)
			}
			if r.SSHForwarding && !slices.Contains(g.Forwarding, p) {
				g.Forwarding = append(g.Forwarding, p)
			}
		}
	}
	if t, ok := s.Tranches[dst.TrancheID]; ok && t.Exposed {
		g.Touch = true // default for exposed tranches (spec §3c)
	}
	sort.Strings(g.Principals)
	sort.Strings(g.Forwarding)
	if len(g.Principals) == 0 {
		return SSHGrant{}, errors.New("no policy rule grants an SSH principal on this node")
	}
	return g, nil
}
