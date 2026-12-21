// SPDX-License-Identifier: BSD-2-Clause

// Package validate holds the naming, domain and address rules of
// docs/spec.md §0 and §3c, shared by master (enforcement at write time)
// and the clients (defensive checks on what they receive).
package validate

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Reserved labels can't be used as node, tranche, route or service names
// (spec §0).
var reserved = []string{"www", "api", "relay", "_acme-challenge", "_midway", "master", "subspace", "midway", "localhost"}

// IsReserved reports whether label is reserved.
func IsReserved(label string) bool { return slices.Contains(reserved, strings.ToLower(label)) }

// reservedNodeNames can't be taken by a new node (or by a rename), on top
// of the reserved labels: names resolvers and browsers look up on their
// own (proxy auto-discovery, ISATAP, mail auto-configuration) or that
// hosts files give the machine itself. A node under such a name would
// answer for it through the search domains of every node that may reach
// it. Nodes that hold one already keep it: only new names are checked.
var reservedNodeNames = []string{"wpad", "isatap", "autodiscover", "autoconfig", "local", "localdomain", "broadcasthost",
	"ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-allnodes", "ip6-allrouters"}

// NodeName checks the name of a new node, or a node's new name: a Label
// that is none of the names resolvers look up by themselves and no
// top-level domain (IsTLD). Like the reserved names, it is checked for new
// names only: a node that holds such a name keeps it, and nodes that may
// reach it answer no service name under it (client/meshdns). That it is no
// tranche's name is for the store to check, which knows the tranches.
func NodeName(s string) error {
	if err := RelayNodeName(s); err != nil {
		return err
	}
	if IsTLD(s) {
		return fmt.Errorf("name %q is a top-level domain, and names under it would lead to this node: pick another, such as %s-1", s, s)
	}
	return nil
}

// RelayNodeName checks the name of a new node in the relay tranche: a Label
// that is none of the reserved node names. A relay is no peer in any node's
// map and has no name in the mesh's DNS, so a top-level domain's name
// ("aws") leads nowhere there and is allowed. Nodes can't move into or out
// of the relay tranche, so such a name never reaches a tranche that
// resolves.
func RelayNodeName(s string) error {
	if err := Label(s); err != nil {
		return err
	}
	if slices.Contains(reservedNodeNames, s) {
		return fmt.Errorf("name %q is reserved for nodes", s)
	}
	return nil
}

// Label checks a single DNS label used as a node, tranche, route or service
// name: 1-63 characters of lowercase a-z, 0-9 and '-', not starting or ending
// with '-', and not reserved.
func Label(s string) error {
	if err := LabelSyntax(s); err != nil {
		return err
	}
	if IsReserved(s) {
		return fmt.Errorf("name %q is reserved", s)
	}
	return nil
}

// LabelSyntax checks only the form of a DNS label (Label without the
// reserved names). It is for names already held: a node keeps a name that
// was reserved after it took it (midway's own node, named before "midway"
// was reserved), and every write to that node must still pass. New names go
// through Label (NodeName, RelayNodeName).
func LabelSyntax(s string) error {
	if len(s) == 0 || len(s) > 63 {
		return fmt.Errorf("name %q: must be 1-63 characters", s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && i > 0 && i < len(s)-1
		if !ok {
			return fmt.Errorf("name %q: only lowercase letters, digits and inner hyphens are allowed", s)
		}
	}
	return nil
}

// LoginName checks a login name (policy ssh_as, SSH certificate requests):
// a POSIX user name, 1-32 characters of the portable filename character set
// (letters, digits, '.', '_', '-'), not starting with a hyphen. Certificate
// principals are "login@fqdn", so a login with an '@', a space or a control
// character in it could be read as another login on another host.
func LoginName(s string) error {
	if len(s) == 0 || len(s) > 32 {
		return fmt.Errorf("login name %q: must be 1-32 characters", s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' && i > 0
		if !ok {
			return fmt.Errorf("login name %q: only letters, digits, '.', '_' and '-' (not first) are allowed", s)
		}
	}
	return nil
}

// Domain checks a fully qualified domain name (without trailing dot): at
// least two labels, each a valid hostname label, 253 characters at most.
// Reserved labels are allowed here (e.g. "subspace.example.com").
func Domain(s string) error {
	if len(s) == 0 || len(s) > 253 {
		return fmt.Errorf("domain %q: must be 1-253 characters", s)
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return fmt.Errorf("domain %q: must have at least two labels", s)
	}
	for _, l := range labels {
		if err := Label(l); err != nil && !IsReserved(l) {
			return fmt.Errorf("domain %q: %w", s, err)
		}
	}
	return nil
}

// Within reports whether name equals domain or is a subdomain of it.
func Within(name, domain string) bool {
	name, domain = strings.ToLower(name), strings.ToLower(domain)
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// cgnat is 100.64.0.0/10, used by Tailscale; subspace addresses must never
// overlap it (spec §0).
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Deployment holds the deployment variables of spec §0.
type Deployment struct {
	ControlHost string         `json:"control_host"`
	RPID        string         `json:"webauthn_rp_id"`
	MeshDomain  string         `json:"mesh_domain"`
	MeshCIDR    []netip.Prefix `json:"mesh_cidr"`
	GateDomain  string         `json:"gate_domain"`
	// RelayDomain holds relays' public endpoint names
	// (<relay>.<relay_domain>, docs/relay.md). Optional until relays are
	// set up; when set it must sit outside mesh_domain and gate_domain and
	// must not contain control_host.
	RelayDomain string `json:"relay_domain,omitempty"`
}

// Check validates a deployment. There is no override for any rule.
func (d Deployment) Check() error {
	var errs []error
	for _, f := range []struct{ name, v string }{
		{"control_host", d.ControlHost}, {"webauthn_rp_id", d.RPID},
		{"mesh_domain", d.MeshDomain}, {"gate_domain", d.GateDomain},
	} {
		if err := Domain(f.v); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.name, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	// WebAuthn: the sign-in origin must be the RP ID or a subdomain of it.
	if !Within(d.ControlHost, d.RPID) {
		errs = append(errs, fmt.Errorf("control_host %q is not within webauthn_rp_id %q", d.ControlHost, d.RPID))
	}
	for _, h := range []struct{ name, v string }{{"control_host", d.ControlHost}, {"webauthn_rp_id", d.RPID}} {
		if Within(h.v, d.MeshDomain) {
			errs = append(errs, fmt.Errorf("%s %q must be outside mesh_domain %q", h.name, h.v, d.MeshDomain))
		}
		if Within(h.v, d.GateDomain) {
			errs = append(errs, fmt.Errorf("%s %q must be outside gate_domain %q", h.name, h.v, d.GateDomain))
		}
	}
	// The RP ID must not cover either zone, or any route could request
	// assertions against users' credentials (spec §0, rejected alternative).
	if Within(d.MeshDomain, d.RPID) || Within(d.GateDomain, d.RPID) {
		errs = append(errs, fmt.Errorf("webauthn_rp_id %q must not contain mesh_domain or gate_domain", d.RPID))
	}
	if Within(d.GateDomain, d.MeshDomain) || Within(d.MeshDomain, d.GateDomain) {
		errs = append(errs, fmt.Errorf("gate_domain %q and mesh_domain %q must not overlap", d.GateDomain, d.MeshDomain))
	}
	if err := MeshCIDR(d.MeshCIDR); err != nil {
		errs = append(errs, err)
	}
	if d.RelayDomain != "" {
		if err := Domain(d.RelayDomain); err != nil {
			errs = append(errs, fmt.Errorf("relay_domain: %w", err))
		}
		for _, z := range []struct{ name, v string }{{"mesh_domain", d.MeshDomain}, {"gate_domain", d.GateDomain}} {
			if Within(d.RelayDomain, z.v) || Within(z.v, d.RelayDomain) {
				errs = append(errs, fmt.Errorf("relay_domain %q and %s %q must not overlap", d.RelayDomain, z.name, z.v))
			}
		}
		if Within(d.ControlHost, d.RelayDomain) {
			errs = append(errs, fmt.Errorf("relay_domain %q must not contain control_host %q", d.RelayDomain, d.ControlHost))
		}
	}
	return errors.Join(errs...)
}

// CheckNewRelayDomain is what a relay_domain being set must pass on top of
// Check: the RP ID may not cover the relays' names, as it may not the
// mesh's or the gate's. A relay serves HTTPS under its name on a host
// trusted less than the master, and a page there could ask users' keys for
// assertions in the master's name. A deployment that has such a
// relay_domain already keeps it through every other write (Check), as a
// rule made later must not stop a network that runs.
func (d Deployment) CheckNewRelayDomain() error {
	if d.RelayDomain != "" && Within(d.RelayDomain, d.RPID) {
		return fmt.Errorf("webauthn_rp_id %q must not contain relay_domain %q", d.RPID, d.RelayDomain)
	}
	return nil
}

// RelayHost checks a relay endpoint host: an IP literal, or a name strictly
// under relayDomain. Nothing else, and no override: a relay name in another
// zone (another registrar or DNS account) is refused (docs/relay.md).
func RelayHost(host, relayDomain string) error {
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if relayDomain == "" {
		return errors.New("relay names need relay_domain to be configured; use an IP literal or set relay_domain")
	}
	if err := Domain(host); err != nil {
		return fmt.Errorf("relay endpoint %w", err)
	}
	if !Within(host, relayDomain) || strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(relayDomain, ".")) {
		return fmt.Errorf("relay endpoint %q is not under relay_domain %q", host, relayDomain)
	}
	return nil
}

// MeshCIDR checks the mesh address space: at least one IPv4 prefix and at
// most one IPv6 prefix, all private (RFC 1918 / ULA), none overlapping
// 100.64.0.0/10 or each other.
func MeshCIDR(ps []netip.Prefix) error {
	var v4, v6 int
	for i, p := range ps {
		if !p.IsValid() || p != p.Masked() {
			return fmt.Errorf("mesh_cidr %v: not a canonical prefix", p)
		}
		if !p.Addr().IsPrivate() {
			return fmt.Errorf("mesh_cidr %v: must be private (RFC 1918 or ULA)", p)
		}
		if p.Overlaps(cgnat) {
			return fmt.Errorf("mesh_cidr %v overlaps 100.64.0.0/10 (Tailscale range)", p)
		}
		for _, q := range ps[:i] {
			if p.Overlaps(q) {
				return fmt.Errorf("mesh_cidr %v overlaps %v", p, q)
			}
		}
		if p.Addr().Is4() {
			v4++
		} else {
			v6++
		}
	}
	if v4 == 0 || v4 > 1 || v6 > 1 {
		return errors.New("mesh_cidr: need exactly one IPv4 prefix and at most one IPv6 prefix")
	}
	return nil
}

// InMesh reports whether p lies entirely inside one of the mesh prefixes.
func InMesh(mesh []netip.Prefix, p netip.Prefix) bool {
	for _, m := range mesh {
		if m.Bits() <= p.Bits() && m.Contains(p.Addr()) {
			return true
		}
	}
	return false
}
