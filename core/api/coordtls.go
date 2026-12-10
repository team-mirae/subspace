// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/team-mirae/subspace/core/validate"
)

// The coordinator's mesh TLS identity (docs/spec.md §5).
//
// The node API is served under two certificates on the same listener,
// chosen by SNI: the public web PKI certificate for control_host (browsers,
// and first contact before a node has pinned anything) and a certificate
// from the mesh root for CoordinatorServerName(mesh_domain). Enrolled nodes
// and relays dial control_host as before but send the mesh name as SNI and
// trust only the root they pinned at enrollment, never the system roots, so
// a publicly trusted certificate for control_host is not enough to
// impersonate the coordinator to them.

// CoordinatorLabel is the label of the coordinator's mesh name. It is a
// reserved label (core/validate), so no tranche, node or service can take it.
const CoordinatorLabel = "master"

// CoordinatorServerName is the name the coordinator's mesh TLS certificate
// is issued for, and the SNI enrolled clients send.
func CoordinatorServerName(meshDomain string) string {
	return CoordinatorLabel + "." + strings.TrimSuffix(meshDomain, ".")
}

// MeshDomainOfRoot returns the mesh domain a subspace root CA is constrained
// to (its single permitted DNS domain).
func MeshDomainOfRoot(root *x509.Certificate) (string, error) {
	if !root.IsCA || len(root.PermittedDNSDomains) != 1 || root.PermittedDNSDomains[0] == "" {
		return "", errors.New("api: pinned root is not a subspace root CA (no single permitted mesh domain)")
	}
	return root.PermittedDNSDomains[0], nil
}

// MeshRootScope is what a mesh root CA may vouch for, read from its name
// constraints.
type MeshRootScope struct {
	// Domain is the one DNS domain the root permits: names under it, and
	// no other.
	Domain string
	// IPs are the address ranges the root permits. Empty: the root
	// excludes every IP address.
	IPs []netip.Prefix
}

func (s MeshRootScope) String() string {
	if len(s.IPs) == 0 {
		return "names under " + s.Domain + " and no IP address"
	}
	ips := make([]string, len(s.IPs))
	for i, p := range s.IPs {
		ips[i] = p.String()
	}
	return "names under " + s.Domain + " and addresses in " + strings.Join(ips, ", ")
}

// privateBlocks are the address blocks a mesh's ranges lie in
// (validate.MeshCIDR): RFC 1918 and unique local addresses.
var privateBlocks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"),
}

// CheckMeshRoot returns what root may vouch for, and an error unless that
// is the mesh of the node named fqdn and nothing beyond it. It is the
// check to make before a root is trusted for anything but the coordinator
// connection (the system trust store): the pinned root comes from the
// coordinator a node enrolled with, and a root is only as narrow as its
// own name constraints say. The rules, which every root a master creates
// meets (master/ca.NewRoot):
//
//   - a CA whose name constraints are critical, so no verifier may ignore
//     them, and with no critical extension this code doesn't know;
//   - exactly one permitted DNS domain, a valid mesh domain, and fqdn is
//     <node>.<tranche>.<that domain>: the root covers the mesh this node
//     is in and no parent of it;
//   - no permitted e-mail or URI names, which no mesh root has;
//   - IP addresses limited too, since DNS constraints say nothing about
//     them: either every address excluded, or permitted ranges that all
//     lie in private address space, as mesh ranges do.
func CheckMeshRoot(root *x509.Certificate, fqdn string) (MeshRootScope, error) {
	var scope MeshRootScope
	if !root.IsCA || !root.BasicConstraintsValid {
		return scope, errors.New("it is not a CA certificate")
	}
	if len(root.UnhandledCriticalExtensions) > 0 {
		return scope, errors.New("it has a critical extension this version does not know")
	}
	if len(root.PermittedDNSDomains) != 1 {
		return scope, fmt.Errorf("it permits %d DNS domains, not exactly one", len(root.PermittedDNSDomains))
	}
	if !root.PermittedDNSDomainsCritical {
		return scope, errors.New("its name constraints are not critical, so software may ignore them")
	}
	domain := strings.ToLower(root.PermittedDNSDomains[0])
	if err := validate.Domain(domain); err != nil {
		return scope, fmt.Errorf("its permitted domain is not a mesh domain: %w", err)
	}
	host, ok := strings.CutSuffix(strings.ToLower(strings.TrimSuffix(fqdn, ".")), "."+domain)
	if node, tranche, two := strings.Cut(host, "."); !ok || !two || node == "" || tranche == "" || strings.Contains(tranche, ".") {
		return scope, fmt.Errorf("it permits names under %q, which is not the mesh domain of this node (%q)", domain, fqdn)
	}
	if len(root.PermittedEmailAddresses) > 0 || len(root.PermittedURIDomains) > 0 {
		return scope, errors.New("it permits e-mail or URI names, which a mesh root never does")
	}
	scope.Domain = domain
	if len(root.PermittedIPRanges) == 0 {
		var v4, v6 bool
		for _, n := range root.ExcludedIPRanges {
			if p, ok := ipNetPrefix(n); ok && p.Bits() == 0 {
				v4, v6 = v4 || p.Addr().Is4(), v6 || p.Addr().Is6()
			}
		}
		if !v4 || !v6 {
			return scope, errors.New("it does not limit the IP addresses it may vouch for")
		}
		return scope, nil
	}
	for _, n := range root.PermittedIPRanges {
		p, ok := ipNetPrefix(n)
		if !ok {
			return scope, fmt.Errorf("its permitted address range %v is malformed", n)
		}
		private := false
		for _, b := range privateBlocks {
			private = private || b.Bits() <= p.Bits() && b.Contains(p.Addr())
		}
		if !private {
			return scope, fmt.Errorf("it permits addresses in %v, which is not private address space", p)
		}
		scope.IPs = append(scope.IPs, p)
	}
	return scope, nil
}

// ipNetPrefix is n as a prefix; false when its mask is not a prefix length
// or its address has no valid form.
func ipNetPrefix(n *net.IPNet) (netip.Prefix, bool) {
	if n == nil {
		return netip.Prefix{}, false
	}
	ones, bits := n.Mask.Size()
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok || bits != a.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, ones).Masked(), true
}

// PinnedCoordinatorTLS returns a client TLS config that authenticates the
// coordinator by the pinned mesh root only: RootCAs holds just that root and
// ServerName is the coordinator's mesh name. System roots are never used.
func PinnedCoordinatorTLS(rootDER []byte) (*tls.Config, error) {
	if len(rootDER) == 0 {
		return nil, errors.New("no pinned mesh root in state; enroll again (subspace logout, then subspace up)")
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, fmt.Errorf("pinned mesh root: %w", err)
	}
	mesh, err := MeshDomainOfRoot(root)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	// TLS 1.3 only: the coordinator is this project's own server, which has
	// always offered it, and 1.2 would send the node certificate (the
	// node's name, owner and tranche) in clear.
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: CoordinatorServerName(mesh)}, nil
}

// ErrNoFingerprint is the refusal to enroll with a coordinator that sends
// no fingerprint. Every coordinator since v0.5.0 sends one; without it
// there is nothing for a person to compare and nothing to hold the pinned
// root and key to, and whoever answers at first contact (still the public
// web PKI) could leave it out to switch both checks off (finding #29).
var ErrNoFingerprint = errors.New("the coordinator sent no fingerprint to compare with the approval page: not enrolling")

// CheckShownFingerprint checks the fingerprint a coordinator sends at
// enrollment start (EnrollStartResponse): there must be one, and when the
// operator gave one out of band (--fingerprint, from the approval page, the
// admin page or another node's `subspace status`), it must be that one.
func CheckShownFingerprint(shown, expect string) error {
	if shown == "" {
		return ErrNoFingerprint
	}
	if expect != "" && NormalizeFingerprint(expect) != NormalizeFingerprint(shown) {
		return fmt.Errorf("the coordinator's fingerprint is %s, not the expected %s: not enrolling", shown, expect)
	}
	return nil
}

// CheckEnrollFingerprint checks that the root and coordinator key a client
// is about to pin match the fingerprint shown with the approval code (from
// EnrollStartResponse, checked with CheckShownFingerprint).
func CheckEnrollFingerprint(shown string, res *EnrollResult) error {
	if shown == "" {
		return ErrNoFingerprint
	}
	if got := CoordinatorFingerprint(res.RootCA, res.CoordinatorKey); got != shown {
		return fmt.Errorf("coordinator fingerprint changed during enrollment (shown %s, got %s): not pinning", shown, got)
	}
	return nil
}

// NormalizeFingerprint returns the hex digits of a fingerprint in upper
// case, so one typed with other separators or in lower case compares equal.
func NormalizeFingerprint(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if r >= '0' && r <= '9' || r >= 'A' && r <= 'F' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// CoordinatorFingerprint is what a person compares at first contact, before
// anything is pinned: `subspace up` and `relay enroll` print it, the
// approval page shows it. It covers the mesh root and the coordinator
// identity key, the two things a node pins at enrollment. Formatted as eight
// groups of four hex digits (128 bits of SHA-256).
func CoordinatorFingerprint(rootDER, coordinatorKey []byte) string {
	h := sha256.New()
	h.Write([]byte("subspace coordinator fingerprint v1\x00"))
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(rootDER)))
	h.Write(n[:])
	h.Write(rootDER)
	binary.BigEndian.PutUint32(n[:], uint32(len(coordinatorKey)))
	h.Write(n[:])
	h.Write(coordinatorKey)
	s := strings.ToUpper(hex.EncodeToString(h.Sum(nil)[:16]))
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(s[i : i+4])
	}
	return b.String()
}
