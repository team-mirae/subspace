// SPDX-License-Identifier: BSD-2-Clause

// Package ca holds master's certificate authorities and signing keys
// (docs/spec.md §3c, §3d, §6):
//
//   - a root CA (ECDSA P-256, 10 years), itself name-constrained to the mesh
//     domain, so even a user who trusts it in a browser can only be shown
//     mesh names; its key is unsealed only while signing intermediates and
//     the coordinator's own mesh TLS certificate;
//   - the coordinator's mesh TLS certificate (master.<mesh_domain>,
//     30 days, signed by the root, key held only in memory): enrolled nodes
//     and relays authenticate the node API with it instead of the public
//     web PKI (core/api.PinnedCoordinatorTLS);
//   - one intermediate per tranche (90 days, rotated ~30 days before
//     expiry), name-constrained to <tranche>.<mesh_domain>;
//   - node identity and service certificates (7 days);
//   - per-tranche SSH user and host CA keys (Ed25519);
//   - the coordinator identity key (Ed25519) that signs network maps;
//   - the relay ticket key (Ed25519) that signs relay tickets. The relay
//     tranche's intermediate is constrained to relay.<mesh_domain> and
//     issues relay identities (docs/relay.md); it has no SSH CAs.
//
// Every private key is sealed with the KEK at rest. All signing goes through
// the Authority, the single place to move keys into an enclave or HSM later.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/crypto/suite"
)

// Key purposes.
const (
	PurposeRoot         = "root"
	PurposeIntermediate = "intermediate"
	PurposeSSHUserCA    = "ssh-user-ca"
	PurposeSSHHostCA    = "ssh-host-ca"
	PurposeIdentity     = "coordinator-identity"
	PurposeRouteAssert  = "route-assertion"
	// PurposeRelayTicket signs relay tickets (docs/relay.md); relays pin
	// its public key. The newest (CreatedAt) signs; a newer one replaces
	// it by rotation, and the key before the newest is still accepted by
	// relays until the newest's NotBefore (zero: not at all).
	PurposeRelayTicket = "relay-ticket"
)

// Lifetimes.
const (
	RootLifetime         = 10 * 365 * 24 * time.Hour
	IntermediateLifetime = 90 * 24 * time.Hour
	RotateBefore         = 30 * 24 * time.Hour
	LeafLifetime         = 7 * 24 * time.Hour
	backdate             = 5 * time.Minute // tolerate small clock skew
)

// Key is a stored key: public parts in the clear, private key sealed.
type Key struct {
	ID        string    `json:"id"`
	Purpose   string    `json:"purpose"`
	TrancheID string    `json:"tranche_id,omitempty"`
	CertDER   []byte    `json:"cert,omitempty"` // X.509 keys
	PublicKey []byte    `json:"public_key"`     // PKIX DER (X.509 keys) or raw Ed25519
	Sealed    []byte    `json:"sealed"`
	NotBefore time.Time `json:"not_before,omitzero"`
	NotAfter  time.Time `json:"not_after,omitzero"`
	CreatedAt time.Time `json:"created_at"`
}

func randSerial() *big.Int {
	b := make([]byte, 16)
	rand.Read(b)
	b[0] &= 0x7f
	return new(big.Int).SetBytes(b)
}

func sealECDSA(k *KEK, id string, priv *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	return k.Seal(id, der), nil
}

func unsealSigner(k *KEK, key *Key) (crypto.Signer, error) {
	der, err := k.Open(key.ID, key.Sealed)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	if key.Purpose == PurposeSSHUserCA || key.Purpose == PurposeSSHHostCA || key.Purpose == PurposeRouteAssert || key.Purpose == PurposeRelayTicket {
		if len(der) != ed25519.SeedSize {
			return nil, errors.New("ca: bad sealed Ed25519 seed")
		}
		return ed25519.NewKeyFromSeed(der), nil
	}
	p, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	s, ok := p.(crypto.Signer)
	if !ok {
		return nil, errors.New("ca: sealed key is not a signer")
	}
	return s, nil
}

// NewRoot creates the root CA for a mesh domain. excluded lists names the
// root must never cover (control_host, gate_domain). IP name constraints
// limit IP SANs to permittedIPs (the mesh CIDR); with none given, the root
// can't cover any IP address. (Roots made before IP constraints existed
// keep their DNS-only constraints, since a root can't change without
// re-enrolling every node; their intermediates refuse IP SANs instead,
// see NewIntermediate.)
func NewRoot(k *KEK, id, meshDomain string, excluded []string, now time.Time, permittedIPs ...netip.Prefix) (*Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:                randSerial(),
		Subject:                     pkix.Name{CommonName: "subspace root CA (" + meshDomain + ")", Organization: []string{"subspace"}},
		NotBefore:                   now.Add(-backdate),
		NotAfter:                    now.Add(RootLifetime),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  1,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{meshDomain},
		ExcludedDNSDomains:          excluded,
	}
	if len(permittedIPs) > 0 {
		for _, p := range permittedIPs {
			tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, ipNet(p))
		}
	} else {
		tmpl.ExcludedIPRanges = allIPs()
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return newX509Key(k, id, PurposeRoot, "", der, priv, now)
}

func ipNet(p netip.Prefix) *net.IPNet {
	p = p.Masked()
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// allIPs is every IPv4 and IPv6 address, for excluding IP SANs entirely.
func allIPs() []*net.IPNet {
	return []*net.IPNet{ipNet(netip.MustParsePrefix("0.0.0.0/0")), ipNet(netip.MustParsePrefix("::/0"))}
}

func newX509Key(k *KEK, id, purpose, tranche string, der []byte, priv *ecdsa.PrivateKey, now time.Time) (*Key, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	sealed, err := sealECDSA(k, id, priv)
	if err != nil {
		return nil, err
	}
	return &Key{ID: id, Purpose: purpose, TrancheID: tranche, CertDER: der, PublicKey: cert.RawSubjectPublicKeyInfo,
		Sealed: sealed, NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, CreatedAt: now}, nil
}

// NewIntermediate signs a tranche intermediate with the root, unsealing the
// root key only for this call.
func NewIntermediate(k *KEK, root *Key, id, trancheID, zone string, now time.Time) (*Key, error) {
	rootCert, err := x509.ParseCertificate(root.CertDER)
	if err != nil {
		return nil, err
	}
	rootSigner, err := unsealSigner(k, root)
	if err != nil {
		return nil, err
	}
	defer wipe(rootSigner)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(IntermediateLifetime)
	if notAfter.After(rootCert.NotAfter) {
		notAfter = rootCert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:                randSerial(),
		Subject:                     pkix.Name{CommonName: "subspace " + zone, Organization: []string{"subspace"}},
		NotBefore:                   now.Add(-backdate),
		NotAfter:                    notAfter,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{zone},
		// Leaves never carry IP SANs. This also covers deployments whose
		// root predates IP constraints: intermediates rotate every 90 days.
		ExcludedIPRanges: allIPs(),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, rootCert, &priv.PublicKey, rootSigner)
	if err != nil {
		return nil, err
	}
	return newX509Key(k, id, PurposeIntermediate, trancheID, der, priv, now)
}

// NewSuiteKey creates a sealed signing key under the network's crypto suite
// (the master's identity, which signs network maps). PublicKey and the sealed
// private key are suite-tagged.
func NewSuiteKey(k *KEK, id, purpose string, now time.Time) (*Key, error) {
	s, err := suite.Lookup(suite.SX1)
	if err != nil {
		return nil, err
	}
	priv, err := s.Signature().GenerateKey()
	if err != nil {
		return nil, err
	}
	b := suite.Tag(s.ID(), priv.Bytes())
	defer clear(b)
	return &Key{ID: id, Purpose: purpose, PublicKey: suite.Tag(s.ID(), priv.Public().Bytes()), Sealed: k.Seal(id, b), CreatedAt: now}, nil
}

func unsealSuite(k *KEK, key *Key) (suite.PrivateKey, error) {
	b, err := k.Open(key.ID, key.Sealed)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	id, raw, err := suite.Untag(b)
	if err != nil {
		return nil, err
	}
	s, err := suite.Lookup(id)
	if err != nil {
		return nil, err
	}
	return s.Signature().NewPrivateKey(raw)
}

// NewEd25519 creates a sealed Ed25519 key (SSH CAs, relay tickets, route
// assertions: formats or peers that still need Ed25519).
func NewEd25519(k *KEK, id, purpose, trancheID string, now time.Time) (*Key, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	seed := priv.Seed()
	defer clear(seed)
	return &Key{ID: id, Purpose: purpose, TrancheID: trancheID, PublicKey: pub, Sealed: k.Seal(id, seed), CreatedAt: now}, nil
}

func wipe(s crypto.Signer) {
	switch k := s.(type) {
	case ed25519.PrivateKey:
		clear(k)
	case *ecdsa.PrivateKey:
		// Go keeps the scalar in internal state we can't reach; dropping
		// the reference is the best available.
		_ = k
	}
}

// Authority holds the unsealed online keys for a running coordinator.
type Authority struct {
	kek      *KEK
	root     *Key
	rootCert *x509.Certificate
	rootPool *x509.CertPool
	identity suite.PrivateKey   // signs network maps
	route    ed25519.PrivateKey // signs zeropoint user assertions
	ticket   ed25519.PrivateKey // signs relay tickets: the newest ticket key
	tickets  []ticketKey        // every relay ticket key, newest first

	mu    sync.RWMutex
	inter map[string][]*intermediate // tranche id -> newest first
	ssh   map[string]ed25519.PrivateKey
}

// ticketKey is a relay ticket key as rotation sees it.
type ticketKey struct {
	priv    ed25519.PrivateKey
	created time.Time
	// overlapEnds is when the key before this one stops being accepted
	// (the stored key's NotBefore).
	overlapEnds time.Time
}

// addTicketLocked adds a relay ticket key, keeping the newest one signing.
func (a *Authority) addTicketLocked(key *Key, priv ed25519.PrivateKey) {
	a.tickets = append(a.tickets, ticketKey{priv: priv, created: key.CreatedAt, overlapEnds: key.NotBefore})
	sort.SliceStable(a.tickets, func(i, j int) bool { return a.tickets[i].created.After(a.tickets[j].created) })
	a.ticket = a.tickets[0].priv
}

type intermediate struct {
	key    *Key
	cert   *x509.Certificate
	signer crypto.Signer
}

// NewAuthority unseals the online keys. keys are all stored keys; the root
// stays sealed.
func NewAuthority(k *KEK, keys []Key) (*Authority, error) {
	a := &Authority{kek: k, rootPool: x509.NewCertPool(), inter: map[string][]*intermediate{}, ssh: map[string]ed25519.PrivateKey{}}
	for i := range keys {
		key := &keys[i]
		switch key.Purpose {
		case PurposeRoot:
			c, err := x509.ParseCertificate(key.CertDER)
			if err != nil {
				return nil, err
			}
			a.root, a.rootCert = key, c
			a.rootPool.AddCert(c)
		case PurposeIdentity:
			s, err := unsealSuite(k, key)
			if err != nil {
				return nil, err
			}
			a.identity = s
		case PurposeIntermediate:
			if err := a.addIntermediate(key); err != nil {
				return nil, err
			}
		case PurposeRouteAssert:
			s, err := unsealSigner(k, key)
			if err != nil {
				return nil, err
			}
			a.route = s.(ed25519.PrivateKey)
		case PurposeRelayTicket:
			s, err := unsealSigner(k, key)
			if err != nil {
				return nil, err
			}
			a.addTicketLocked(key, s.(ed25519.PrivateKey))
		case PurposeSSHUserCA, PurposeSSHHostCA:
			s, err := unsealSigner(k, key)
			if err != nil {
				return nil, err
			}
			a.ssh[key.Purpose+"/"+key.TrancheID] = s.(ed25519.PrivateKey)
		}
	}
	if a.root == nil || a.identity == nil {
		return nil, errors.New("ca: root or coordinator identity missing")
	}
	return a, nil
}

func (a *Authority) addIntermediate(key *Key) error {
	c, err := x509.ParseCertificate(key.CertDER)
	if err != nil {
		return err
	}
	s, err := unsealSigner(a.kek, key)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	l := append(a.inter[key.TrancheID], &intermediate{key: key, cert: c, signer: s})
	sort.Slice(l, func(i, j int) bool { return l[i].cert.NotAfter.After(l[j].cert.NotAfter) })
	a.inter[key.TrancheID] = l
	return nil
}

// AddKey makes a newly stored key (intermediate, SSH CA, route or ticket
// key) usable.
func (a *Authority) AddKey(key *Key) error {
	switch key.Purpose {
	case PurposeRelayTicket:
		s, err := unsealSigner(a.kek, key)
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.addTicketLocked(key, s.(ed25519.PrivateKey))
		a.mu.Unlock()
	case PurposeRouteAssert:
		s, err := unsealSigner(a.kek, key)
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.route = s.(ed25519.PrivateKey)
		a.mu.Unlock()
	case PurposeIntermediate:
		return a.addIntermediate(key)
	case PurposeSSHUserCA, PurposeSSHHostCA:
		s, err := unsealSigner(a.kek, key)
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.ssh[key.Purpose+"/"+key.TrancheID] = s.(ed25519.PrivateKey)
		a.mu.Unlock()
	}
	return nil
}

// Root returns the root certificate and key record.
func (a *Authority) Root() (*x509.Certificate, *Key) { return a.rootCert, a.root }

// RootPool returns a pool with the root, for verifying node certificates.
func (a *Authority) RootPool() *x509.CertPool { return a.rootPool }

// IdentityPublic returns the master's identity public key, suite-tagged.
func (a *Authority) IdentityPublic() []byte {
	return suite.Tag(a.identity.Suite(), a.identity.Public().Bytes())
}

// SignNetMap signs a network map.
func (a *Authority) SignNetMap(m *api.NetMap) (api.SignedNetMap, error) {
	return api.SignNetMap(a.identity, m)
}

// SSHCA returns a tranche's SSH CA key ("user" or "host").
func (a *Authority) SSHCA(kind, trancheID string) (ed25519.PrivateKey, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	k, ok := a.ssh["ssh-"+kind+"-ca/"+trancheID]
	return k, ok
}

// current returns the intermediate to sign with: the newest one that is
// valid now.
func (a *Authority) current(trancheID string, now time.Time) (*intermediate, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, in := range a.inter[trancheID] {
		if now.After(in.cert.NotBefore) && now.Before(in.cert.NotAfter) {
			return in, nil
		}
	}
	return nil, fmt.Errorf("ca: no valid intermediate for tranche %s", trancheID)
}

// NeedsRotation lists tranches whose newest intermediate expires within
// RotateBefore (or that have none).
func (a *Authority) NeedsRotation(trancheIDs []string, now time.Time) []string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var out []string
	for _, t := range trancheIDs {
		l := a.inter[t]
		if len(l) == 0 || l[0].cert.NotAfter.Sub(now) < RotateBefore {
			out = append(out, t)
		}
	}
	return out
}

// IntermediateExpiry returns the newest intermediate's expiry per tranche.
func (a *Authority) IntermediateExpiry() map[string]time.Time {
	a.mu.RLock()
	defer a.mu.RUnlock()
	m := map[string]time.Time{}
	for t, l := range a.inter {
		if len(l) > 0 {
			m[t] = l[0].cert.NotAfter
		}
	}
	return m
}

// IssueNode issues a node identity certificate for fqdn (TLS client and
// server auth). It returns the chain [leaf, intermediate].
func (a *Authority) IssueNode(id api.NodeIdentity, fqdn string, pub crypto.PublicKey, now time.Time) ([][]byte, *x509.Certificate, error) {
	in, err := a.current(id.TrancheID, now)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      id.Subject(fqdn),
		DNSNames:     []string{fqdn},
		NotBefore:    now.Add(-backdate),
		NotAfter:     minTime(now.Add(LeafLifetime), in.cert.NotAfter),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	return a.issue(tmpl, in, pub)
}

// CoordinatorTLSLifetime is the lifetime of the coordinator's mesh TLS
// certificate; the coordinator reissues it when a third of it is left.
const CoordinatorTLSLifetime = 30 * 24 * time.Hour

// IssueCoordinatorTLS issues the coordinator's mesh TLS server certificate
// for name (api.CoordinatorServerName) directly from the root, unsealing the
// root key only for this call. It returns the chain [leaf].
func (a *Authority) IssueCoordinatorTLS(name string, pub crypto.PublicKey, now time.Time) ([][]byte, *x509.Certificate, error) {
	if _, ok := pub.(*ecdsa.PublicKey); !ok {
		return nil, nil, errors.New("ca: coordinator TLS key must be ECDSA")
	}
	signer, err := unsealSigner(a.kek, a.root)
	if err != nil {
		return nil, nil, err
	}
	defer wipe(signer)
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: name, Organization: []string{"subspace"}},
		DNSNames:     []string{name},
		NotBefore:    now.Add(-backdate),
		NotAfter:     minTime(now.Add(CoordinatorTLSLifetime), a.rootCert.NotAfter),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.rootCert, pub, signer)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return [][]byte{der}, leaf, nil
}

// IssueService issues a TLS server certificate for a service name.
func (a *Authority) IssueService(trancheID, fqdn string, pub crypto.PublicKey, now time.Time) ([][]byte, *x509.Certificate, error) {
	in, err := a.current(trancheID, now)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: fqdn},
		DNSNames:     []string{fqdn},
		NotBefore:    now.Add(-backdate),
		NotAfter:     minTime(now.Add(LeafLifetime), in.cert.NotAfter),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	return a.issue(tmpl, in, pub)
}

func (a *Authority) issue(tmpl *x509.Certificate, in *intermediate, pub crypto.PublicKey) ([][]byte, *x509.Certificate, error) {
	switch pub.(type) {
	case *ecdsa.PublicKey, ed25519.PublicKey:
	default:
		return nil, nil, errors.New("ca: subject key must be ECDSA or Ed25519")
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, in.cert, pub, in.signer)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return [][]byte{der, in.key.CertDER}, leaf, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// VerifyNode verifies a presented node certificate chain against the root
// and returns the identity it asserts.
func (a *Authority) VerifyNode(chain []*x509.Certificate, now time.Time) (api.NodeIdentity, *x509.Certificate, error) {
	if len(chain) == 0 {
		return api.NodeIdentity{}, nil, errors.New("ca: no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{Roots: a.rootPool, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return api.NodeIdentity{}, nil, err
	}
	id, err := api.ParseIdentity(chain[0])
	return id, chain[0], err
}

// RouteKey returns the zeropoint assertion key (nil if not created yet).
func (a *Authority) RouteKey() ed25519.PrivateKey {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.route
}

// TicketKey returns the relay ticket key (nil if not created yet).
func (a *Authority) TicketKey() ed25519.PrivateKey {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.ticket
}

// PreviousTicketKey returns the ticket key before the current one while
// relays still accept it (now is before the current key's NotBefore),
// and when that ends; nil when there is none.
func (a *Authority) PreviousTicketKey(now time.Time) (ed25519.PublicKey, time.Time) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if len(a.tickets) < 2 || !now.Before(a.tickets[0].overlapEnds) {
		return nil, time.Time{}
	}
	return a.tickets[1].priv.Public().(ed25519.PublicKey), a.tickets[0].overlapEnds
}

// SignTickets signs a relay ticket bundle with the ticket key.
func (a *Authority) SignTickets(t *api.Tickets) (*api.SignedTickets, error) {
	key := a.TicketKey()
	if key == nil {
		return nil, errors.New("ca: relay ticket key missing")
	}
	b, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}
	return &api.SignedTickets{Payload: b, Sig: ed25519.Sign(key, b)}, nil
}
