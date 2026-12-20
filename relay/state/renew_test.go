// SPDX-License-Identifier: BSD-2-Clause

package state

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

type renewCA struct {
	root, inter       *x509.Certificate
	rootKey, interKey *ecdsa.PrivateKey
}

func newRenewCA(t *testing.T) *renewCA {
	t.Helper()
	now := time.Now()
	mint := func(tmpl, parent *x509.Certificate, pub any, key *ecdsa.PrivateKey) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ca := &renewCA{}
	ca.rootKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca.interKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	ca.root = mint(rt, rt, &ca.rootKey.PublicKey, ca.rootKey)
	it := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "relay"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, PermittedDNSDomains: []string{"relay.mesh"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	ca.inter = mint(it, ca.root, &ca.interKey.PublicKey, ca.rootKey)
	return ca
}

func (ca *renewCA) leaf(t *testing.T, fqdn string, pub any, eku ...x509.ExtKeyUsage) [][]byte {
	t.Helper()
	if eku == nil {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: fqdn},
		DNSNames: []string{fqdn}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: eku}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.inter, pub, ca.interKey)
	if err != nil {
		t.Fatal(err)
	}
	return [][]byte{der, ca.inter.Raw}
}

// A renewal answer replaces the relay's identity only if the relay could
// still serve and renew with it: its own key, the pinned root, a relay name.
// Anything else leaves the identity as it was.
func TestRenewedRefusesUnusableChains(t *testing.T) {
	ca := newRenewCA(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{Name: "relay1", FQDN: "relay1.relay.mesh", IdentityKey: pkcs8, RootCA: ca.root.Raw,
		CertChain: ca.leaf(t, "relay1.relay.mesh", &key.PublicKey)}

	// The same name, and a new one after an admin renamed the relay.
	for _, fqdn := range []string{"relay1.relay.mesh", "relay2.relay.mesh"} {
		chain := ca.leaf(t, fqdn, &key.PublicKey)
		nid, c, err := id.Renewed(chain)
		if err != nil {
			t.Fatalf("%s: %v", fqdn, err)
		}
		if nid.FQDN != fqdn || c.Leaf.DNSNames[0] != fqdn || &nid.CertChain[0][0] != &chain[0][0] {
			t.Fatalf("%s: renewed into %q", fqdn, nid.FQDN)
		}
	}

	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other := newRenewCA(t)
	foreign := other.leaf(t, "relay1.relay.mesh", &key.PublicKey)
	noInter := ca.leaf(t, "relay1.relay.mesh", &key.PublicKey)[:1]
	for name, chain := range map[string][][]byte{
		"another key":     ca.leaf(t, "relay1.relay.mesh", &otherKey.PublicKey),
		"another root":    foreign,
		"no intermediate": noInter,
		"server only":     ca.leaf(t, "relay1.relay.mesh", &key.PublicKey, x509.ExtKeyUsageServerAuth),
		"client only":     ca.leaf(t, "relay1.relay.mesh", &key.PublicKey, x509.ExtKeyUsageClientAuth),
		"a deeper name":   ca.leaf(t, "a.relay1.relay.mesh", &key.PublicKey),
		"empty":           nil,
		"garbage":         {[]byte("not a certificate")},
	} {
		nid, c, err := id.Renewed(chain)
		if err == nil || c != nil {
			t.Errorf("%s: accepted", name)
		}
		if nid.FQDN != id.FQDN || &nid.CertChain[0][0] != &id.CertChain[0][0] {
			t.Errorf("%s: identity changed on refusal", name)
		}
	}

	// A name outside the relay domain, under a CA that would sign it.
	wide := newRenewCA(t)
	id2 := id
	id2.RootCA = wide.root.Raw
	it := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "any"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, it, wide.root, &wide.interKey.PublicKey, wide.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	wide.inter, _ = x509.ParseCertificate(der)
	if _, _, err := id2.Renewed(wide.leaf(t, "laptop.edge.mesh", &key.PublicKey)); err == nil {
		t.Error("a name outside the relay domain was accepted")
	}
	if _, _, err := id2.Renewed(wide.leaf(t, "relay1.relay.mesh", &key.PublicKey)); err != nil {
		t.Errorf("control: %v", err)
	}
}
