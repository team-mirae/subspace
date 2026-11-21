// SPDX-License-Identifier: BSD-2-Clause

package ca

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// signLeaf signs a TLS server certificate with an IP SAN directly with a
// CA key, as a compromised or buggy issuer could.
func signLeaf(t *testing.T, k *KEK, issuer *Key, dns string, ip string) *x509.Certificate {
	t.Helper()
	ic, _ := x509.ParseCertificate(issuer.CertDER)
	signer, err := unsealSigner(k, issuer)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: randSerial(), Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns},
		IPAddresses: []net.IP{net.ParseIP(ip)}, NotBefore: now.Add(-backdate), NotAfter: now.Add(LeafLifetime),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ic, &nodeKey().PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func verifies(root, inter *Key, leaf *x509.Certificate) error {
	rc, _ := x509.ParseCertificate(root.CertDER)
	roots := x509.NewCertPool()
	roots.AddCert(rc)
	inters := x509.NewCertPool()
	if inter != nil {
		ic, _ := x509.ParseCertificate(inter.CertDER)
		inters.AddCert(ic)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, CurrentTime: now})
	return err
}

func TestIPNameConstraints(t *testing.T) {
	k := kek(t)
	mesh := []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12"), netip.MustParsePrefix("fd7a:5ab5:7ace::/48")}
	root, err := NewRoot(k, "root", "subspace.teammirae.dev", nil, now, mesh...)
	if err != nil {
		t.Fatal(err)
	}
	// The root covers mesh addresses only.
	if err := verifies(root, nil, signLeaf(t, k, root, "x.subspace.teammirae.dev", "10.96.0.5")); err != nil {
		t.Fatalf("mesh IP under the root: %v", err)
	}
	for _, ip := range []string{"192.0.2.1", "2001:db8::1", "127.0.0.1"} {
		if err := verifies(root, nil, signLeaf(t, k, root, "x.subspace.teammirae.dev", ip)); err == nil || !strings.Contains(err.Error(), "constraint") {
			t.Errorf("root minted a verifiable cert for %s: %v", ip, err)
		}
	}
	// No mesh CIDR given: no IP at all.
	bare, _ := NewRoot(k, "root2", "subspace.teammirae.dev", nil, now)
	if err := verifies(bare, nil, signLeaf(t, k, bare, "x.subspace.teammirae.dev", "10.96.0.5")); err == nil {
		t.Error("root without permitted IPs minted an IP cert")
	}
	// Intermediates refuse IP SANs even under a root without IP
	// constraints (deployments from before them).
	for _, r := range []*Key{root, legacyRoot(t, k)} {
		inter, err := NewIntermediate(k, r, "i", "core", "core.subspace.teammirae.dev", now)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifies(r, inter, signLeaf(t, k, inter, "a.core.subspace.teammirae.dev", "10.96.0.7")); err == nil || !strings.Contains(err.Error(), "constraint") {
			t.Errorf("intermediate minted a verifiable IP cert: %v", err)
		}
	}
}

// legacyRoot is a root as NewRoot made it before IP constraints.
func legacyRoot(t *testing.T, k *KEK) *Key {
	t.Helper()
	priv := nodeKey()
	tmpl := &x509.Certificate{SerialNumber: randSerial(), Subject: pkix.Name{CommonName: "legacy root"},
		NotBefore: now.Add(-backdate), NotAfter: now.Add(RootLifetime), KeyUsage: x509.KeyUsageCertSign,
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"subspace.teammirae.dev"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	key, err := newX509Key(k, "legacy", PurposeRoot, "", der, priv, now)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
