// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

// A certificate whose key is not of the kind the network's issuers have is
// left out before any signature is checked with that key, even when it would
// lead to the root.
func TestVerifyPeerChainIssuerKeys(t *testing.T) {
	now := time.Now()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(cn string, isCA bool, pub any, parent *x509.Certificate, parentKey crypto.Signer) *x509.Certificate {
		t.Helper()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if isCA {
			tmpl.KeyUsage, tmpl.ExtKeyUsage = x509.KeyUsageCertSign, nil
		}
		if parent == nil {
			parent = tmpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	root := issue("root", true, rootKey.Public(), nil, rootKey)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	for name, c := range map[string]struct {
		key crypto.Signer
		ok  bool
	}{"P-256": {p256, true}, "P-384": {p384, false}, "RSA": {rsaKey, false}} {
		inter := issue("intermediate", true, c.key.Public(), root, rootKey)
		leaf := issue("node", false, leafKey.Public(), inter, c.key)
		err := VerifyPeerChain([]*x509.Certificate{leaf, inter}, roots, x509.ExtKeyUsageClientAuth, now)
		if c.ok != (err == nil) {
			t.Errorf("an intermediate with a %s key: %v", name, err)
		}
	}
}

func TestVerifyPeerChain(t *testing.T) {
	now := time.Now()
	serial := int64(0)
	// issue returns a certificate signed by parent, or by itself.
	issue := func(cn string, isCA bool, usage []x509.ExtKeyUsage, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		t.Helper()
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		serial++
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usage}
		if isCA {
			tmpl.KeyUsage = x509.KeyUsageCertSign
		}
		if parent == nil {
			parent, parentKey = tmpl, k
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &k.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, k
	}
	client := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	root, rootKey := issue("root", true, nil, nil, nil)
	inter, interKey := issue("intermediate", true, nil, root, rootKey)
	leaf, _ := issue("node", false, client, inter, interKey)
	other, _ := issue("intermediate", true, nil, nil, nil) // the same name, another key
	server, _ := issue("server", false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, inter, interKey)
	roots := x509.NewCertPool()
	roots.AddCert(root)

	type chain = []*x509.Certificate
	for name, c := range map[string]struct {
		chain chain
		at    time.Time
		err   string // "" means it verifies
	}{
		"as every node sends it":      {chain{leaf, inter}, now, ""},
		"with the root":               {chain{leaf, inter, root}, now, ""},
		"with an unrelated issuer":    {chain{leaf, other, inter, root}, now, ""},
		"one certificate too many":    {chain{leaf, inter, root, other, other}, now, "at most 4"},
		"none":                        {nil, now, "no certificate"},
		"without its intermediate":    {chain{leaf}, now, "unknown authority"},
		"another issuer of the name":  {chain{leaf, other}, now, "unknown authority"},
		"for another use":             {chain{server, inter}, now, "usage"},
		"expired":                     {chain{leaf, inter}, now.Add(2 * time.Hour), "expired"},
		"itself a root nobody pinned": {chain{other}, now, "unknown authority"},
	} {
		err := VerifyPeerChain(c.chain, roots, x509.ExtKeyUsageClientAuth, c.at)
		if (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want %q", name, err, c.err)
		}
	}
}
