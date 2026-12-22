// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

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
