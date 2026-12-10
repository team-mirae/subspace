// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// constrainedRootPEM is a root with critical name constraints: the DNS
// domain, and the address ranges (none: no IP constraint at all).
func constrainedRootPEM(t *testing.T, name, domain string, critical bool, ranges ...string) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, PermittedDNSDomainsCritical: critical, PermittedDNSDomains: []string{domain}}
	for _, r := range ranges {
		_, n, err := net.ParseCIDR(r)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, n)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// trust install looks at the root before the trust store does: only a
// root held to this node's mesh by its own name constraints is installed,
// and what is printed about it is read from the certificate.
func TestTrustInstallChecksTheRoot(t *testing.T) {
	store := fakeTrustStore(t)
	installed := 0
	installTrust = func(b []byte) error {
		installed++
		blk, _ := pem.Decode(b)
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return err
		}
		store[c.Subject.CommonName] = true
		return nil
	}
	const fqdn = "laptop.home.mesh.example"
	for name, root := range map[string][]byte{
		"a top-level domain":            constrainedRootPEM(t, "wide", "example", true, "10.77.0.0/16"),
		"another domain":                constrainedRootPEM(t, "wide", "other.example", true, "10.77.0.0/16"),
		"constraints not critical":      constrainedRootPEM(t, "wide", "mesh.example", false, "10.77.0.0/16"),
		"addresses not limited":         constrainedRootPEM(t, "wide", "mesh.example", true),
		"every address permitted":       constrainedRootPEM(t, "wide", "mesh.example", true, "0.0.0.0/0"),
		"no name constraints whatever":  testRootPEM(t, "wide"),
		"not a certificate":             []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
		"nothing from the daemon":       nil,
		"the mesh's root, node unnamed": constrainedRootPEM(t, "wide", "mesh.example", true, "10.77.0.0/16"),
	} {
		at := fqdn
		if name == "the mesh's root, node unnamed" {
			at = ""
		}
		scope, err := trustInstall(root, at)
		if err == nil || scope != "" {
			t.Errorf("%s: installed (%q)", name, scope)
		}
	}
	if _, err := os.Stat(trustRecord()); installed != 0 || len(store) != 0 || err == nil {
		t.Fatalf("a refused root reached the trust store: %d installs, store %v, record %v", installed, store, err)
	}

	scope, err := trustInstall(constrainedRootPEM(t, "subspace root CA (mesh.example)", "mesh.example", true, "10.77.0.0/16"), fqdn)
	if err != nil || installed != 1 || !store["subspace root CA (mesh.example)"] {
		t.Fatalf("the mesh's own root: %v, %d installs, store %v", err, installed, store)
	}
	if !strings.Contains(scope, "mesh.example") || !strings.Contains(scope, "10.77.0.0/16") {
		t.Errorf("what was said about the root: %q", scope)
	}
	if _, name, ok := recordedTrust(); !ok || name != "subspace root CA (mesh.example)" {
		t.Errorf("the installed root was not recorded: %q %v", name, ok)
	}
}
