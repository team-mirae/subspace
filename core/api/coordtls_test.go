// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func cidrs(t *testing.T, ss ...string) []*net.IPNet {
	t.Helper()
	var out []*net.IPNet
	for _, s := range ss {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

// meshRoot is a root as a master makes it for mesh.example (critical name
// constraints: the mesh domain, the mesh's address range), changed by edit.
func meshRoot(t *testing.T, edit func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	c, _ := meshRootKey(t, edit)
	return c
}

func meshRootKey(t *testing.T, edit func(*x509.Certificate)) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "subspace root CA (mesh.example)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"mesh.example"},
		ExcludedDNSDomains: []string{"control.example", "gate.example"},
		PermittedIPRanges:  cidrs(t, "10.77.0.0/16", "fd00:77::/48")}
	if edit != nil {
		edit(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

// A root is reported as limited to a mesh only when its own name
// constraints say so: critical, the node's mesh domain and no parent of
// it, and IP addresses limited as well.
func TestCheckMeshRoot(t *testing.T) {
	const fqdn = "laptop.home.mesh.example"
	s, err := CheckMeshRoot(meshRoot(t, nil), fqdn)
	if err != nil || s.Domain != "mesh.example" || len(s.IPs) != 2 ||
		s.String() != "names under mesh.example and addresses in 10.77.0.0/16, fd00:77::/48" {
		t.Fatalf("a master's root: %v, %+v (%s)", err, s, s)
	}
	s, err = CheckMeshRoot(meshRoot(t, func(c *x509.Certificate) {
		c.PermittedIPRanges, c.ExcludedIPRanges = nil, cidrs(t, "0.0.0.0/0", "::/0")
	}), "Laptop.Home.MESH.example.")
	if err != nil || s.String() != "names under mesh.example and no IP address" {
		t.Fatalf("a root that excludes every address: %v, %s", err, s)
	}

	for name, c := range map[string]struct {
		edit func(*x509.Certificate)
		fqdn string
		want string
	}{
		"a top-level domain":            {func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"example"} }, fqdn, "not a mesh domain"},
		"the parent of the mesh domain": {func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"co.example"} }, "laptop.home.mesh.co.example", "not the mesh domain of this node"},
		"another mesh":                  {func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"other.example"} }, fqdn, "not the mesh domain of this node"},
		"a node named as the domain":    {nil, "mesh.example", "not the mesh domain of this node"},
		"a name with no tranche":        {nil, "laptop.mesh.example", "not the mesh domain of this node"},
		"two permitted domains":         {func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"mesh.example", "com"} }, fqdn, "not exactly one"},
		"no name constraints": {func(c *x509.Certificate) {
			c.PermittedDNSDomains, c.ExcludedDNSDomains, c.PermittedIPRanges, c.PermittedDNSDomainsCritical = nil, nil, nil, false
		}, fqdn, "not exactly one"},
		"constraints that are not critical": {func(c *x509.Certificate) { c.PermittedDNSDomainsCritical = false }, fqdn, "not critical"},
		"no limit on addresses":             {func(c *x509.Certificate) { c.PermittedIPRanges = nil }, fqdn, "does not limit the IP addresses"},
		"only IPv4 excluded": {func(c *x509.Certificate) {
			c.PermittedIPRanges, c.ExcludedIPRanges = nil, cidrs(t, "0.0.0.0/0")
		}, fqdn, "does not limit the IP addresses"},
		"only part of the addresses excluded": {func(c *x509.Certificate) {
			c.PermittedIPRanges, c.ExcludedIPRanges = nil, cidrs(t, "0.0.0.0/1", "::/0")
		}, fqdn, "does not limit the IP addresses"},
		"every address permitted":    {func(c *x509.Certificate) { c.PermittedIPRanges = cidrs(t, "0.0.0.0/0") }, fqdn, "not private address space"},
		"a public range permitted":   {func(c *x509.Certificate) { c.PermittedIPRanges = cidrs(t, "10.77.0.0/16", "203.0.113.0/24") }, fqdn, "not private address space"},
		"more than a private block":  {func(c *x509.Certificate) { c.PermittedIPRanges = cidrs(t, "192.168.0.0/15") }, fqdn, "not private address space"},
		"every IPv6 address":         {func(c *x509.Certificate) { c.PermittedIPRanges = cidrs(t, "10.77.0.0/16", "::/0") }, fqdn, "not private address space"},
		"permitted e-mail addresses": {func(c *x509.Certificate) { c.PermittedEmailAddresses = []string{"example"} }, fqdn, "e-mail or URI"},
		"permitted URI domains":      {func(c *x509.Certificate) { c.PermittedURIDomains = []string{"example"} }, fqdn, "e-mail or URI"},
		"not a CA":                   {func(c *x509.Certificate) { c.IsCA, c.KeyUsage, c.MaxPathLen = false, x509.KeyUsageDigitalSignature, 0 }, fqdn, "not a CA"},
	} {
		s, err := CheckMeshRoot(meshRoot(t, c.edit), c.fqdn)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: accepted as %q, err %v; want an error with %q", name, s, err, c.want)
		}
	}
}

// What the check is for: a root it refuses can vouch for names and
// addresses outside the mesh, and one it accepts can't.
func TestCheckMeshRootMatchesWhatVerifies(t *testing.T) {
	for _, c := range []struct {
		name   string
		edit   func(*x509.Certificate)
		accept bool
	}{
		{"a master's root", nil, true},
		{"a root for a whole top-level domain, addresses unlimited", func(c *x509.Certificate) {
			c.PermittedDNSDomains, c.ExcludedDNSDomains, c.PermittedIPRanges = []string{"example"}, nil, nil
		}, false},
	} {
		root, k := meshRootKey(t, c.edit)
		_, err := CheckMeshRoot(root, "laptop.home.mesh.example")
		if (err == nil) != c.accept {
			t.Fatalf("%s: CheckMeshRoot: %v", c.name, err)
		}
		lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leafT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"},
			NotBefore: root.NotBefore, NotAfter: root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:    []string{"www.outside.example"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}}
		lder, err := x509.CreateCertificate(rand.Reader, leafT, root, &lk.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(lder)
		pool := x509.NewCertPool()
		pool.AddCert(root)
		for _, name := range []string{"www.outside.example", "192.0.2.1"} {
			_, verr := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: name})
			if (verr == nil) == c.accept {
				t.Errorf("%s: accepted by the check: %v, yet a certificate for %s under it verifies: %v", c.name, c.accept, name, verr == nil)
			}
		}
	}
}
