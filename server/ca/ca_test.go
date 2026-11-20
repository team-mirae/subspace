// SPDX-License-Identifier: BSD-2-Clause

package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

var now = time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)

func kek(t *testing.T) *KEK {
	k, err := NewKEK(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func authority(t *testing.T) (*Authority, *KEK) {
	t.Helper()
	k := kek(t)
	root, err := NewRoot(k, "root", "subspace.teammirae.dev", []string{"hyperspace.teammirae.dev", "zeropoint.teammirae.dev"}, now)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := NewEd25519(k, "identity", PurposeIdentity, "", now)
	core, err := NewIntermediate(k, root, "i-core", "core", "core.subspace.teammirae.dev", now)
	if err != nil {
		t.Fatal(err)
	}
	edge, _ := NewIntermediate(k, root, "i-edge", "edge", "edge.subspace.teammirae.dev", now)
	sshu, _ := NewEd25519(k, "su-edge", PurposeSSHUserCA, "edge", now)
	a, err := NewAuthority(k, []Key{*root, *id, *core, *edge, *sshu})
	if err != nil {
		t.Fatal(err)
	}
	return a, k
}

func nodeKey() *ecdsa.PrivateKey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return k
}

func parse(t *testing.T, chain [][]byte) []*x509.Certificate {
	var out []*x509.Certificate
	for _, d := range chain {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func TestIssueAndVerifyNode(t *testing.T) {
	a, _ := authority(t)
	id := api.NodeIdentity{NodeID: "n1", OwnerID: "u1", TrancheID: "core"}
	chain, leaf, err := a.IssueNode(id, "mac.core.subspace.teammirae.dev", &nodeKey().PublicKey, now)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.NotAfter.Sub(now) > LeafLifetime || len(chain) != 2 {
		t.Fatal("leaf lifetime or chain wrong")
	}
	got, _, err := a.VerifyNode(parse(t, chain), now.Add(time.Hour))
	if err != nil || got != id {
		t.Fatalf("verify: %+v %v", got, err)
	}
	if _, _, err := a.VerifyNode(parse(t, chain), now.Add(8*24*time.Hour)); err == nil {
		t.Fatal("expired leaf accepted")
	}
}

// spec §3c: an edge intermediate can never mint a certificate valid for a
// core name, even if the coordinator asks it to.
func TestNameConstraints(t *testing.T) {
	a, _ := authority(t)
	pub := &nodeKey().PublicKey
	for _, name := range []string{
		"mac.core.subspace.teammirae.dev", // another tranche
		"hyperspace.teammirae.dev",        // the sign-in page
		"x.zeropoint.teammirae.dev",       // a published route
		"example.com",
	} {
		chain, _, err := a.IssueNode(api.NodeIdentity{NodeID: "n", OwnerID: "u", TrancheID: "edge"}, name, pub, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := a.VerifyNode(parse(t, chain), now); err == nil || !strings.Contains(err.Error(), "constraint") {
			t.Errorf("edge intermediate minted a verifiable cert for %s: %v", name, err)
		}
	}
	// Root constraints hold even against a misbehaving intermediate-less path:
	root, _ := a.Root()
	if !root.PermittedDNSDomainsCritical || root.PermittedDNSDomains[0] != "subspace.teammirae.dev" {
		t.Fatal("root is not name-constrained")
	}
}

func TestServiceCert(t *testing.T) {
	a, _ := authority(t)
	chain, _, err := a.IssueService("core", "grafana.mac.core.subspace.teammirae.dev", &nodeKey().PublicKey, now)
	if err != nil {
		t.Fatal(err)
	}
	certs := parse(t, chain)
	inter := x509.NewCertPool()
	inter.AddCert(certs[1])
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: a.RootPool(), Intermediates: inter, DNSName: "grafana.mac.core.subspace.teammirae.dev", CurrentTime: now}); err != nil {
		t.Fatal(err)
	}
	// A service cert is not a node identity.
	if _, _, err := a.VerifyNode(certs, now); err == nil {
		t.Fatal("service cert accepted as node identity")
	}
}

func TestRotation(t *testing.T) {
	a, k := authority(t)
	if got := a.NeedsRotation([]string{"core", "edge", "cloud"}, now); len(got) != 1 || got[0] != "cloud" {
		t.Fatalf("fresh: %v", got)
	}
	later := now.Add(IntermediateLifetime - RotateBefore + time.Hour)
	if got := a.NeedsRotation([]string{"core"}, later); len(got) != 1 {
		t.Fatal("rotation not due")
	}
	_, root := a.Root()
	next, err := NewIntermediate(k, root, "i-core-2", "core", "core.subspace.teammirae.dev", later)
	if err != nil {
		t.Fatal(err)
	}
	a.AddKey(next)
	if got := a.NeedsRotation([]string{"core"}, later); len(got) != 0 {
		t.Fatal("still due after rotation")
	}
	// New leaves come from the new intermediate.
	chain, _, _ := a.IssueNode(api.NodeIdentity{NodeID: "n", OwnerID: "u", TrancheID: "core"}, "mac.core.subspace.teammirae.dev", &nodeKey().PublicKey, later)
	if string(chain[1]) != string(next.CertDER) {
		t.Fatal("not signed by the newest intermediate")
	}
}

func TestKEK(t *testing.T) {
	k := kek(t)
	blob := k.Seal("a", []byte("secret"))
	if _, err := k.Open("b", blob); err == nil {
		t.Fatal("blob opened under another name")
	}
	other, _ := NewKEK(append(make([]byte, 31), 1))
	if _, err := other.Open("a", blob); err == nil {
		t.Fatal("opened with the wrong KEK")
	}
	if pt, err := k.Open("a", blob); err != nil || string(pt) != "secret" {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "kek")
	if err := GenerateKEKFile(p); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o400 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if err := GenerateKEKFile(p); err == nil {
		t.Fatal("overwrote an existing KEK")
	}
	if _, err := LoadKEK(p); err != nil {
		t.Fatal(err)
	}
	// Authority refuses keys sealed under a different KEK.
	root, _ := NewRoot(k, "root", "subspace.teammirae.dev", nil, now)
	id, _ := NewEd25519(k, "identity", PurposeIdentity, "", now)
	if _, err := NewAuthority(other, []Key{*root, *id}); err == nil {
		t.Fatal("authority unsealed with the wrong KEK")
	}
}

func TestNetMapSignature(t *testing.T) {
	a, _ := authority(t)
	sm, err := a.SignNetMap(&api.NetMap{Version: 7})
	if err != nil {
		t.Fatal(err)
	}
	if m, err := sm.Verify(a.IdentityPublic()); err != nil || m.Version != 7 {
		t.Fatal(err)
	}
	sm.Payload[len(sm.Payload)-2] ^= 1
	if _, err := sm.Verify(a.IdentityPublic()); err == nil {
		t.Fatal("tampered map accepted")
	}
}
