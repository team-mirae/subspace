// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// Finding #12: user certificates are bound to their target (login@fqdn)
// and their source (source-address), carry no forwarding unless policy
// grants it, and add the plain login only for targets that may need it.
func TestSSHCertBinding(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "user:" + w.alice.ID, To: "tranche:" + w.cloud.ID, Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}, SSHAs: []string{"alice"}},
			{From: "user:" + w.alice.ID, To: "tranche:" + w.cloud.ID, Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}, SSHAs: []string{"fwd"}, SSHForwarding: true},
		}}})
	})
	var macIP netip.Addr
	w.c.Store.View(func(v *store.View) error {
		n, _ := store.Get(v, db.Nodes, mac.result.NodeID)
		macIP = n.MeshIP4
		return nil
	})
	const fqdn = "vps.cloud.subspace.teammirae.dev"
	report := func(version string, sshPort uint16, legacyHost bool) {
		t.Helper()
		if _, code := w.syncWith(vps, api.SyncRequest{WGPort: 51820, PQPort: 51821, SSHPort: sshPort, ClientVersion: version, SSHHostLegacy: legacyHost}); code != 200 {
			t.Fatalf("sync: %d", code)
		}
	}
	issue := func(login string) *sshcert.Certificate {
		t.Helper()
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
		var r api.SSHCertResponse
		if code := post(t, mac.client, w.srv.URL+api.PathSSHCert, api.SSHCertRequest{Target: "vps", Principal: login, PublicKey: line}, &r); code != 200 {
			t.Fatalf("ssh cert for %s: %d", login, code)
		}
		c, err := sshcert.Parse([]byte(r.Certificate))
		if err != nil {
			t.Fatal(err)
		}
		if r.FQDN != fqdn {
			t.Fatalf("FQDN %q", r.FQDN)
		}
		return c
	}
	principals := func(c *sshcert.Certificate) string { return strings.Join(c.ValidPrincipals, ",") }
	bound, both := "alice@"+fqdn, "alice@"+fqdn+",alice"

	// A current client: login@fqdn only, from mac's mesh address, terminal only.
	report("v0.3.0", 41822, false)
	c := issue("alice")
	if principals(c) != bound {
		t.Fatalf("principals %v", c.ValidPrincipals)
	}
	if got := c.CriticalOptions[sshcert.OptionSourceAddress]; !macIP.IsValid() || got != macIP.String()+"/32" {
		t.Fatalf("source-address %q, want %s/32", got, macIP)
	}
	if len(c.Extensions) != 1 || !hasExt(c, sshcert.ExtPermitPTY) {
		t.Fatalf("extensions %v, want permit-pty only", c.Extensions)
	}
	for _, v := range []string{"dev", "v0.3.0"} {
		report(v, 41822, false)
		if c := issue("alice"); principals(c) != bound {
			t.Fatalf("%s: principals %v", v, c.ValidPrincipals)
		}
	}
	// Forwarding only where a rule grants it.
	if c := issue("fwd"); len(c.Extensions) != 4 || !hasExt(c, sshcert.ExtPermitAgentForwarding) ||
		!hasExt(c, sshcert.ExtPermitPortForwarding) || !hasExt(c, sshcert.ExtPermitX11Forwarding) {
		t.Fatalf("forwarding grant: extensions %v", c.Extensions)
	}

	// Compatibility: an old client's managed sshd expects the plain login,
	for _, v := range []string{"v0.2.1", "v0.2.0", "v0.1.4", ""} {
		report(v, 41822, false)
		if c := issue("alice"); principals(c) != both {
			t.Fatalf("old target %q: principals %v", v, c.ValidPrincipals)
		}
	}
	// and so does a system sshd set up by an older setup-host (when no
	// managed sshd runs),
	report("v0.3.0", 0, true)
	if c := issue("alice"); principals(c) != both {
		t.Fatalf("legacy system sshd: principals %v", c.ValidPrincipals)
	}
	// but not while the managed sshd serves the logins.
	report("v0.3.0", 41822, true)
	if c := issue("alice"); principals(c) != bound {
		t.Fatalf("managed sshd over a legacy system sshd: principals %v", c.ValidPrincipals)
	}
}

func hasExt(c *sshcert.Certificate, name string) bool { _, ok := c.Extensions[name]; return ok }

// Host certificate responses name the FQDN the node's sshd must bind
// principals to.
func TestSSHHostCertFQDN(t *testing.T) {
	w := setup(t)
	vps := w.enroll("vps", "cloud")
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	line, _ := sshcert.MarshalAuthorizedKey(priv.Public(), "host")
	var r api.SSHHostResponse
	if code := post(t, vps.client, w.srv.URL+api.PathSSHHostCert, api.SSHHostRequest{PublicKey: line}, &r); code != 200 {
		t.Fatalf("host cert: %d", code)
	}
	if r.FQDN != "vps.cloud.subspace.teammirae.dev" {
		t.Fatalf("FQDN %q", r.FQDN)
	}
}
