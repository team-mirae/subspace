// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Finding #12: user certificates are bound to their target (login@fqdn)
// and their source (source-address) and carry no forwarding unless policy
// grants it. Finding #31: never the plain login, whatever the target
// reports about itself.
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
	const fqdn = "vps.cloud.subspace.example.com"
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
	bound := "alice@" + fqdn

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

	// A target can't talk its way to a plain-login certificate, which every
	// legacy host in the tranche would accept: not with an old, odd or
	// missing version, nor by reporting a legacy system sshd.
	for _, v := range []string{"v0.2.1", "v0.1.4", "", "0.5.6", "v0.5.6-3-g8f16cec"} {
		for _, legacy := range []bool{false, true} {
			for _, port := range []uint16{0, 41822} {
				report(v, port, legacy)
				if c := issue("alice"); principals(c) != bound {
					t.Fatalf("target reporting version %q, legacy sshd %v, port %d: principals %v", v, legacy, port, c.ValidPrincipals)
				}
			}
		}
	}
}

// The same for a target the coordinator has not heard from since it
// started (finding #31: that used to add the plain login).
func TestSSHCertBindingUnknownTarget(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	w.enroll("vps", "cloud") // never syncs
	w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "user:" + w.alice.ID, To: "tranche:" + w.cloud.ID, Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}, SSHAs: []string{"alice"}},
		}}})
	})
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
	var r api.SSHCertResponse
	if code := post(t, mac.client, w.srv.URL+api.PathSSHCert, api.SSHCertRequest{Target: "vps", Principal: "alice", PublicKey: line}, &r); code != 200 {
		t.Fatalf("ssh cert: %d", code)
	}
	c, err := sshcert.Parse([]byte(r.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.ValidPrincipals, ","); got != "alice@vps.cloud.subspace.example.com" {
		t.Fatalf("principals for a target that never synced: %s", got)
	}
}

// A login is a POSIX login name (finding #89): the certificate principal is
// login@fqdn, and a login that carried an '@' or a space of its own could
// be read as another login on another host. Policies refuse such ssh_as
// entries, and so does the issuing call, whatever the stored policy says.
func TestSSHLoginNames(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	w.enroll("vps", "cloud")
	rule := policy.Rule{From: "user:" + w.alice.ID, To: "tranche:" + w.cloud.ID, Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}}
	for _, login := range []string{"alice@mac.core.subspace.example.com", "alice root", "al\nice", "-oProxyCommand=x"} {
		rule.SSHAs = []string{"alice", login}
		err := w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
			return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{rule}}})
		})
		if err == nil || !strings.Contains(err.Error(), "login name") {
			t.Fatalf("policy with ssh_as %q: %v", login, err)
		}
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
		if code := post(t, mac.client, w.srv.URL+api.PathSSHCert, api.SSHCertRequest{Target: "vps", Principal: login, PublicKey: line}, nil); code != 400 {
			t.Fatalf("certificate request for login %q: %d, want 400", login, code)
		}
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
	if r.FQDN != "vps.cloud.subspace.example.com" {
		t.Fatalf("FQDN %q", r.FQDN)
	}
}

// A node asking for an SSH certificate learns nothing about nodes it isn't
// shown: a name (or mesh address) in a tranche above it gets the same
// answer as one that doesn't exist.
func TestSSHCertDoesNotRevealHiddenNodes(t *testing.T) {
	w := setup(t)
	// bob's core machine: alice's edge box has no grant to or from it, so
	// it is not in the box's map.
	bob := model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser},
		EnrollTranches: []string{w.core.ID}, CreatedAt: time.Now()}
	w.c.Store.Update(host, "user.add", func(tx *store.Tx) error { return store.Insert(tx, db.Users, bob) })
	bobKey := w.registerKey("bob")
	core := w.enrollWith("mac", "core", func(code string) error {
		sess, u := w.sessionAs("bob", bobKey)
		_, err := w.approve(sess, u, code)
		return err
	})
	edge := w.enroll("box1", "edge")
	if m, code := w.sync(edge, 0); code != 200 || len(m.Peers) != 0 {
		t.Fatalf("the box sees peers (%d): the test needs a hidden node", code)
	}
	var coreIP netip.Addr
	w.c.Store.View(func(v *store.View) error {
		n, _ := store.Get(v, db.Nodes, core.result.NodeID)
		coreIP = n.MeshIP4
		return nil
	})
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
	ask := func(target string) (int, string) {
		t.Helper()
		b, _ := json.Marshal(api.SSHCertRequest{Target: target, Principal: "root", PublicKey: line})
		resp, err := edge.client.Post(w.srv.URL+api.PathSSHCert, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		var e api.Error
		json.Unmarshal(body, &e)
		return resp.StatusCode, e.Error
	}
	codeNone, msgNone := ask("nosuchnode")
	for _, target := range []string{"mac", "mac.core.subspace.example.com", coreIP.String()} {
		code, msg := ask(target)
		if code != codeNone || msg != strings.Replace(msgNone, "nosuchnode", target, 1) {
			t.Errorf("target %q: %d %q; a node that doesn't exist gets %d %q", target, code, msg, codeNone, msgNone)
		}
		for _, leak := range []string{"core", "level", "trusted", "active", "quarantine"} {
			if strings.Contains(strings.Replace(msg, target, "", -1), leak) {
				t.Errorf("target %q: the answer mentions %q: %q", target, leak, msg)
			}
		}
	}
}

// Round 12: nor about a node that may open connections to it while it may
// open none back. The box has that node's mesh address (its map needs it,
// to answer) and is told neither its name nor its tranche; asking for a
// certificate for that address, or for a guessed name, told it the tranche
// and both levels, and that the name was right.
func TestSSHCertDoesNotNameReplyOnlyPeers(t *testing.T) {
	w := setup(t)
	w.c.WithholdFromOldClients = true
	mac, box := w.enroll("mac", "core"), w.enroll("box1", "edge") // both alice's: mac may open connections to the box
	m, code := w.sync(box, 0)
	if code != 200 || len(m.Peers) != 1 || m.Peers[0].MayOpen || m.Peers[0].Name != "" {
		t.Fatalf("the box's map (%d) should have one peer, unnamed: %+v", code, m)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
	ask := func(n *node, target string) (int, string) {
		t.Helper()
		b, _ := json.Marshal(api.SSHCertRequest{Target: target, Principal: "root", PublicKey: line})
		resp, err := n.client.Post(w.srv.URL+api.PathSSHCert, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		var e api.Error
		json.Unmarshal(body, &e)
		return resp.StatusCode, e.Error
	}
	codeNone, msgNone := ask(box, "nosuchnode")
	for _, target := range []string{m.Peers[0].MeshIP4.String(), "mac", "mac.core.subspace.example.com"} {
		if code, msg := ask(box, target); code != codeNone || msg != strings.Replace(msgNone, "nosuchnode", target, 1) {
			t.Errorf("target %q: %d %q; a node that doesn't exist gets %d %q", target, code, msg, codeNone, msgNone)
		}
	}
	// The other way the reason is given: the box is in mac's map by name.
	if _, msg := ask(mac, "box1"); !strings.Contains(msg, "no policy rule grants an SSH principal") {
		t.Errorf("mac asks for the box, which it may reach: %q, want the reason", msg)
	}
}

// A gate node (midway) with a route to a target's tcp/22, whose owner a
// rule lets log in anywhere, gets no user certificate: routes carry HTTP
// for midway and nothing else (round-6 #184). The owner's own node does.
func TestSSHCertRefusedToGateNode(t *testing.T) {
	w := setup(t)
	mw, gate := w.enrollGate("mw1")
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	w.addRoute("shell", gate, vps, func(r *model.Route) { r.TargetPort = 22 })
	w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "user:" + w.alice.ID, To: "*", Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}, SSHAs: []string{"root"}},
		}}})
	})
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
	var r api.SSHCertResponse
	if code := post(t, mw.client, w.srv.URL+api.PathSSHCert, api.SSHCertRequest{Target: "vps", Principal: "root", PublicKey: line}, &r); code != 403 || r.Certificate != "" {
		t.Fatalf("gate node asked for root@vps: %d, certificate %q", code, r.Certificate)
	}
	if code := post(t, mac.client, w.srv.URL+api.PathSSHCert, api.SSHCertRequest{Target: "vps", Principal: "root", PublicKey: line}, &r); code != 200 || r.Certificate == "" {
		t.Fatalf("an ordinary node's certificate: %d", code)
	}
}
