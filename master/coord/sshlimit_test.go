// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Round 11: the record of an SSH certificate counts against no journal
// budget, and certificates were limited per node only, so a user with many
// nodes could fill the journal with them and push everything else out
// within hours. One owner's nodes together are issued only so many: past
// that every node of the owner is told to wait, other owners' are not, and
// a request that is refused anyway costs nothing.
func TestSSHCertificatesAreLimitedPerOwner(t *testing.T) {
	w := setup(t)
	mac, mac2 := w.enroll("mac", "core"), w.enroll("mac2", "core") // alice's
	w.enroll("vps", "cloud")
	bob := model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser},
		EnrollTranches: []string{w.cloud.ID}, CreatedAt: time.Now()}
	w.c.Store.Update(host, "user.add", func(tx *store.Tx) error { return store.Insert(tx, db.Users, bob) })
	bobKey := w.registerKey("bob")
	asBob := func(code string) error {
		sess, u := w.sessionAs("bob", bobKey)
		_, err := w.approve(sess, u, code)
		return err
	}
	bob1 := w.enrollWith("bob1", "cloud", asBob)
	w.enrollWith("bob2", "cloud", asBob)
	w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "*", To: "self", Ports: policy.AllPorts, SSHAs: []string{"admin"}},
		}}})
	})
	ask := func(n *node, target, login string) int {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		line, _ := sshcert.MarshalAuthorizedKey(pub, "k")
		return post(t, n.client, w.srv.URL+api.PathSSHCert, api.SSHCertRequest{Target: target, Principal: login, PublicKey: line}, nil)
	}
	if code := ask(mac, "vps", "admin"); code != http.StatusOK {
		t.Fatalf("a certificate within the limit: %d", code)
	}
	// A refused request is no certificate: it leaves the owner's count alone.
	if code := ask(mac, "vps", "root"); code != http.StatusForbidden {
		t.Fatalf("a login the policy doesn't grant: %d", code)
	}
	left := w.c.SpendSSHCertsOf(w.alice.ID)
	if left < 100 || left > 999 {
		t.Fatalf("%d certificates were left to the owner after one, want the burst less one", left)
	}
	for _, n := range []*node{mac, mac2} {
		if code := ask(n, "vps", "admin"); code != http.StatusTooManyRequests {
			t.Fatalf("%s asks after the owner's certificates are used up: %d, want 429", n.name, code)
		}
	}
	if code := ask(bob1, "bob2", "admin"); code != http.StatusOK {
		t.Fatalf("another owner's node, while alice's wait: %d", code)
	}
}
