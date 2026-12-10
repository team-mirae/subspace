// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Pending touch approvals are bounded per node: the oldest goes first.
func TestSSHTouchApprovalsBounded(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	w.enroll("web1", "edge") // exposed: require_touch by default
	w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "user:" + w.alice.ID, To: "tranche:" + w.edge.ID, Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}, SSHAs: []string{"alice"}},
		}}})
	})
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
	var ids []string
	for range 20 {
		b, _ := json.Marshal(api.SSHCertRequest{Target: "web1", Principal: "alice", PublicKey: line})
		resp, err := mac.client.Post(w.srv.URL+api.PathSSHCert, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		var r api.SSHCertResponse
		json.NewDecoder(resp.Body).Decode(&r)
		resp.Body.Close()
		if resp.StatusCode != http.StatusPreconditionRequired || r.Approval == "" {
			t.Fatalf("touch request: %d", resp.StatusCode)
		}
		ids = append(ids, r.Approval)
	}
	_, u := w.session()
	live := 0
	for _, id := range ids {
		if _, ok := w.c.LookupSSHApproval(id, u); ok {
			live++
		}
	}
	if _, ok := w.c.LookupSSHApproval(ids[len(ids)-1], u); live != 16 || !ok {
		t.Fatalf("%d of 20 touch requests pending (newest kept: %v), want 16", live, ok)
	}
	if _, ok := w.c.LookupSSHApproval(ids[0], u); ok {
		t.Fatal("oldest touch request kept")
	}
}
