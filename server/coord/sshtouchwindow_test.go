// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/server/auth"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// A touch covers the same login again for 10 minutes after the last
// certificate issued on it, never past an hour after the touch, and for
// nothing else.
func TestSSHTouchWindow(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	w.enroll("web", "edge") // exposed: require_touch by default
	w.enroll("web2", "edge")
	w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "user:" + w.alice.ID, To: "tranche:" + w.edge.ID, Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}, SSHAs: []string{"alice", "root"}},
		}}})
	})
	base := time.Now()
	now := base
	w.c.Now = func() time.Time { return now }
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
	ask := func(target, principal, approval string) (int, api.SSHCertResponse) {
		t.Helper()
		b, _ := json.Marshal(api.SSHCertRequest{Target: target, Principal: principal, PublicKey: line, Approval: approval})
		resp, err := mac.client.Post(w.srv.URL+api.PathSSHCert, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var r api.SSHCertResponse
		json.NewDecoder(resp.Body).Decode(&r)
		return resp.StatusCode, r
	}
	touch := func(target, principal string) {
		t.Helper()
		code, r := ask(target, principal, "")
		if code != http.StatusPreconditionRequired || r.Approval == "" {
			t.Fatalf("%s@%s: %d, want a touch request", principal, target, code)
		}
		sess, u := w.session()
		cid, opts, err := w.c.BeginSSHApproval(sess, u, r.Approval)
		if err != nil {
			t.Fatal(err)
		}
		cd, ad, sig := w.key.Get(unb64(opts.Challenge))
		var a auth.AssertionResponse
		a.RawID, a.Type = b64(w.key.CredentialID), "public-key"
		a.Response.ClientDataJSON, a.Response.AuthenticatorData, a.Response.Signature = b64(cd), b64(ad), b64(sig)
		if err := w.c.ApproveSSH(sess, u, r.Approval, cid, a); err != nil {
			t.Fatal(err)
		}
		if code, _ := ask(target, principal, r.Approval); code != http.StatusOK {
			t.Fatalf("%s@%s after the touch: %d", principal, target, code)
		}
	}
	want := func(target, principal string, code int) {
		t.Helper()
		if got, _ := ask(target, principal, ""); got != code {
			t.Fatalf("%s@%s at +%v: %d, want %d", principal, target, now.Sub(base), got, code)
		}
	}

	touch("web", "alice")
	want("web", "alice", http.StatusOK)                   // covered
	want("web2", "alice", http.StatusPreconditionRequired) // another target
	want("web", "root", http.StatusPreconditionRequired)   // another login

	// The record says the window issued it, with the touch as its actor.
	rows, err := store.ListJournal(w.c.Store, db.SSHLogs)
	if err != nil {
		t.Fatal(err)
	}
	windowed := 0
	for _, r := range rows {
		if r.TouchWindow {
			windowed++
			if !r.Touch {
				t.Fatal("windowed certificate recorded without touch")
			}
		}
	}
	if windowed != 1 {
		t.Fatalf("%d windowed records, want 1", windowed)
	}

	// Rolling: each login extends it by 10 minutes, up to an hour.
	for range 6 {
		now = now.Add(9 * time.Minute)
		want("web", "alice", http.StatusOK)
	}
	now = base.Add(time.Hour) // 6 min after the last login, but the cap
	want("web", "alice", http.StatusPreconditionRequired)

	// Idle for 10 minutes ends it.
	touch("web", "alice")
	now = now.Add(10 * time.Minute)
	want("web", "alice", http.StatusPreconditionRequired)

	touch("web", "alice")
	// Removing the approving key ends it.
	w.c.Store.Update(host, "test.remove-key", func(tx *store.Tx) error {
		for _, c := range store.List(tx, db.Credentials) {
			c.Status = model.CredentialRemoved
			if err := store.Put(tx, db.Credentials, c); err != nil {
				return err
			}
		}
		return nil
	})
	want("web", "alice", http.StatusPreconditionRequired)
}
