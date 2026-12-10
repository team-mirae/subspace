// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// touchRig is a node whose logins to the exposed tranche need a touch.
type touchRig struct {
	t    *testing.T
	w    *world
	mac  *node
	now  *time.Time
	base time.Time
	line string
}

func newTouchRig(t *testing.T) *touchRig {
	w := setup(t)
	mac := w.enroll("mac", "core")
	w.enroll("web1", "edge") // exposed: require_touch by default
	w.enroll("web2", "edge")
	w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "user:" + w.alice.ID, To: "tranche:" + w.edge.ID, Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}, SSHAs: []string{"alice", "root"}},
		}}})
	})
	r := &touchRig{t: t, w: w, mac: mac, base: time.Now()}
	now := r.base
	r.now = &now
	w.c.Now = func() time.Time { return *r.now }
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	r.line, _ = sshcert.MarshalAuthorizedKey(pub, "test")
	return r
}

func (r *touchRig) ask(req api.SSHCertRequest) (int, api.SSHCertResponse) {
	r.t.Helper()
	if req.PublicKey == "" {
		req.PublicKey = r.line
	}
	b, _ := json.Marshal(req)
	resp, err := r.mac.client.Post(r.w.srv.URL+api.PathSSHCert, "application/json", bytes.NewReader(b))
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out api.SSHCertResponse
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// approve answers a pending touch request with alice's key.
func (r *touchRig) approve(id string) {
	r.t.Helper()
	sess, u := r.w.session()
	cid, opts, err := r.w.c.BeginSSHApproval(sess, u, id)
	if err != nil {
		r.t.Fatal(err)
	}
	cd, ad, sig := r.w.key.Get(unb64(opts.Challenge))
	var a auth.AssertionResponse
	a.RawID, a.Type = b64(r.w.key.CredentialID), "public-key"
	a.Response.ClientDataJSON, a.Response.AuthenticatorData, a.Response.Signature = b64(cd), b64(ad), b64(sig)
	if err := r.w.c.ApproveSSH(sess, u, id, cid, a); err != nil {
		r.t.Fatal(err)
	}
}

// touch asks, approves and redeems; it returns the window token.
func (r *touchRig) touch(target, principal string) string {
	r.t.Helper()
	code, resp := r.ask(api.SSHCertRequest{Target: target, Principal: principal})
	if code != http.StatusPreconditionRequired || resp.Approval == "" {
		r.t.Fatalf("%s@%s: %d, want a touch request", principal, target, code)
	}
	r.approve(resp.Approval)
	code, resp = r.ask(api.SSHCertRequest{Target: target, Principal: principal, Approval: resp.Approval})
	if code != http.StatusOK || resp.WindowToken == "" {
		r.r(code, "after the touch", principal, target)
	}
	return resp.WindowToken
}

func (r *touchRig) r(code int, what, principal, target string) {
	r.t.Helper()
	r.t.Fatalf("%s@%s %s: %d (or no window token)", principal, target, what, code)
}

func (r *touchRig) want(tok, target, principal string, code int) {
	r.t.Helper()
	if got, _ := r.ask(api.SSHCertRequest{Target: target, Principal: principal, WindowToken: tok}); got != code {
		r.t.Fatalf("%s@%s at +%v: %d, want %d", principal, target, r.now.Sub(r.base), got, code)
	}
}

// A touch covers the same login again, for the caller holding the window
// token it returned, until 10 minutes after the touch, and nothing else.
func TestSSHTouchWindow(t *testing.T) {
	r := newTouchRig(t)
	w := r.w
	tok := r.touch("web1", "alice")
	r.want(tok, "web1", "alice", http.StatusOK)                   // covered
	r.want(tok, "web2", "alice", http.StatusPreconditionRequired) // another target
	r.want(tok, "web1", "root", http.StatusPreconditionRequired)  // another login
	r.want("", "web1", "alice", http.StatusPreconditionRequired)  // no token: an older client, or another caller

	// The record says the window issued it; its actor is the node that
	// asked, and the key ID names the touch's key.
	rows, err := store.ListJournal(w.c.Store, db.SSHLogs)
	if err != nil {
		t.Fatal(err)
	}
	windowed := 0
	for _, row := range rows {
		if row.TouchWindow {
			windowed++
			if !row.Touch {
				t.Fatal("windowed certificate recorded without touch")
			}
			if !strings.Contains(row.KeyID, " cred=") || !strings.Contains(row.KeyID, " window=1") {
				t.Fatalf("windowed key ID %q doesn't name the touch", row.KeyID)
			}
		}
	}
	if windowed != 1 {
		t.Fatalf("%d windowed records, want 1", windowed)
	}
	audit, err := store.ListJournal(w.c.Store, store.Audit)
	if err != nil {
		t.Fatal(err)
	}
	var certs []store.Actor
	for _, a := range audit {
		if a.Action == "ssh.cert" {
			certs = append(certs, a.Actor)
		}
	}
	if len(certs) != 2 || certs[0].CredentialID == "" || certs[1].CredentialID != "" || !strings.HasPrefix(certs[1].Host, "node:") {
		t.Fatalf("ssh.cert actors %+v: want the touch's key, then the node", certs)
	}

	// Not sliding: 10 minutes after the touch it ends, however often it
	// was used.
	*r.now = r.now.Add(5 * time.Minute)
	r.want(tok, "web1", "alice", http.StatusOK)
	*r.now = r.now.Add(4 * time.Minute)
	r.want(tok, "web1", "alice", http.StatusOK)
	*r.now = r.base.Add(10 * time.Minute)
	r.want(tok, "web1", "alice", http.StatusPreconditionRequired)

	tok = r.touch("web1", "alice")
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
	r.want(tok, "web1", "alice", http.StatusPreconditionRequired)
}

// A request from another local caller of the same node, with its own key
// and no window token, isn't covered by someone else's touch.
func TestSSHTouchWindowOtherCaller(t *testing.T) {
	r := newTouchRig(t)
	r.touch("web1", "alice")
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	line2, _ := sshcert.MarshalAuthorizedKey(pub2, "other-local-user")
	code, resp := r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", PublicKey: line2})
	if code != http.StatusPreconditionRequired || resp.Certificate != "" {
		t.Fatalf("another caller without the token: HTTP %d, certificate issued: %v", code, resp.Certificate != "")
	}
	// A made-up token is no better.
	code, _ = r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", PublicKey: line2, WindowToken: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
	if code != http.StatusPreconditionRequired {
		t.Fatalf("made-up window token: HTTP %d", code)
	}
}

// A classical key's touch covers nothing past the classical cutoff, and an
// approval isn't redeemed once its key is gone.
func TestSSHTouchRecheck(t *testing.T) {
	r := newTouchRig(t)
	w := r.w
	if w.c.Auth.Env == nil {
		t.Skip("no host environment")
	}
	tok := r.touch("web1", "alice")
	saved := w.c.Auth.Env.Cutoff
	w.c.Auth.Env.Cutoff = r.now.Add(time.Minute)
	t.Cleanup(func() { w.c.Auth.Env.Cutoff = saved })
	r.want(tok, "web1", "alice", http.StatusOK)
	*r.now = r.now.Add(2 * time.Minute) // past the cutoff, inside the window
	r.want(tok, "web1", "alice", http.StatusPreconditionRequired)
	w.c.Auth.Env.Cutoff = saved
	*r.now = r.base.Add(20 * time.Minute)

	// Approved, then the key is flagged before the request is redeemed.
	code, resp := r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice"})
	if code != http.StatusPreconditionRequired {
		t.Fatalf("ask: %d", code)
	}
	r.approve(resp.Approval)
	w.c.Store.Update(host, "test.flag-key", func(tx *store.Tx) error {
		for _, c := range store.List(tx, db.Credentials) {
			c.Flagged = "test"
			if err := store.Put(tx, db.Credentials, c); err != nil {
				return err
			}
		}
		return nil
	})
	if code, resp := r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", Approval: resp.Approval}); code == http.StatusOK || resp.Certificate != "" {
		t.Fatalf("approval redeemed after its key was flagged: %d", code)
	}
}
