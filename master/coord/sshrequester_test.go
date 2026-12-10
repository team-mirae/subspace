// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/sshcert"
)

func sshLine(t *testing.T, comment string) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	line, err := sshcert.MarshalAuthorizedKey(pub, comment)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// An approval id is not enough to collect the certificate:
// the approval answers for the public key it was asked
// for. Another local user of the node who learned the id and polls with
// their own key gets a request of their own; the owner's touch certifies
// the owner's key, once.
func TestSSHApprovalBoundToKey(t *testing.T) {
	r := newTouchRig(t)
	code, mine := r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", Requester: "uid:501"})
	if code != http.StatusPreconditionRequired || mine.Approval == "" {
		t.Fatalf("HTTP %d", code)
	}
	thief := sshLine(t, "other")
	// Before the touch: polling with the id and another key doesn't attach
	// to the approval.
	code, got := r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", PublicKey: thief, Approval: mine.Approval, Requester: "uid:501"})
	if code != http.StatusPreconditionRequired || got.Approval == mine.Approval || got.Approval == "" {
		t.Fatalf("another key with the id, before the touch: HTTP %d, approval %q (the owner's is %q)", code, got.Approval, mine.Approval)
	}
	r.approve(mine.Approval)
	// After the touch, first to poll: still nothing for the other key, by
	// whichever requester it claims to be.
	for _, who := range []string{"uid:501", "uid:502", ""} {
		code, got = r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", PublicKey: thief, Approval: mine.Approval, Requester: who})
		if code != http.StatusPreconditionRequired || got.Certificate != "" || got.WindowToken != "" {
			t.Fatalf("another key (%q) redeemed the owner's touch: HTTP %d", who, code)
		}
	}
	// The same key from another requester: not theirs either.
	code, got = r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", Approval: mine.Approval, Requester: "uid:502"})
	if code != http.StatusPreconditionRequired || got.Certificate != "" {
		t.Fatalf("another requester redeemed the owner's touch: HTTP %d", code)
	}
	// The owner still gets what was approved, and only once.
	code, got = r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", Approval: mine.Approval, Requester: "uid:501"})
	if code != http.StatusOK || got.Certificate == "" || got.WindowToken == "" {
		t.Fatalf("the owner after the touch: HTTP %d", code)
	}
	if !strings.Contains(got.Certificate, "cert-v01@openssh.com") {
		t.Fatalf("certificate: %q", got.Certificate)
	}
	code, _ = r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", Approval: mine.Approval, Requester: "uid:501"})
	if code != http.StatusPreconditionRequired {
		t.Fatalf("second use of the approval: HTTP %d", code)
	}
}

// A request without a requester (an older client) works as before, with
// its key bound all the same.
func TestSSHApprovalOlderClient(t *testing.T) {
	r := newTouchRig(t)
	code, mine := r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice"})
	if code != http.StatusPreconditionRequired {
		t.Fatalf("HTTP %d", code)
	}
	r.approve(mine.Approval)
	if code, got := r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", PublicKey: sshLine(t, "x"), Approval: mine.Approval}); code != http.StatusPreconditionRequired || got.Certificate != "" {
		t.Fatalf("another key: HTTP %d", code)
	}
	if code, got := r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", Approval: mine.Approval}); code != http.StatusOK || got.Certificate == "" {
		t.Fatalf("the asker: HTTP %d", code)
	}
	if code, _ := r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", Requester: strings.Repeat("u", api.MaxSSHRequester+1)}); code != http.StatusBadRequest {
		t.Fatalf("oversized requester: HTTP %d", code)
	}
}

// One local user asking in a loop replaces their own pending approvals,
// not another local user's: the other's approval is still
// there to be touched and redeemed.
func TestSSHApprovalsPerRequester(t *testing.T) {
	r := newTouchRig(t)
	code, mine := r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", Requester: "uid:501"})
	if code != http.StatusPreconditionRequired {
		t.Fatalf("HTTP %d", code)
	}
	var first string
	for i := range 20 { // more than a node could hold before; fewer than its request burst
		code, got := r.ask(api.SSHCertRequest{Target: "web2", Principal: "alice", PublicKey: sshLine(t, "flood"), Requester: "uid:502"})
		if code != http.StatusPreconditionRequired || got.Approval == "" {
			t.Fatalf("flood %d: HTTP %d", i, code)
		}
		if i == 0 {
			first = got.Approval
		}
	}
	// The flooder's own first request is long gone.
	sess, u := r.w.session()
	if _, _, err := r.w.c.BeginSSHApproval(sess, u, first); err == nil {
		t.Fatal("the flooding requester keeps more than its share of pending approvals")
	}
	r.approve(mine.Approval)
	code, got := r.ask(api.SSHCertRequest{Target: "web1", Principal: "alice", Approval: mine.Approval, Requester: "uid:501"})
	if code != http.StatusOK || got.Certificate == "" {
		t.Fatalf("the other user's approval after the flood: HTTP %d", code)
	}
}
