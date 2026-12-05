// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// The touch-window token a certificate comes with stays in the daemon,
// for the local user who asked: that user's next request for the same
// login carries it, another user's doesn't, and no caller gets to see it
// or to supply one.
func TestSSHWindowPerCaller(t *testing.T) {
	tc := newTestCoord(t)
	var mu sync.Mutex
	var got []api.SSHCertRequest
	tc.srv.Config.Handler.(*http.ServeMux).HandleFunc("POST "+api.PathSSHCert, func(w http.ResponseWriter, r *http.Request) {
		var req api.SSHCertRequest
		json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		got = append(got, req)
		mu.Unlock()
		resp := api.SSHCertResponse{Certificate: "cert"}
		switch {
		case req.Approval == "ok":
			resp.WindowToken = "secret-token"
		case req.WindowToken == "secret-token":
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusPreconditionRequired)
			json.NewEncoder(w).Encode(api.SSHCertResponse{Approval: "ok", ApproveURL: "https://x/ssh-approve?id=ok"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})
	d, _, _ := coordSession(t, tc, time.Now().Add(week))
	login := api.SSHCertRequest{Target: "web", Principal: "alice", PublicKey: "k"}
	last := func() api.SSHCertRequest {
		mu.Lock()
		defer mu.Unlock()
		return got[len(got)-1]
	}

	// uid 501 has its request approved: the token is kept, not returned.
	approved := login
	approved.Approval = "ok"
	resp, err := d.SSHCertFor(501, approved)
	if err != nil || resp.Certificate == "" {
		t.Fatalf("approved: %v %+v", err, resp)
	}
	if resp.WindowToken != "" {
		t.Fatal("the window token was handed to the caller")
	}
	// 501 again: covered.
	if resp, err := d.SSHCertFor(501, login); err != nil || resp.Certificate == "" || last().WindowToken != "secret-token" {
		t.Fatalf("same user again: %v %+v, sent %+v", err, resp, last())
	}
	// Another local user, same login: no token sent, a touch asked for.
	if resp, _ := d.SSHCertFor(502, login); resp == nil || resp.Certificate != "" || last().WindowToken != "" {
		t.Fatalf("another user rode the window: %+v, sent %+v", resp, last())
	}
	// An unknown caller, or one that brings its own token, gets nothing.
	forged := login
	forged.WindowToken = "secret-token"
	if resp, _ := d.SSHCertFor(-1, forged); resp == nil || resp.Certificate != "" || last().WindowToken != "" {
		t.Fatalf("caller-supplied token passed on: %+v, sent %+v", resp, last())
	}
	if resp, _ := d.SSHCertFor(503, forged); resp == nil || resp.Certificate != "" || last().WindowToken != "" {
		t.Fatalf("caller-supplied token passed on: %+v, sent %+v", resp, last())
	}
	// Logout forgets them.
	d.Logout()
	if tok := d.sshWin.get(501, login, time.Now()); tok != "" {
		t.Fatal("window token kept across logout")
	}
}

func TestSSHWindowsExpire(t *testing.T) {
	var w sshWindows
	now := time.Now()
	req := api.SSHCertRequest{Target: "web", Principal: "alice"}
	w.put(1, req, "t", now)
	if w.get(1, req, now.Add(sshWindowLife-time.Second)) != "t" {
		t.Fatal("token gone early")
	}
	if w.get(1, req, now.Add(sshWindowLife)) != "" {
		t.Fatal("token outlived the window")
	}
	for i := range maxSSHWindows + 10 {
		w.put(i, req, "t", now)
	}
	if len(w.m) > maxSSHWindows {
		t.Fatalf("%d tokens kept", len(w.m))
	}
}
