// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"encoding/json"
	"net/http"
	"strconv"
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

	// uid 501 asks and has its request approved: the token is kept, not
	// returned.
	if resp, err := d.SSHCertFor(501, login); err != nil || resp.Approval != "ok" {
		t.Fatalf("first request: %v %+v", err, resp)
	}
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

// A pending approval's id counts only for the local user it was given to:
// another user presenting it is asking anew, the
// coordinator is told who asks whatever the caller claims, and one user's
// requests don't push another's ids out of the daemon's memory.
func TestSSHApprovalPerCaller(t *testing.T) {
	tc := newTestCoord(t)
	var mu sync.Mutex
	var got []api.SSHCertRequest
	n := 0
	approved := map[string]bool{}
	tc.srv.Config.Handler.(*http.ServeMux).HandleFunc("POST "+api.PathSSHCert, func(w http.ResponseWriter, r *http.Request) {
		var req api.SSHCertRequest
		json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, req)
		w.Header().Set("Content-Type", "application/json")
		if approved[req.Approval] {
			json.NewEncoder(w).Encode(api.SSHCertResponse{Certificate: "cert for " + req.PublicKey})
			return
		}
		id := req.Approval
		if id == "" {
			n++
			id = "id" + strconv.Itoa(n)
		}
		w.WriteHeader(http.StatusPreconditionRequired)
		json.NewEncoder(w).Encode(api.SSHCertResponse{Approval: id, ApproveURL: "https://x/ssh-approve?id=" + id})
	})
	d, _, _ := coordSession(t, tc, time.Now().Add(week))
	last := func() api.SSHCertRequest {
		mu.Lock()
		defer mu.Unlock()
		return got[len(got)-1]
	}
	approve := func(id string) {
		mu.Lock()
		approved[id] = true
		mu.Unlock()
	}

	// 501 asks; the coordinator hears who, not what the caller wrote.
	mine := api.SSHCertRequest{Target: "web", Principal: "alice", PublicKey: "k501", Requester: "uid:0"}
	resp, err := d.SSHCertFor(501, mine)
	if err != nil || resp.Approval != "id1" || last().Requester != "uid:501" {
		t.Fatalf("first request: %v %+v, sent %+v", err, resp, last())
	}
	// 502 learned the id and polls with it and its own key: the id is not
	// passed on, and 502 gets a request of its own.
	theirs := api.SSHCertRequest{Target: "web", Principal: "alice", PublicKey: "k502", Approval: "id1"}
	resp, err = d.SSHCertFor(502, theirs)
	if err != nil || last().Approval != "" || last().Requester != "uid:502" || resp.Approval != "id2" {
		t.Fatalf("another user with the id: %v %+v, sent %+v", err, resp, last())
	}
	// 502 asks in a loop: 501's id is still 501's.
	for range 3 * maxSSHPendingPerUID {
		d.SSHCertFor(502, api.SSHCertRequest{Target: "web2", Principal: "alice", PublicKey: "k502"})
	}
	// An unknown caller is no local user: no requester named, and no use
	// of anyone's id.
	if _, err := d.SSHCertFor(-1, theirs); err != nil || last().Approval != "" || last().Requester != "" {
		t.Fatalf("unknown caller: %v, sent %+v", err, last())
	}
	// The touch: 502, polling first, gets nothing of it.
	approve("id1")
	if resp, _ := d.SSHCertFor(502, theirs); resp == nil || resp.Certificate != "" {
		t.Fatalf("another user collected the certificate: %+v", resp)
	}
	mine.Approval = "id1"
	if resp, err := d.SSHCertFor(501, mine); err != nil || resp.Certificate != "cert for k501" || last().Approval != "id1" {
		t.Fatalf("the user who asked: %v %+v, sent %+v", err, resp, last())
	}
	// Used: the daemon no longer keeps it. Logout forgets the rest.
	if d.sshWin.ownsPending(501, "id1", time.Now()) {
		t.Fatal("a used approval id is still kept")
	}
	d.SSHCertFor(501, api.SSHCertRequest{Target: "web2", Principal: "alice", PublicKey: "k501"})
	d.Logout()
	d.sshWin.mu.Lock()
	left := len(d.sshWin.pending)
	d.sshWin.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d approval ids kept across logout", left)
	}
}

func TestSSHPendingTable(t *testing.T) {
	var w sshWindows
	now := time.Now()
	w.notePending(501, "a", now)
	for i := range 20 {
		w.notePending(502, "b"+strconv.Itoa(i), now.Add(time.Duration(i)*time.Second))
	}
	if !w.ownsPending(501, "a", now) || w.ownsPending(502, "a", now) || w.ownsPending(-1, "a", now) {
		t.Fatal("an id belongs to the uid it was given to, and stays through another uid's requests")
	}
	if len(w.pending) != 1+maxSSHPendingPerUID || w.ownsPending(502, "b0", now) || !w.ownsPending(502, "b19", now) {
		t.Fatalf("%d entries; each uid keeps its newest %d", len(w.pending), maxSSHPendingPerUID)
	}
	// A poll doesn't extend an id's life, and it ends.
	w.notePending(501, "a", now.Add(4*time.Minute))
	if w.ownsPending(501, "a", now.Add(sshPendingLife)) {
		t.Fatal("an approval id outlived its time")
	}
}
