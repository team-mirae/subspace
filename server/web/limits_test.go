// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/team-mirae/subspace/server/webauthn/webauthntest"
)

// Finding #16: the redirect for signed-in users never leaves the origin.
func TestNextRedirectStaysOnOrigin(t *testing.T) {
	h := newHarness(t)
	h.signUp(webauthntest.New("127.0.0.1", h.origin, false), "")
	for next, want := range map[string]string{
		"/%09/evil.com":        "/home",
		"%2F%09%2Fevil.com":    "/home",
		"%2F%5Cevil.com":       "/home",
		"%2Fdevice%3Fcode%3DX": "/device?code=X",
	} {
		resp, _ := h.get("/?next=" + next)
		if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || loc != want {
			t.Errorf("next=%s: %d to %q, want %q", next, resp.StatusCode, loc, want)
		}
	}
}

// Findings #21 and #42: ceremony starts without a session are limited per
// client address, and an address not seen lately starts with a few, not a
// full burst.
func TestBeginRateLimit(t *testing.T) {
	h := newHarness(t)
	codes := map[int]int{}
	for range 40 {
		resp, _ := h.post("/api/login/begin", map[string]string{"username": "admin"}, nil)
		codes[resp.StatusCode]++
	}
	// 6 at once for a new address (one more every 2 s, so a slow run may
	// see one or two more).
	if ok := codes[http.StatusOK]; ok < 6 || ok > 8 || ok+codes[http.StatusTooManyRequests] != 40 {
		t.Fatalf("login/begin statuses %v, want 6 ok then 429", codes)
	}
	if resp, _ := h.post("/api/register/begin", map[string]string{"token": "x"}, nil); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("register/begin shares the limit: %d", resp.StatusCode)
	}
}

// begin sends a sign-in begin as if from remoteAddr (the test server only
// ever sees 127.0.0.1).
func (h *harness) beginFrom(remoteAddr string) int {
	req := httptest.NewRequest("POST", "/api/login/begin", bytes.NewReader([]byte(`{"username":""}`)))
	req.RemoteAddr = remoteAddr
	req.Header.Set("Origin", h.origin)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.srv.Config.Handler.ServeHTTP(rec, req)
	return rec.Code
}

// Finding #42: the limit was per IPv4 address or IPv6 /64, and a /48 holds
// 65,536 /64s: a client that walked through them was never limited, and
// each of its begins took a place among the pending ceremonies.
func TestBeginLimitCoversTheNetworkAroundAnAddress(t *testing.T) {
	h := newHarness(t)
	count := func(addr func(i int) string, n int) (ok int) {
		for i := range n {
			if h.beginFrom(addr(i)) == http.StatusOK {
				ok++
			}
		}
		return ok
	}
	// A new /48 starts with 4 x 6 and earns two a second.
	if ok := count(func(i int) string { return fmt.Sprintf("[2001:db8:1:%x::1]:443", i) }, 3000); ok < 24 || ok > 30 {
		t.Fatalf("3000 /64s of one /48 started %d ceremonies, want 24", ok)
	}
	if ok := count(func(i int) string { return fmt.Sprintf("203.0.113.%d:443", i%256) }, 1000); ok < 24 || ok > 30 {
		t.Fatalf("the addresses of one IPv4 /24 started %d ceremonies, want 24", ok)
	}
	// Someone elsewhere is not affected.
	if code := h.beginFrom("198.51.100.9:443"); code != http.StatusOK {
		t.Fatalf("a client in another network: %d", code)
	}
}

// Finding #43: nothing limited what a session may change. A member
// renaming a key back and forth committed as fast as the disk allowed:
// each commit an fsync and an audit row (the journal keeps the newest
// 256 MiB: minutes of this), and until #104 a new map for every node.
func TestSessionChangesAreLimitedPerUser(t *testing.T) {
	h := newHarness(t)
	k := webauthntest.New("127.0.0.1", h.origin, false)
	h.signUp(k, "primary")
	_, body := h.get("/home")
	id := keyIDs(body)[0]
	bob := h.another("bob", webauthntest.New("127.0.0.1", h.origin, false))
	_, body = bob.get("/home")
	bobKey := keyIDs(body)[0]

	watch, _ := h.a.Store.Watch()
	seq := h.a.Store.Seq()
	codes := map[int]int{}
	for i := range 50 {
		resp, _ := h.post("/api/keys/rename", map[string]string{"id": id, "nickname": []string{"a", "b"}[i%2]}, nil)
		codes[resp.StatusCode]++
	}
	if codes[http.StatusOK] != 30 || codes[http.StatusTooManyRequests] != 20 {
		t.Fatalf("50 renames: %v, want 30 ok then 429", codes)
	}
	if got := h.a.Store.Seq() - seq; got != 30 {
		t.Fatalf("%d commits for 50 rename requests, want 30", got)
	}
	// Every other change of this user is refused too, whatever it is.
	for path, in := range map[string]any{
		"/api/keys/reorder": map[string]any{"ids": []string{id}},
		"/api/keys/remove":  map[string]string{"id": id},
		"/api/keys/finish":  map[string]any{"ceremony": "x"},
	} {
		if resp, _ := h.post(path, in, nil); resp.StatusCode != http.StatusTooManyRequests {
			t.Errorf("%s after the limit: %d, want 429", path, resp.StatusCode)
		}
	}
	// Reading the account, signing out, and other users are not.
	if resp, _ := h.get("/home"); resp.StatusCode != http.StatusOK {
		t.Fatalf("account page after the limit: %d", resp.StatusCode)
	}
	if resp, out := bob.post("/api/keys/rename", map[string]string{"id": bobKey, "nickname": "mine"}, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("another user's rename: %d %v", resp.StatusCode, out)
	}
	// None of it concerned a network map.
	if w, _ := h.a.Store.Watch(); w != watch {
		t.Fatal("renaming keys woke the map long-polls")
	}
	if resp, _ := h.post("/api/logout", map[string]any{}, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("sign out after the limit: %d", resp.StatusCode)
	}
	if resp, _ := h.get("/home"); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("still signed in after signing out")
	}
}
