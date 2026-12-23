// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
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

// watched is a request body that notes whether it was read.
type watched struct {
	io.Reader
	read bool
}

func (b *watched) Read(p []byte) (int, error) {
	b.read = true
	return b.Reader.Read(p)
}

// A request is counted against its caller's limit, and one that needs a
// session is asked for it, before its body is read.
func TestRefusedRequestsAreNotRead(t *testing.T) {
	h := newHarness(t)
	h.signUp(webauthntest.New("127.0.0.1", h.origin, false), "")
	origin, _ := url.Parse(h.origin)
	cookies := h.client.Jar.Cookies(origin)
	send := func(path, from, body string, session bool) (code int, answer string, read bool) {
		t.Helper()
		b := &watched{Reader: strings.NewReader(body)}
		req := httptest.NewRequest("POST", path, b)
		req.RemoteAddr = from
		req.Header.Set("Origin", h.origin)
		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			if session {
				req.AddCookie(c)
			}
		}
		rec := httptest.NewRecorder()
		h.srv.Config.Handler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String(), b.read
	}

	// refused sends a broken request until the limit refuses it.
	refused := func(path, from string, session bool) {
		t.Helper()
		for range 1000 {
			if code, _, read := send(path, from, "{", session); code == http.StatusTooManyRequests {
				if read {
					t.Errorf("%s over the limit: the body was read", path)
				}
				return
			}
		}
		t.Errorf("%s: no limit", path)
	}

	// The two that anyone may call, by address.
	const from = "203.0.113.7:4000"
	for _, path := range []string{"/api/login/begin", "/api/register/begin"} {
		refused(path, from, false)
		if code, _, read := send(path, "198.51.100.7:4000", "{", false); code != http.StatusBadRequest || !read {
			t.Errorf("%s within the limit, with a broken body: %d, body read: %v", path, code, read)
		}
	}
	// The others need a session, and count its user.
	for _, path := range []string{"/api/keys/begin", "/api/keys/finish", "/api/keys/rename", "/api/keys/reorder", "/api/keys/remove/begin", "/api/keys/remove"} {
		if code, _, read := send(path, from, "{}", false); code != http.StatusUnauthorized || read {
			t.Errorf("%s without a session: %d, body read: %v", path, code, read)
		}
		if code, out, _ := send(path, from, strings.Repeat(" ", 64<<10+1), true); code != http.StatusRequestEntityTooLarge || !strings.Contains(out, "request too large") {
			t.Errorf("%s with a session and too long a body: %d %s", path, code, out)
		}
	}
	refused("/api/keys/rename", from, true)
	refused("/api/keys/remove/begin", from, true)
	// Signing out takes no limit, and what it is sent has to be a request
	// like any other.
	if code, _, _ := send("/api/logout", from, strings.Repeat(" ", 64<<10+1), true); code != http.StatusRequestEntityTooLarge {
		t.Errorf("logout with too long a body: %d", code)
	}
	if code, _, _ := send("/api/logout", from, "", true); code != http.StatusOK {
		t.Errorf("logout: %d", code)
	}
}

// Refused calls are logged, up to a number for each address, and the log says
// how many it left out.
func TestRefusedCallsFillNoLog(t *testing.T) {
	h := newHarness(t)
	send := func(from string) {
		req := httptest.NewRequest("POST", "/api/login/finish", strings.NewReader("{"))
		req.RemoteAddr = from
		req.Header.Set("Origin", h.origin)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.srv.Config.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("a broken request: %d", rec.Code)
		}
	}
	lines := func() int { return strings.Count(h.logs.String(), "msg=api ") }
	start := time.Now()
	for range 1000 {
		send("203.0.113.7:4000")
	}
	n := lines()
	if most := 31 + int(time.Since(start)/(10*time.Second)); n < 30 || n > most {
		t.Fatalf("1000 refused calls of one address: %d lines, want 30 to %d", n, most)
	}
	if strings.Contains(h.logs.String(), "unlogged=") && n == 30 {
		t.Fatal("lines were left out before the limit")
	}
	send("198.51.100.7:4000")
	if out := h.logs.String(); lines() != n+1 || !strings.Contains(out, "path=/api/login/finish status=400") || !strings.Contains(out, "unlogged=") {
		t.Fatalf("another address's call, after %d lines: %d, or it doesn't say how many were left out", n, lines())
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
