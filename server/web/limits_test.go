// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"net/http"
	"testing"

	"github.com/team-mirae/subspace/server/auth"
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

// Findings #21 and #42: ceremony starts are limited per client address,
// and so are the ceremonies one address may have pending.
func TestBeginRateLimit(t *testing.T) {
	h := newHarness(t)
	codes := map[int]int{}
	for range 40 {
		resp, _ := h.post("/api/login/begin", map[string]string{"username": "admin"}, nil)
		codes[resp.StatusCode]++
	}
	if codes[http.StatusOK] != auth.MaxPendingPerHost || codes[http.StatusTooManyRequests] != 40-auth.MaxPendingPerHost {
		t.Fatalf("login/begin statuses %v, want %d ok (the pending ceremonies of one address) then 429", codes, auth.MaxPendingPerHost)
	}
	if resp, _ := h.post("/api/register/begin", map[string]string{"token": "x"}, nil); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("register/begin shares the limit: %d", resp.StatusCode)
	}
}
