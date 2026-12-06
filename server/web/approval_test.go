// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"net/http"
	"testing"

	"github.com/team-mirae/subspace/server/webauthn/webauthntest"
)

// Round-8 #210: whoever held a session cookie in its first five minutes
// could add a key of their own, remove the user's other keys, or approve
// an enrollment of their own device, with no touch. Each now needs a key
// assertion made for that one act; the session, however fresh, is not
// enough, and an assertion made for one act does no other.
func TestSessionAloneApprovesNoKeyOrEnrollmentChange(t *testing.T) {
	h, c := newCoordHarness(t)
	k1, k2 := webauthntest.New("127.0.0.1", h.origin, false), webauthntest.New("127.0.0.1", h.origin, false)
	h.signUp(k1, "primary") // signed in just now
	id2 := h.addKey(k2, "backup")

	// Add a key with the registration only.
	attacker := webauthntest.New("127.0.0.1", h.origin, false)
	_, begin := h.post("/api/keys/begin", map[string]any{}, nil)
	pk := begin["publicKey"].(map[string]any)
	cd, ao := attacker.Create(unb64(pk["challenge"].(string)), unb64(pk["user"].(map[string]any)["id"].(string)))
	reg := map[string]any{"rawId": b64(attacker.CredentialID), "type": "public-key",
		"response": map[string]string{"clientDataJSON": b64(cd), "attestationObject": b64(ao)}}
	if r, out := h.post("/api/keys/finish", map[string]any{"ceremony": begin["ceremony"], "credential": reg}, nil); r.StatusCode == http.StatusOK {
		t.Fatalf("a key added on a fresh session alone: %v", out)
	}

	// Remove a key: without an assertion, and with one made for another key.
	if r, out := h.post("/api/keys/remove", map[string]string{"id": id2}, nil); r.StatusCode == http.StatusOK {
		t.Fatalf("a key removed on a fresh session alone: %v", out)
	}
	_, other := h.post("/api/keys/remove/begin", map[string]string{"id": "some-other-key"}, nil)
	in := h.approval(other)
	in["id"] = id2
	if r, out := h.post("/api/keys/remove", in, nil); r.StatusCode == http.StatusOK {
		t.Fatalf("an assertion made for removing another key removed this one: %v", out)
	}

	// Approve an enrollment: without an assertion, and with one made for
	// another request.
	mine := startEnrollment(t, c, "laptop", "127.0.0.1")
	theirs := startEnrollment(t, c, "box", "127.0.0.1")
	if r, out := h.post("/api/device/approve", map[string]string{"code": theirs.UserCode}, nil); r.StatusCode == http.StatusOK {
		t.Fatalf("an enrollment approved on a fresh session alone: %v", out)
	}
	_, forMine := h.post("/api/device/approve/begin", map[string]string{"code": mine.UserCode}, nil)
	in = h.approval(forMine)
	in["code"] = theirs.UserCode
	if r, out := h.post("/api/device/approve", in, nil); r.StatusCode == http.StatusOK {
		t.Fatalf("an assertion made for one enrollment approved another: %v", out)
	}
	if _, ok := c.LookupEnrollment(theirs.UserCode); !ok {
		t.Fatal("the refused request is gone")
	}
	// Each with its own assertion, as the pages do.
	if r, out := h.approveDevice(mine.UserCode); r.StatusCode != http.StatusOK || out["node"] != "laptop" {
		t.Fatalf("approve: %d %v", r.StatusCode, out)
	}
	if r, out := h.removeKey(id2); r.StatusCode != http.StatusOK {
		t.Fatalf("remove: %d %v", r.StatusCode, out)
	}
}
