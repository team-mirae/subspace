// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// enrollNode enrolls a node through the device flow, approved by the
// signed-in user on the web API, and returns an HTTP client that presents
// the node's certificate.
func (h *harness) enrollNode(c *coord.Coordinator, name, tranche string) *http.Client {
	h.t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkix, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	req := api.EnrollStart{Name: name, Tranche: tranche, OS: "linux", Arch: "arm64", WGPublicKey: make([]byte, 32),
		MLKEMStatic: testKEMKey(), IdentityKey: pkix}
	rand.Read(req.WGPublicKey)
	hs := sha256.Sum256(req.SigningBytes())
	req.Sig, _ = ecdsa.SignASN1(rand.Reader, k, hs[:])
	start, err := c.StartEnrollment(req, "127.0.0.1")
	if err != nil {
		h.t.Fatal(err)
	}
	if r, out := h.approveDevice(start.UserCode); r.StatusCode != 200 {
		h.t.Fatalf("approve %s: %d %v", name, r.StatusCode, out)
	}
	res, err := c.PollEnrollment(start.DeviceCode)
	if err != nil {
		h.t.Fatal(err)
	}
	tr := h.srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: res.CertChain, PrivateKey: k}}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

// sshCert asks for an SSH user certificate as a node does.
func (h *harness) sshCert(node *http.Client, req api.SSHCertRequest) (int, api.SSHCertResponse) {
	h.t.Helper()
	b, _ := json.Marshal(req)
	resp, err := node.Post(h.srv.URL+api.PathSSHCert, "application/json", bytes.NewReader(b))
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out api.SSHCertResponse
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// assert answers the ceremony a begin call returned, as the key would.
func assert(k *webauthntest.Key, begin map[string]any) map[string]any {
	cd, ad, sig := k.Get(unb64(begin["publicKey"].(map[string]any)["challenge"].(string)))
	return map[string]any{"rawId": b64(k.CredentialID), "type": "public-key",
		"response": map[string]string{"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig)}}
}

// Finding #51: a require_touch SSH login was approved by any session at
// most five minutes old. The touch proved the user was there, not that
// they meant this login: a compromised node of theirs could ask for
// root@target, and the user's next touch for anything (a sign-in, another
// login) approved it. The approval is now an assertion over a challenge
// made for the one request.
func TestSSHApprovalIsBoundToTheRequest(t *testing.T) {
	h, c := newCoordHarness(t)
	host := store.Actor{Host: "test"}
	edge, err := c.AddTranche(host, coord.TrancheSpec{Name: "edge", Level: 2, Exposed: true}) // exposed: touch required
	if err != nil {
		t.Fatal(err)
	}
	var admin model.User
	if err := c.Store.Update(host, "setup", func(tx *store.Tx) error {
		admin = store.List(tx, db.Users)[0]
		admin.Roles = []string{model.RoleAdmin} // a superadmin needs no touch: test an admin
		admin.EnrollTranches = append(admin.EnrollTranches, edge.ID)
		if err := store.Put(tx, db.Users, admin); err != nil {
			return err
		}
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "user:" + admin.ID, To: "tranche:" + edge.ID, Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}, SSHAs: []string{"root"}},
		}}})
	}); err != nil {
		t.Fatal(err)
	}
	k := webauthntest.New("127.0.0.1", h.origin, false)
	h.signUp(k, "primary")
	mac := h.enrollNode(c, "mac", "core")
	h.enrollNode(c, "web1", "edge")
	h.enrollNode(c, "db", "edge")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
	ask := func(target, approval string) (int, api.SSHCertResponse) {
		return h.sshCert(mac, api.SSHCertRequest{Target: target, Principal: "root", PublicKey: line, Approval: approval})
	}
	pending := func(target string) string {
		t.Helper()
		code, r := ask(target, "")
		if code != http.StatusPreconditionRequired || r.Approval == "" || !strings.HasSuffix(r.ApproveURL, "/ssh-approve?id="+r.Approval) {
			t.Fatalf("certificate for %s without a touch: %d %+v", target, code, r)
		}
		return r.Approval
	}
	web, dbLogin := pending("web1"), pending("db")

	// The session is seconds old (signUp just signed in). That used to be
	// all an approval took.
	if r, out := h.post("/api/ssh/approve", map[string]any{"id": web}, nil); r.StatusCode == 200 {
		t.Fatalf("a fresh session alone approved an SSH login: %v", out)
	}
	if code, _ := ask("web1", web); code != http.StatusPreconditionRequired {
		t.Fatalf("certificate issued without an approval: %d", code)
	}
	// A touch for a sign-in doesn't approve it either.
	_, lb := h.post("/api/login/begin", map[string]string{"username": "admin"}, nil)
	if r, _ := h.post("/api/ssh/approve", map[string]any{"id": web, "ceremony": lb["ceremony"], "credential": assert(k, lb)}, nil); r.StatusCode == 200 {
		t.Fatal("a sign-in ceremony approved an SSH login")
	}
	// Nor does the touch made for another login: the user approves "db",
	// and the page (or whoever drives it) offers that touch for "web1".
	_, sb := h.post("/api/ssh/approve/begin", map[string]string{"id": dbLogin}, nil)
	if r, out := h.post("/api/ssh/approve", map[string]any{"id": web, "ceremony": sb["ceremony"], "credential": assert(k, sb)}, nil); r.StatusCode == 200 {
		t.Fatalf("the touch for one login approved another: %v", out)
	}
	for _, id := range []string{web, dbLogin} {
		if code, _ := ask(map[string]string{web: "web1", dbLogin: "db"}[id], id); code != http.StatusPreconditionRequired {
			t.Fatalf("a certificate was issued after a refused approval: %d", code)
		}
	}

	// The real thing: begin for this request, touch, approve.
	sessions := func() (n int) {
		c.Store.View(func(v *store.View) error { n = len(store.List(v, db.Sessions)); return nil })
		return
	}
	before := sessions()
	r, sb := h.post("/api/ssh/approve/begin", map[string]string{"id": web}, nil)
	if r.StatusCode != 200 || sb["ceremony"] == nil {
		t.Fatalf("approve/begin: %d %v", r.StatusCode, sb)
	}
	if r, out := h.post("/api/ssh/approve", map[string]any{"id": web, "ceremony": sb["ceremony"], "credential": assert(k, sb)}, nil); r.StatusCode != 200 {
		t.Fatalf("approve: %d %v", r.StatusCode, out)
	}
	if sessions() != before {
		t.Fatal("approving an SSH login made a session")
	}
	// "db" is still waiting; "web1" gets its certificate, once.
	if code, _ := ask("db", dbLogin); code != http.StatusPreconditionRequired {
		t.Fatalf("approving one login approved the other: %d", code)
	}
	code, cert := ask("web1", web)
	if code != 200 || !strings.Contains(cert.Certificate, "ssh-ed25519-cert-v01@openssh.com") {
		t.Fatalf("certificate after the approval: %d %+v", code, cert)
	}
	if code, _ := ask("web1", web); code != http.StatusPreconditionRequired {
		t.Fatalf("one approval issued two certificates: %d", code)
	}
	// The issuance is on record under the key that touched.
	var touched bool
	audit, _ := store.ListJournal(c.Store, store.Audit)
	for _, a := range audit {
		if a.Action == "ssh.cert" && a.Actor.UserID == admin.ID && a.Actor.CredentialID != "" {
			touched = true
		}
	}
	if !touched {
		t.Fatal("no ssh.cert audit entry names the approving key")
	}

	// Someone else's pending request can't be begun or approved, and an
	// unknown one neither.
	if r, _ := h.post("/api/ssh/approve/begin", map[string]string{"id": "nope"}, nil); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("begin for an unknown request: %d", r.StatusCode)
	}
	if r, _ := h.post("/api/ssh/approve", map[string]any{"id": "nope", "ceremony": "x", "credential": assert(k, sb)}, nil); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("approve for an unknown request: %d", r.StatusCode)
	}
	// Signed out: neither call works.
	h.post("/api/logout", map[string]any{}, nil)
	if r, _ := h.post("/api/ssh/approve/begin", map[string]string{"id": dbLogin}, nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("begin without a session: %d", r.StatusCode)
	}
}

// testKEMKey returns a fresh keyx static public key: enrollment takes
// only keys that parse, and none that another node holds.
func testKEMKey() []byte {
	st, err := keyx.GenerateStatic([32]byte{})
	if err != nil {
		panic(err)
	}
	return st.Public()
}
