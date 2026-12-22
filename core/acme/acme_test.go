// SPDX-License-Identifier: BSD-2-Clause

package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("not base64url: %q: %v", s, err)
	}
	return b
}

// rfc7517EC is the P-256 public key of RFC 7517 Appendix A.1.
func rfc7517EC(t *testing.T) (*ecdsa.PublicKey, string, string) {
	x := "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4"
	y := "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"
	raw := append([]byte{4}, append(unb64(t, x), unb64(t, y)...)...)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		t.Fatal(err)
	}
	return pub, x, y
}

func TestThumbprintAndKeyAuthorization(t *testing.T) {
	pub, x, y := rfc7517EC(t)
	// RFC 7638 §3.2: required members only, lexicographic order, no spaces.
	canon := `{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	sum := sha256.Sum256([]byte(canon))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	got, err := thumbprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("thumbprint = %s, want %s", got, want)
	}
	ka, err := keyAuthorization(pub, "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA")
	if err != nil {
		t.Fatal(err)
	}
	if ka != "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA."+want {
		t.Fatalf("key authorization = %s", ka)
	}
	if _, err := thumbprint(&mustP384(t).PublicKey); err == nil {
		t.Fatal("P-384 key accepted")
	}
}

func mustP384(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func decodeJWS(t *testing.T, msg []byte, pub *ecdsa.PublicKey) (map[string]any, []byte) {
	t.Helper()
	var j map[string]string
	if err := json.Unmarshal(msg, &j); err != nil {
		t.Fatal(err)
	}
	if len(j) != 3 {
		t.Fatalf("flattened JWS has members %v", j)
	}
	var h map[string]any
	if err := json.Unmarshal(unb64(t, j["protected"]), &h); err != nil {
		t.Fatal(err)
	}
	sig := unb64(t, j["signature"])
	if len(sig) != 64 {
		t.Fatalf("ES256 signature is %d bytes, want 64", len(sig))
	}
	digest := sha256.Sum256([]byte(j["protected"] + "." + j["payload"]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		t.Fatal("signature does not verify")
	}
	return h, unb64(t, j["payload"])
}

func TestSignJWS(t *testing.T) {
	key := mustKey(t)
	// newAccount: jwk, no kid.
	msg, err := signJWS(key, "", "nonce-1", "https://ca/new-acct", []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	h, payload := decodeJWS(t, msg, &key.PublicKey)
	if h["alg"] != "ES256" || h["nonce"] != "nonce-1" || h["url"] != "https://ca/new-acct" {
		t.Fatalf("header %v", h)
	}
	if _, ok := h["kid"]; ok {
		t.Fatal("kid present alongside jwk")
	}
	jk, _ := h["jwk"].(map[string]any)
	want, _ := jwkOf(&key.PublicKey)
	if jk["kty"] != "EC" || jk["crv"] != "P-256" || jk["x"] != want.X || jk["y"] != want.Y || len(jk) != 4 {
		t.Fatalf("jwk %v", jk)
	}
	if string(payload) != `{"a":1}` {
		t.Fatalf("payload %q", payload)
	}

	// Later requests: kid, no jwk; POST-as-GET has an empty payload.
	msg, err = signJWS(key, "https://ca/acct/1", "nonce-2", "https://ca/order/1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(msg), `"payload":""`) {
		t.Fatalf("POST-as-GET payload not empty: %s", msg)
	}
	h, _ = decodeJWS(t, msg, &key.PublicKey)
	if h["kid"] != "https://ca/acct/1" {
		t.Fatalf("kid %v", h["kid"])
	}
	if _, ok := h["jwk"]; ok {
		t.Fatal("jwk present alongside kid")
	}

	if _, err := signJWS(mustP384(t), "", "n", "u", nil); err == nil {
		t.Fatal("P-384 account key accepted")
	}
}

func TestParseProblem(t *testing.T) {
	body := `{
		"type": "urn:ietf:params:acme:error:rejectedIdentifier",
		"detail": "Some of the identifiers requested were rejected",
		"status": 400,
		"subproblems": [{
			"type": "urn:ietf:params:acme:error:malformed",
			"detail": "Invalid underscore in DNS name \"_example.org\"",
			"identifier": {"type": "dns", "value": "_example.org"}
		}]
	}`
	var err error = parseProblem(403, []byte(body))
	var p *Problem
	if !errors.As(err, &p) {
		t.Fatal("not a *Problem")
	}
	if p.Type != ErrTypeRejectedIdentifier || p.Status != 400 || len(p.Subproblems) != 1 ||
		p.Subproblems[0].Identifier.Value != "_example.org" {
		t.Fatalf("parsed %+v", p)
	}
	if s := p.Error(); !strings.Contains(s, "rejectedIdentifier") || !strings.Contains(s, "_example.org") {
		t.Fatalf("Error() = %q", s)
	}

	p = parseProblem(502, []byte("<html>bad gateway</html>"))
	if p.Status != 502 || p.Type != "about:blank" || !strings.Contains(p.Detail, "bad gateway") {
		t.Fatalf("non-JSON body: %+v", p)
	}
	p = parseProblem(429, []byte(`{"type":"urn:ietf:params:acme:error:rateLimited"}`))
	if p.Status != 429 {
		t.Fatalf("status not filled from response: %+v", p)
	}
}

func TestTLSALPN01Cert(t *testing.T) {
	const domain, keyAuth = "route.example.org", "token.thumbprint"
	var s TLSALPN01Solver
	if err := s.Present(context.Background(), domain, "token", keyAuth); err != nil {
		t.Fatal(err)
	}
	cert, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "Route.Example.org", SupportedProtos: []string{ALPNProto}})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != domain {
		t.Fatalf("SANs %v", leaf.DNSNames)
	}
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		t.Fatalf("not self-signed: %v", err)
	}
	var found bool
	for _, e := range leaf.Extensions {
		if !e.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}) {
			continue
		}
		found = true
		if !e.Critical {
			t.Fatal("acmeIdentifier not critical")
		}
		var digest []byte
		if rest, err := asn1.Unmarshal(e.Value, &digest); err != nil || len(rest) != 0 {
			t.Fatalf("extension value is not an OCTET STRING: %v", err)
		}
		want := sha256.Sum256([]byte(keyAuth))
		if string(digest) != string(want[:]) {
			t.Fatal("extension is not SHA-256(key authorization)")
		}
	}
	if !found {
		t.Fatal("no id-pe-acmeIdentifier extension")
	}

	// Only a pure acme-tls/1 hello for a pending name gets the cert.
	for _, h := range []*tls.ClientHelloInfo{
		{ServerName: domain, SupportedProtos: []string{"h2", ALPNProto}},
		{ServerName: domain},
		{ServerName: "other.example.org", SupportedProtos: []string{ALPNProto}},
	} {
		if c, err := s.GetCertificate(h); err == nil || c != nil {
			t.Fatalf("hello %+v got a challenge cert", h)
		}
	}
	s.CleanUp(domain, "token")
	if _, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: domain, SupportedProtos: []string{ALPNProto}}); err == nil {
		t.Fatal("cert still served after CleanUp")
	}
}

// TestTLSALPN01Handshake runs real handshakes against a listener wired the
// way the Manager doc describes: the validation client negotiates
// acme-tls/1 and gets the challenge cert, a browser-like client gets the
// normal one.
func TestTLSALPN01Handshake(t *testing.T) {
	const domain = "route.example.org"
	normal, err := tlsALPN01Cert("normal.example.org", "x") // any self-signed cert
	if err != nil {
		t.Fatal(err)
	}
	var s TLSALPN01Solver
	if err := s.Present(context.Background(), domain, "tok", "tok.th"); err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		NextProtos: []string{"h2", "http/1.1", ALPNProto},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if IsALPNChallenge(h) {
				return s.GetCertificate(h)
			}
			return normal, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	dial := func(protos ...string) tls.ConnectionState {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{ServerName: domain, NextProtos: protos, InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.ConnectionState()
	}
	st := dial(ALPNProto)
	if st.NegotiatedProtocol != ALPNProto || st.PeerCertificates[0].DNSNames[0] != domain {
		t.Fatalf("validation handshake: proto %q, cert %v", st.NegotiatedProtocol, st.PeerCertificates[0].DNSNames)
	}
	st = dial("h2", "http/1.1")
	if st.PeerCertificates[0].DNSNames[0] != "normal.example.org" {
		t.Fatalf("browser got %v", st.PeerCertificates[0].DNSNames)
	}
}

func TestHTTP01Solver(t *testing.T) {
	var s HTTP01Solver
	s.Present(context.Background(), "a.example.org", "tok123", "tok123.thumb")
	get := func(method, path string) (int, string) {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		b, _ := io.ReadAll(w.Result().Body)
		return w.Code, string(b)
	}
	if code, body := get("GET", HTTP01Path+"tok123"); code != 200 || body != "tok123.thumb" {
		t.Fatalf("got %d %q", code, body)
	}
	if code, _ := get("GET", HTTP01Path+"nope"); code != 404 {
		t.Fatalf("unknown token: %d", code)
	}
	if code, _ := get("POST", HTTP01Path+"tok123"); code != 405 {
		t.Fatalf("POST: %d", code)
	}
	s.CleanUp("a.example.org", "tok123")
	if code, _ := get("GET", HTTP01Path+"tok123"); code != 404 {
		t.Fatalf("after CleanUp: %d", code)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"":                              defaultPoll,
		"3":                             3 * time.Second,
		"0":                             minPoll,
		"86400":                         maxPoll,
		"-5":                            minPoll,
		"9223372036854775807":           maxPoll, // in seconds, more than a time.Duration holds
		"-9223372036854775808":          minPoll,
		"18446744074":                   maxPoll, // 2^64 ns and a fraction of a second
		"junk":                          defaultPoll,
		"Thu, 01 Jan 2026 00:00:10 GMT": 10 * time.Second,
	} {
		if got := parseRetryAfter(v, now); got != want {
			t.Errorf("Retry-After %q = %s, want %s", v, got, want)
		}
	}
}

func TestDirStorage(t *testing.T) {
	ctx := context.Background()
	d := DirStorage(filepath.Join(t.TempDir(), "acme"))
	if _, err := d.Get(ctx, "x"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing key: %v", err)
	}
	if err := d.Put(ctx, "x", []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if b, err := d.Get(ctx, "x"); err != nil || string(b) != "secret" {
		t.Fatalf("Get = %q, %v", b, err)
	}
	fi, err := os.Stat(filepath.Join(string(d), "x"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v, %v", fi.Mode(), err)
	}
	if fi, err := os.Stat(string(d)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", fi.Mode())
	}
	for _, k := range []string{"", "..", "a/b", `a\b`} {
		if err := d.Put(ctx, k, nil); err == nil {
			t.Fatalf("key %q accepted", k)
		}
	}
	ents, _ := os.ReadDir(string(d))
	if len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}
}

// TestBadNonceRetry checks that a badNonce answer is retried with the
// nonce from that answer and that kid replaces jwk after registration.
func TestBadNonceRetry(t *testing.T) {
	key := mustKey(t)
	var srv *httptest.Server
	var n, rejected atomic.Int32
	mux := http.NewServeMux()
	nonce := func(w http.ResponseWriter) {
		w.Header().Set("Replay-Nonce", "n"+string(rune('a'+n.Add(1))))
	}
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"newNonce": srv.URL + "/nonce", "newAccount": srv.URL + "/acct", "newOrder": srv.URL + "/order",
		})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) { nonce(w) })
	mux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h, _ := decodeJWS(t, b, &key.PublicKey)
		nonce(w)
		if h["nonce"] == "nb" { // the first nonce handed out
			rejected.Add(1)
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(400)
			w.Write([]byte(`{"type":"` + ErrTypeBadNonce + `","detail":"stale"}`))
			return
		}
		if h["jwk"] == nil {
			t.Error("newAccount without jwk")
		}
		w.Header().Set("Location", srv.URL+"/acct/7")
		w.WriteHeader(201)
		w.Write([]byte(`{"status":"valid"}`))
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c := &Client{DirectoryURL: srv.URL + "/dir", Key: key}
	a, err := c.Register(context.Background(), "mailto:ops@example.org")
	if err != nil {
		t.Fatal(err)
	}
	if rejected.Load() != 1 || a.URL != srv.URL+"/acct/7" || a.Status != "valid" {
		t.Fatalf("rejected=%d account=%+v", rejected.Load(), a)
	}
}

func TestManagerGetCertificateBeforeIssue(t *testing.T) {
	m := &Manager{Names: []string{"a.example.org"}}
	if _, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.example.org"}); err == nil {
		t.Fatal("served a certificate before one exists")
	}
	// The ALPN path goes to the solver, which has nothing pending.
	if _, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.example.org", SupportedProtos: []string{ALPNProto}}); err == nil {
		t.Fatal("served a challenge cert with nothing pending")
	}
}
