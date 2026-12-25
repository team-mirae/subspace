// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
)

// Finding #72: headers that make an upstream framework run another method,
// route another path or believe another client address don't pass.
func TestImpersonatingHeadersStripped(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/api"}, Methods: []string{"GET", "POST"}})
	sent := map[string]string{
		"X-HTTP-Method-Override": "DELETE", "X-HTTP-Method": "DELETE", "X-Method-Override": "DELETE",
		"X-Original-URL": "/admin", "X-Rewrite-URL": "/admin",
		"X-Client-IP": "6.6.6.6", "Client-IP": "6.6.6.6", "True-Client-IP": "6.6.6.6", "CF-Connecting-IP": "6.6.6.6",
		"X-Cluster-Client-IP": "6.6.6.6", "Fastly-Client-IP": "6.6.6.6", "X-Originating-IP": "6.6.6.6",
		"X-Forwarded": "for=6.6.6.6", "Forwarded-For": "6.6.6.6", "x-http-method-override": "DELETE",
		"X-Request-Id": "keep-me", "Accept-Language": "ko",
	}
	e := decodeEcho(t, w.do("POST", "app.midway.test", "/api/items/7", sent, "{}"))
	for k, v := range e.Headers {
		if j := strings.Join(v, ","); strings.Contains(j, "DELETE") || strings.Contains(j, "/admin") || strings.Contains(j, "6.6.6.6") {
			t.Errorf("%s: %v reached the upstream", k, v)
		}
	}
	if strings.Join(e.Headers["X-Request-Id"], "") != "keep-me" || strings.Join(e.Headers["Accept-Language"], "") != "ko" {
		t.Errorf("ordinary headers were dropped: %v", e.Headers)
	}
	if strings.Join(e.Headers["Midway-Client-Ip"], "") != "203.0.113.7" {
		t.Errorf("the gate's own client address is missing: %v", e.Headers)
	}
}

// Nor do the names by which other proxies hand on the client's address, the
// host, the method, the path or the user.
func TestOtherProxiesHeadersStripped(t *testing.T) {
	sent := map[string]string{
		"Accept": "application/json", "Authorization": "Bearer t", "Origin": "https://app.midway.test", "X-Request-Id": "1",
		"X-Requested-With": "XMLHttpRequest", "X-Api-Key": "k", "X-Hub-Signature-256": "sha256=0", "Mcp-Session-Id": "s",
		"X-Hostname": "h", "X-Original-Filename": "f", "Tailscale": "t",
	}
	kept := len(sent)
	stripped := []string{
		"X-Original-Forwarded-For", "X-Azure-ClientIP", "Fly-Client-IP", "CF-Connecting-IPv6", "Proxy-Client-IP", "WL-Proxy-Client-IP",
		"X-Host", "X-Original-Host", "X-Original-Method", "X-Original-URI",
		"Tailscale-User-Login", "Tailscale-User-Name", "Tailscale-User-Profile-Pic", "X-Vouch-User", "X-SSO-User",
	}
	for i, k := range stripped {
		if i%2 == 0 {
			k = strings.ToLower(k)
		}
		sent[k] = "from-the-client"
	}
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	e := decodeEcho(t, w.do("GET", "app.midway.test", "/x", sent, ""))
	seen := 0
	for k, v := range e.Headers {
		if strings.Contains(strings.Join(v, ","), "from-the-client") {
			t.Errorf("%s reached the upstream", k)
		}
		if sent[k] != "" {
			seen++
		}
	}
	if seen != kept {
		t.Errorf("%d of the %d other headers reached the upstream: %v", seen, kept, e.Headers)
	}
}

// Nor do names that only read like those, with other characters where they
// have "-": applications that get their headers as variables take the one for
// the other. A name that is odd and nothing more passes, but for "_".
func TestNamesThatReadLikeTheGatesStripped(t *testing.T) {
	sent := map[string]string{"X.Mine": "kept", "X-Mine.Part": "kept", "X!Mine": "kept", "Midway": "kept", "X-Request-Id": "kept", "X_Mine": "dropped"}
	kept := 5
	const others = "!#$%&'*+.^_`|~" // what a name may hold besides letters, digits and "-" (RFC 9110, 5.6.2)
	for _, c := range others {
		for _, k := range []string{"Midway-User", "MIDWAY-CLIENT-IP", "X-Forwarded-For", "x-real-ip", "Remote-User", "X-Original-Url", "Cf-Access-Jwt-Assertion"} {
			sent[strings.ReplaceAll(k, "-", string(c))] = "dropped"
			sent[strings.Replace(k, "-", string(c), 1)] = "dropped"
		}
	}
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	e := decodeEcho(t, w.do("GET", "app.midway.test", "/", sent, ""))
	for k, v := range e.Headers {
		switch strings.Join(v, "") {
		case "dropped":
			t.Errorf("%s reached the upstream", k)
		case "kept":
			kept--
		}
	}
	if kept != 0 {
		t.Errorf("%d headers that read like nothing of the gate's were dropped: %v", kept, e.Headers)
	}
	if strings.Join(e.Headers["Midway-Client-Ip"], "") != "203.0.113.7" || strings.Join(e.Headers["X-Forwarded-For"], "") != "203.0.113.7" {
		t.Errorf("the gate's own headers are missing: %v", e.Headers)
	}
}

// Finding #72: decoded paths that aren't valid UTF-8, or hold characters
// some upstream turns into '.', '/' or '\', are refused; other non-ASCII
// paths pass unchanged.
func TestPathEncodingTricks(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "p.midway.test", Access: "public", Paths: []string{"/public"}, Rate: "1000/s", Jail: "1000/1m"})
	srv := httptest.NewServer(w.g)
	t.Cleanup(srv.Close)
	send := func(target string) string {
		return rawSend(t, srv, "GET "+target+" HTTP/1.1\r\nHost: p.midway.test\r\nConnection: close\r\n\r\n")
	}
	for name, p := range map[string]string{
		"overlong slash":            "/public/..%C0%AFadmin",
		"overlong dot":              "/public/%C0%AE%C0%AE/admin",
		"lone continuation byte":    "/public/a%80b",
		"byte 0xff":                 "/public/%FF",
		"truncated sequence":        "/public/%E3%81",
		"surrogate":                 "/public/%ED%A0%80",
		"fullwidth dots":            "/public/%EF%BC%8E%EF%BC%8E/admin",
		"fullwidth slash":           "/public/..%EF%BC%8Fadmin",
		"fullwidth backslash":       "/public/..%EF%BC%BCadmin",
		"division slash":            "/public/..%E2%88%95admin",
		"fraction slash":            "/public/..%E2%81%84admin",
		"big solidus":               "/public/..%E2%A7%B8admin",
		"set minus":                 "/public/..%E2%88%96admin",
		"small reverse solidus":     "/public/..%EF%B9%A8admin",
		"two dot leader":            "/public/%E2%80%A5/admin",
		"one dot leaders":           "/public/%E2%80%A4%E2%80%A4/admin",
		"small full stops":          "/public/%EF%B9%92%EF%B9%92/admin",
		"fullwidth percent":         "/public/%EF%BC%852e",
		"fullwidth semicolon":       "/public/x%EF%BC%9Bjsessionid=1",
		"next line (C1)":            "/public/a%C2%85b",
		"line separator":            "/public/a%E2%80%A8b",
		"raw bytes, not escaped":    "/public/\xc0\xaf",
		"raw fullwidth, unescaped":  "/public/．．/admin",
		"delete":                    "/public/a%7Fb",
		"application program (C1)":  "/public/a%C2%9Fb",
		"paragraph separator":       "/public/a%E2%80%A9b",
		"reverse solidus operator":  "/public/..%E2%A7%B5admin",
		"big reverse solidus":       "/public/..%E2%A7%B9admin",
		"vertical two dot leader":   "/public/%EF%B8%B0/admin",
		"small percent, small semi": "/public/%EF%B9%AA%EF%B9%94",
	} {
		if got := send(p); !strings.HasPrefix(got, "HTTP/1.1 400") {
			t.Errorf("%s (%q): %.60q", name, p, got)
		}
	}
	for name, p := range map[string]string{
		"Korean":     "/public/%ED%8C%8C%EC%9D%BC/%EB%AC%B8%EC%84%9C.pdf",
		"accent":     "/public/caf%C3%A9",
		"ellipsis":   "/public/wait%E2%80%A6",
		"CJK period": "/public/%E3%81%AF%E3%81%84%E3%80%82",
		"emoji":      "/public/%F0%9F%8C%8A",
		"space":      "/public/a%20b",
		"no-break":   "/public/a%C2%A0b",
	} {
		if got := send(p); !strings.HasPrefix(got, "HTTP/1.1 200") {
			t.Errorf("%s (%q) refused: %.60q", name, p, got)
		}
	}
	if e := decodeEcho(t, w.do("GET", "p.midway.test", "/public/%ED%8C%8C%EC%9D%BC", nil, "")); e.Path != "/public/파일" {
		t.Errorf("forwarded path %q", e.Path)
	}
	for raw, want := range map[string]bool{
		"/a/%EF%BC%8E%EF%BC%8E/b": false, "/a%C0%AFb": false, "/%ED%8C%8C": true, "/a%E2%80%A6": true, "/a%EF%BC%8Fb": false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		if got := canonicalPath(u); got != want {
			t.Errorf("canonicalPath(%q) = %v", raw, got)
		}
	}
}
