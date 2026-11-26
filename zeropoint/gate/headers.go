// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"net/http"
	"strings"
)

// impersonating are request headers an upstream might read as the word of
// a proxy in front of it: who the client is, or what the request "really"
// is. zeropoint is that proxy and says these things only through the
// headers of setTrusted, so whatever a client sends under these names is
// dropped (finding #72). Lower case.
var impersonating = map[string]bool{
	// The client's address. Many "real IP" helpers read the first of these
	// they find.
	"forwarded": true, "forwarded-for": true, "x-forwarded": true, "x-real-ip": true,
	"x-client-ip": true, "client-ip": true, "true-client-ip": true, "cf-connecting-ip": true,
	"x-cluster-client-ip": true, "fastly-client-ip": true, "x-originating-ip": true,
	// The method: Laravel, Symfony, Rack and ASP.NET run a POST carrying one
	// of these as the method it names, past the route's method allowlist.
	"x-http-method-override": true, "x-http-method": true, "x-method-override": true,
	// The path: IIS-fronted and some PHP and Java applications route on
	// these instead of the request line, past the route's path allowlist.
	"x-original-url": true, "x-rewrite-url": true,
}

// sanitize removes client-controlled forwarding and zeropoint headers and
// cookies, the headers in impersonating, and every header whose name
// contains "_" (CGI, WSGI and PHP fold "_" and "-" together, so
// Zeropoint_User would read as Zeropoint-User). A "_method" field in a form
// body, which some frameworks honour too, can't be filtered here.
func sanitize(r *http.Request) {
	for k := range r.Header {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "_") || impersonating[lk] || strings.HasPrefix(lk, "x-forwarded-") || strings.HasPrefix(lk, "zeropoint-") {
			r.Header.Del(k)
		}
	}
	if cs := r.Cookies(); len(cs) > 0 {
		r.Header.Del("Cookie")
		for _, c := range cs {
			if !strings.HasPrefix(c.Name, cookiePrefix) {
				r.AddCookie(c)
			}
		}
	}
	plainUnlessWebSocket(r)
}

// plainUnlessWebSocket lets only a WebSocket upgrade through. The proxy
// forwards whatever protocol switch the client asks for and, once the
// upstream answers 101, copies bytes without looking: with "Upgrade: h2c"
// an upstream that accepts it would take any request, to any path, with
// forged Zeropoint-* headers, past everything checked here. Any other
// upgrade is forwarded as the plain request it also is.
func plainUnlessWebSocket(r *http.Request) {
	up := r.Header.Values("Upgrade")
	if len(up) == 0 || len(up) == 1 && strings.EqualFold(strings.TrimSpace(up[0]), "websocket") {
		return
	}
	r.Header.Del("Upgrade")
	r.Header.Del("HTTP2-Settings")
	var keep []string
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := strings.TrimSpace(tok); t != "" && !strings.EqualFold(t, "upgrade") && !strings.EqualFold(t, "http2-settings") {
				keep = append(keep, t)
			}
		}
	}
	r.Header.Del("Connection")
	if len(keep) > 0 {
		r.Header.Set("Connection", strings.Join(keep, ", "))
	}
}

// setTrusted sets what the upstream may trust (only from zeropoint's mesh
// address, which the destination filter guarantees): ip is the accepted
// TCP peer and user the signed-in user, never anything the client sent.
func setTrusted(h http.Header, host, ip, user string) {
	fwdFor := ip
	if strings.Contains(ip, ":") {
		fwdFor = `"[` + ip + `]"`
	}
	h.Set("Forwarded", "for="+fwdFor+";proto=https;host="+host)
	h.Set("X-Forwarded-For", ip)
	h.Set("X-Forwarded-Host", host)
	h.Set("X-Forwarded-Proto", "https")
	h.Set("Zeropoint-Client-IP", ip)
	h.Del("Zeropoint-User")
	if user != "" {
		h.Set("Zeropoint-User", user)
	}
}

// hostOnlyCookies drops the Domain attribute from upstream cookies, so a
// route can set cookies only for its own host and never for the gate domain
// (which every other route shares), and drops cookies in zeropoint's own
// namespace.
func hostOnlyCookies(h http.Header) {
	in := h.Values("Set-Cookie")
	if len(in) == 0 {
		return
	}
	var out []string
	for _, sc := range in {
		parts := strings.Split(sc, ";")
		name, _, _ := strings.Cut(parts[0], "=")
		if strings.HasPrefix(strings.TrimSpace(name), cookiePrefix) {
			continue
		}
		kept := parts[:1]
		for _, a := range parts[1:] {
			an, _, _ := strings.Cut(a, "=")
			if strings.EqualFold(strings.TrimSpace(an), "domain") {
				continue
			}
			kept = append(kept, a)
		}
		out = append(out, strings.Join(kept, ";"))
	}
	h.Del("Set-Cookie")
	for _, v := range out {
		h.Add("Set-Cookie", v)
	}
}

// fromAnotherOrigin reports whether a request that changes state, or opens
// a WebSocket, was sent by a page of another origin. origin is the route's
// own ("https://host", with the port when it isn't 443).
//
// Routes are same-site with each other and with the coordinator, so
// SameSite cookies don't keep one route's page from acting on another with
// the visitor's session (finding #39). Browsers say where a request comes
// from in Sec-Fetch-Site, and older ones in Origin; a page can set neither.
// A request with neither header is not from a browser's page (curl, an API
// client) and passes: it carries only credentials its sender already has.
func fromAnotherOrigin(r *http.Request, origin string) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		if !wantsWebSocket(r) {
			return false
		}
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none": // the route's own page, or the user's own navigation
		return false
	case "":
		o := r.Header.Get("Origin")
		return o != "" && strings.ToLower(o) != origin
	}
	return true
}

// wantsWebSocket reports whether the request asks for a WebSocket: once
// open, it is read and written by the page that opened it, whatever its
// origin, and browsers apply no same-origin rule to it.
func wantsWebSocket(r *http.Request) bool {
	for _, v := range r.Header.Values("Upgrade") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "websocket") {
				return true
			}
		}
	}
	return false
}
