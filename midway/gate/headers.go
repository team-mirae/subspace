// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"net/http"
	"slices"
	"strings"
)

// impersonating are request headers an upstream might read as the word of
// a proxy in front of it: who the client is, or what the request "really"
// is. midway is that proxy and says these things only through the
// headers of setTrusted, so whatever a client sends under these names is
// dropped (finding #72). Lower case.
var impersonating = map[string]bool{
	// The client's address. Many "real IP" helpers read the first of these
	// they find.
	"forwarded": true, "forwarded-for": true, "x-forwarded": true, "x-real-ip": true,
	"x-client-ip": true, "client-ip": true, "true-client-ip": true, "cf-connecting-ip": true,
	"x-cluster-client-ip": true, "fastly-client-ip": true, "x-originating-ip": true,
	"cf-connecting-ipv6": true, "fly-client-ip": true, "x-azure-clientip": true,
	"proxy-client-ip": true, "wl-proxy-client-ip": true, "x-original-forwarded-for": true,
	// The host, as a proxy that changed it hands it on: links and redirects
	// are built from it.
	"x-host": true, "x-original-host": true,
	// The method: Laravel, Symfony, Rack and ASP.NET run a POST carrying one
	// of these as the method it names, past the route's method allowlist.
	"x-http-method-override": true, "x-http-method": true, "x-method-override": true,
	// The path: IIS-fronted and some PHP and Java applications route on
	// these instead of the request line, past the route's path allowlist.
	"x-original-url": true, "x-rewrite-url": true,
	// The method and the path again, as nginx tells an authorization
	// service what it is asked about.
	"x-original-method": true, "x-original-uri": true,
	// Who the user is, as an authenticating proxy in front of an
	// application says it (Apache's and nginx's auth modules, Grafana,
	// Gitea, Jenkins, Kubernetes' front proxy, and others). midway says
	// that only in Midway-User; an upstream configured to trust one of
	// these would otherwise take the client's word for it.
	"remote-user": true, "x-remote-user": true, "x-webauth-user": true, "x-auth-user": true,
	"x-user": true, "x-username": true, "x-email": true, "x-user-email": true, "x-authenticated-user": true,
	"x-authenticated-userid": true, "x-authenticated-groups": true, "x-credential-identifier": true,
	"x-userinfo": true, "x-id-token": true, "x-access-token": true, "x-preferred-username": true,
	"x-goog-iap-jwt-assertion": true, "x-ms-token-aad-id-token": true, "x-ms-token-aad-access-token": true,
	"x-vouch-user": true, "x-sso-user": true,
	"x-client-cert": true, "x-client-verify": true, "x-client-dn": true, "x-arr-clientcert": true,
}

// impersonatingPrefixes are the same for families of names (lower case):
// whatever an authenticating proxy, or a TLS terminator passing on a client
// certificate, sets under them. "zeropoint-" is the family the gate set
// before it was renamed: midway no longer sets it, and an upstream that
// still reads it must find it absent, never as the client sent it.
var impersonatingPrefixes = []string{
	"x-forwarded-", "midway-", "zeropoint-", "remote-", "x-remote-", "x-webauth-", "x-auth-request-", "x-authentik-",
	"x-pomerium-", "x-goog-authenticated-user-", "x-ms-client-principal", "x-amzn-oidc-", "cf-access-",
	"x-consumer-", "tailscale-user-", "x-ssl-client", "ssl-client", "x-client-cert-",
}

// foldName reads one character of a header's name the way the names are
// compared: letters in lower case, and whatever is no letter or digit as
// "-". Applications that get their headers as variables know many names as
// one: CGI and WSGI fold "-" and "_" together, PHP "." as well, and some
// servers every character that is no letter or digit.
func foldName(c rune) rune {
	switch {
	case 'A' <= c && c <= 'Z':
		return c - 'A' + 'a'
	case 'a' <= c && c <= 'z', '0' <= c && c <= '9':
		return c
	}
	return '-'
}

// sanitize removes client-controlled forwarding, midway and proxy
// identity headers and midway's cookies (impersonating and its
// prefixes), also where a name only reads like one of them (foldName:
// Midway.User), and every header whose name contains "_", whatever it
// reads like. A "_method" field in a form body, which some frameworks
// honour too, can't be filtered here.
func sanitize(r *http.Request) {
	for k := range r.Header {
		lk := strings.Map(foldName, k)
		if strings.Contains(k, "_") || impersonating[lk] || slices.ContainsFunc(impersonatingPrefixes, func(p string) bool { return strings.HasPrefix(lk, p) }) {
			r.Header.Del(k)
		}
	}
	forwardCookies(r.Header)
	plainUnlessWebSocket(r)
}

// forwardCookies takes midway's own cookies out of the Cookie header and
// leaves every other byte as the client sent it. (Parsing the cookies and
// writing them out again dropped every value with a quote, a space or a
// non-ASCII byte in it before the upstream saw it: JSON in a cookie, a
// name in Korean.)
func forwardCookies(h http.Header) {
	lines := h["Cookie"]
	kept := lines[:0]
	for _, line := range lines {
		if line = withoutOwnCookies(line); line != "" {
			kept = append(kept, line)
		}
	}
	if len(kept) == 0 {
		h.Del("Cookie")
	} else {
		h["Cookie"] = kept
	}
}

func withoutOwnCookies(line string) string {
	own := false
	for pair := range strings.SplitSeq(line, ";") {
		own = own || ownCookie(pair)
	}
	if !own {
		return line
	}
	var b strings.Builder
	for pair := range strings.SplitSeq(line, ";") {
		if ownCookie(pair) {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte(';')
		}
		b.WriteString(pair)
	}
	return strings.TrimLeft(b.String(), " \t")
}

// ownCookie reports whether a cookie pair ("name=value", as in a Cookie
// header or at the start of a Set-Cookie) is in midway's namespace: its
// name starts with one of ownCookiePrefixes in any case, or it has no name
// and its value starts so. A nameless cookie is sent back as its bare
// value, so "=__Host-mw_session=x" comes back as a cookie named
// __Host-mw_session without the browser ever applying the __Host- rules
// to it.
func ownCookie(pair string) bool {
	name, value, named := strings.Cut(pair, "=")
	if name = strings.Trim(name, " \t"); name == "" && named {
		name = strings.Trim(value, " \t")
	}
	return slices.ContainsFunc(ownCookiePrefixes, func(p string) bool {
		return len(name) >= len(p) && strings.EqualFold(name[:len(p)], p)
	})
}

// plainUnlessWebSocket lets only a WebSocket upgrade through. The proxy
// forwards whatever protocol switch the client asks for and, once the
// upstream answers 101, copies bytes without looking: with "Upgrade: h2c"
// an upstream that accepts it would take any request, to any path, with
// forged Midway-* headers, past everything checked here. Any other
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

// setTrusted sets what the upstream may trust (only from midway's mesh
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
	h.Set("Midway-Client-IP", ip)
	h.Del("Midway-User")
	if user != "" {
		h.Set("Midway-User", user)
	}
}

// hostOnlyCookies drops the Domain attribute from upstream cookies, so a
// route can set cookies only for its own host and never for the gate domain
// (which every other route shares), and drops cookies in midway's own
// namespace (ownCookie).
func hostOnlyCookies(h http.Header) {
	in := h.Values("Set-Cookie")
	if len(in) == 0 {
		return
	}
	var out []string
	for _, sc := range in {
		parts := strings.Split(sc, ";")
		if ownCookie(parts[0]) {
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

// clearSiteDataKept are the Clear-Site-Data directives that concern only
// the origin that sends them. "cookies" clears the cookies of the whole
// registrable domain, and "*" includes it: from any route's upstream it
// would sign the visitor out of every route and of the coordinator
// (finding #116). Those two, and anything not known to be origin-only, are
// not passed on.
var clearSiteDataKept = map[string]bool{
	`"cache"`: true, `"storage"`: true, `"executionContexts"`: true,
	`"clientHints"`: true, `"prefetchCache"`: true, `"prerenderCache"`: true,
}

// originOnlyClearSiteData keeps of an upstream's Clear-Site-Data only the
// directives in clearSiteDataKept.
func originOnlyClearSiteData(h http.Header) {
	in := h.Values("Clear-Site-Data")
	if len(in) == 0 {
		return
	}
	var kept []string
	for _, v := range in {
		for d := range strings.SplitSeq(v, ",") {
			if d = strings.Trim(d, " \t"); clearSiteDataKept[d] {
				kept = append(kept, d)
			}
		}
	}
	h.Del("Clear-Site-Data")
	if len(kept) > 0 {
		h.Set("Clear-Site-Data", strings.Join(kept, ", "))
	}
}
