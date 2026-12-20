// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Finding #39, the coordinator's half: /midway/authorize signed and posted an
// assertion to the route without a click whenever a session was open, so
// any page (another route's among them) could sign its visitor in to a
// route by sending the browser there. The form submits itself only for a
// browser that comes from the route's own origin (its Referer, which the
// gate's redirect sends); any other navigation gets the form with a button.
//
// A navigation from this site is one too: it is how sign-in returns here,
// and any page could start that trip (with a link to the sign-in page, or
// to here for a browser without a session), so the click was skipped for
// everyone who had to sign in first. Only the request that sent the
// browser to sign in is judged now, and when it came from the route a
// cookie bound to the route and its state carries that to the return.
func TestZPAuthorizeNeedsAClickFromElsewhere(t *testing.T) {
	h, _, host := zpAuthorizeSetup(t)
	path := "/midway/authorize?" + url.Values{"host": {host}, "state": {"s1"}, "return": {"/"}}.Encode()
	get := func(hdr map[string]string) (int, string, http.Header) {
		t.Helper()
		return zpGet(t, h, path, hdr)
	}
	autoPost := func(body string) bool { return strings.Contains(body, `<script src="/static/midway.`) }

	for _, tc := range []struct {
		name string
		hdr  map[string]string
		auto bool
	}{
		{"from the route (the gate's redirect)", map[string]string{"Sec-Fetch-Site": "cross-site", "Referer": "https://" + host + "/"}, true},
		{"from the route, same site", map[string]string{"Sec-Fetch-Site": "same-site", "Referer": "https://" + host + "/"}, true},
		{"from this site", map[string]string{"Sec-Fetch-Site": "same-origin"}, false},
		{"typed or bookmarked", map[string]string{"Sec-Fetch-Site": "none"}, true},
		{"a browser without fetch metadata", nil, true},
		{"from another route", map[string]string{"Sec-Fetch-Site": "same-site", "Referer": "https://" + strings.Replace(host, "wiki.", "other.", 1) + "/"}, false},
		{"from another site", map[string]string{"Sec-Fetch-Site": "cross-site", "Referer": "https://evil.example/"}, false},
		{"from another site, no Referer", map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
		{"Referer over plain HTTP", map[string]string{"Sec-Fetch-Site": "cross-site", "Referer": "http://" + host + "/"}, false},
		{"Referer with the host as a userinfo", map[string]string{"Sec-Fetch-Site": "cross-site", "Referer": "https://" + host + "@evil.example/"}, false},
	} {
		code, body, hdr := get(tc.hdr)
		if code != http.StatusOK || !strings.Contains(body, `name="assertion"`) {
			t.Fatalf("%s: %d %s", tc.name, code, body)
		}
		if got := autoPost(body); got != tc.auto {
			t.Errorf("%s: posts itself %v, want %v", tc.name, got, tc.auto)
		}
		if !tc.auto && (!strings.Contains(body, `<button type="submit">`) || !strings.Contains(body, host)) {
			t.Errorf("%s: no button naming the route: %s", tc.name, body)
		}
		if !strings.Contains(hdr.Get("Content-Security-Policy"), "frame-ancestors 'none'") || hdr.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers %v", tc.name, hdr)
		}
	}

}

// A browser that has to sign in first: the request that sends it to the
// sign-in page decides, and the return from sign-in (a navigation from
// this site) posts itself only for the route and state that request was
// for, and once. Each case has a server of its own, as sign-ins from one
// address are limited.
func TestZPAuthorizeAfterSignIn(t *testing.T) {
	autoPost := func(body string) bool { return strings.Contains(body, `<script src="/static/midway.`) }
	fromSignIn := map[string]string{"Sec-Fetch-Site": "same-origin"}
	for _, tc := range []struct {
		name       string
		hdr        func(host string) map[string]string // the request sent to sign in
		state      string                              // the state sign-in returns with
		auto, more bool                                // the return posts itself; and a second return does
	}{
		{"sent by the route", func(host string) map[string]string {
			return map[string]string{"Sec-Fetch-Site": "cross-site", "Referer": "https://" + host + "/"}
		}, "s1", true, false},
		{"sent by the route, back for another state", func(host string) map[string]string {
			return map[string]string{"Sec-Fetch-Site": "cross-site", "Referer": "https://" + host + "/"}
		}, "s2", false, false},
		{"sent by another site", func(string) map[string]string {
			return map[string]string{"Sec-Fetch-Site": "cross-site", "Referer": "https://evil.example/"}
		}, "s1", false, false},
		{"sent by another site, no Referer", func(string) map[string]string {
			return map[string]string{"Sec-Fetch-Site": "cross-site"}
		}, "s1", false, false},
		{"sent from this site", func(string) map[string]string { return fromSignIn }, "s1", false, false},
		{"a browser without fetch metadata", func(string) map[string]string { return nil }, "s1", true, true},
		{"the sign-in page with next=, from another site", nil, "s1", false, false},
	} {
		h, k, host := zpAuthorizeSetup(t)
		pathFor := func(state string) string {
			return "/midway/authorize?" + url.Values{"host": {host}, "state": {state}, "return": {"/"}}.Encode()
		}
		h.post("/api/logout", map[string]any{}, nil)
		ret := fromSignIn
		if tc.hdr == nil {
			if code, _, _ := zpGet(t, h, "/?next="+url.QueryEscape(pathFor("s1")), map[string]string{"Sec-Fetch-Site": "cross-site"}); code != http.StatusOK {
				t.Fatalf("%s: sign-in page: %d", tc.name, code)
			}
		} else {
			hdr := tc.hdr(host)
			code, _, rh := zpGet(t, h, pathFor("s1"), hdr)
			if code != http.StatusSeeOther || !strings.HasPrefix(rh.Get("Location"), "/?next=") {
				t.Fatalf("%s: signed out: %d %v", tc.name, code, rh)
			}
			if hdr == nil {
				ret = nil
			}
		}
		h.signIn(k)
		for i, want := range []bool{tc.auto, tc.more} {
			code, body, _ := zpGet(t, h, pathFor(tc.state), ret)
			if code != http.StatusOK || !strings.Contains(body, `name="assertion"`) {
				t.Fatalf("%s: back from sign-in: %d %s", tc.name, code, body)
			}
			if got := autoPost(body); got != want {
				t.Errorf("%s: return %d posts itself %v, want %v", tc.name, i+1, got, want)
			}
		}
	}
}

// zpAuthorizeSetup signs up admin, enrolls a node and adds a gated route
// to it that admin may use, returning the harness, admin's key and the
// route's host.
func zpAuthorizeSetup(t *testing.T) (*harness, *webauthntest.Key, string) {
	t.Helper()
	h, c := newCoordHarness(t)
	k := webauthntest.New("127.0.0.1", h.origin, false)
	h.signUp(k, "primary")
	actor := store.Actor{Host: "test"}
	gate, err := c.AddTranche(actor, coord.TrancheSpec{Name: "gate", Level: 2, Exposed: true, Gate: true})
	if err != nil {
		t.Fatal(err)
	}
	cloud, err := c.AddTranche(actor, coord.TrancheSpec{Name: "cloud", Level: 1, Routable: true})
	if err != nil {
		t.Fatal(err)
	}
	var admin model.User
	c.Store.Update(actor, "user.tranches", func(tx *store.Tx) error {
		admin = store.Filter(tx, db.Users, func(u *model.User) bool { return u.Username == "admin" })[0]
		admin.EnrollTranches = append(admin.EnrollTranches, cloud.ID)
		return store.Put(tx, db.Users, admin)
	})
	h.enrollNode(c, "vps", "cloud")
	var node string
	c.Store.View(func(v *store.View) error {
		node = store.List(v, db.Nodes)[0].ID
		return nil
	})
	rt := model.Route{ID: db.NewID(), Host: "wiki", GateTrancheID: gate.ID, TargetNodeID: node, TargetPort: 8080, UpstreamScheme: "http",
		Access: model.AccessUser, AllowedUsers: []string{admin.ID}, Paths: []string{"/"}, ReviewAt: time.Now().Add(24 * time.Hour),
		CreatedBy: admin.ID, CreatedAt: time.Now(), Status: model.RouteActive}
	if err := c.Store.Update(store.Actor{Host: "test"}, "route.add", func(tx *store.Tx) error { return store.Insert(tx, db.Routes, rt) }); err != nil {
		t.Fatal(err)
	}
	return h, k, c.RouteHost(rt)
}

// zpGet sends a GET with the given headers in h's browser.
func zpGet(t *testing.T, h *harness, path string, hdr map[string]string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest("GET", h.srv.URL+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}
