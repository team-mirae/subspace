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
// gate's redirect sends) or from this site; any other navigation gets the
// form with a button.
func TestZPAuthorizeNeedsAClickFromElsewhere(t *testing.T) {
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
	host := c.RouteHost(rt)
	path := "/midway/authorize?" + url.Values{"host": {host}, "state": {"s1"}, "return": {"/"}}.Encode()
	get := func(hdr map[string]string) (int, string, http.Header) {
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
	autoPost := func(body string) bool { return strings.Contains(body, `<script src="/static/midway.`) }

	for _, tc := range []struct {
		name string
		hdr  map[string]string
		auto bool
	}{
		{"from the route (the gate's redirect)", map[string]string{"Sec-Fetch-Site": "cross-site", "Referer": "https://" + host + "/"}, true},
		{"from the route, same site", map[string]string{"Sec-Fetch-Site": "same-site", "Referer": "https://" + host + "/"}, true},
		{"from this site (after signing in)", map[string]string{"Sec-Fetch-Site": "same-origin"}, true},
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
