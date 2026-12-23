// SPDX-License-Identifier: BSD-2-Clause

package model

import (
	"strings"
	"testing"
	"time"
)

func testRoute() Route {
	now := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	return Route{ID: "r", Host: "calendar", GateTrancheID: "gate", TargetNodeID: "web", TargetPort: 8080, UpstreamScheme: "http",
		Access: AccessPublic, Paths: []string{"/"}, ReviewAt: now.Add(24 * time.Hour), CreatedBy: "admin", CreatedAt: now, Status: RouteActive}
}

// Finding #74: a rate, jail or method midway can't read fell back to a
// default or switched the rule off there, so the coordinator refuses them.
func TestRouteRules(t *testing.T) {
	for _, ok := range []string{"", "10/s", "0.5/s", "600/m", "1/h", "20/s"} {
		if err := CheckRate(ok); err != nil {
			t.Errorf("rate %q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"5/min", "100/d", "NaN/s", "Inf/s", "+Inf/s", "-1/s", "0/s", "0.0/m", "1e3/s", "0x10/s", "10", "10/", "/s", "10/s/s", " 10/s", "10 /s", "1.2.3/s", "./s"} {
		if err := CheckRate(bad); err == nil {
			t.Errorf("rate %q accepted", bad)
		}
	}
	for _, ok := range []string{"", "20/10m", "5/24h", "1/30s", "3/1h30m", "5/8760h", "5/876000h"} {
		if err := CheckJail(ok); err != nil {
			t.Errorf("jail %q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"5/1d", "5/0s", "5/-1m", "0/10m", "-3/10m", "2.5/10m", "+5/10m", "5", "5/", "/10m", "5/10", "five/10m", "5/876001h", "5/2000000h", "5/9999999h"} {
		if err := CheckJail(bad); err == nil {
			t.Errorf("jail %q accepted", bad)
		}
	}

	r := testRoute()
	r.Methods = []string{"GET", "POST", "get"}
	if err := r.Validate(); err != nil {
		t.Fatalf("known methods: %v", err)
	}
	for _, bad := range [][]string{{"GTE"}, {"GET", ""}, {"GET POST"}, {"CONNECT"}, {"*"}} {
		r.Methods = bad
		if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "method") {
			t.Errorf("methods %q: %v", bad, err)
		}
	}
	r = testRoute()
	r.Rate = "5/min"
	if err := r.Validate(); err == nil {
		t.Fatal("an active route with an unreadable rate was accepted")
	}
	// Such a route, stored before the check existed, can still be disabled.
	r.Status = RouteDisabled
	if err := r.Validate(); err != nil {
		t.Fatalf("disabling a route with an unreadable rate: %v", err)
	}
	if r.CheckRules() == nil {
		t.Fatal("CheckRules passed an unreadable rate")
	}
}

// Compression is for public routes only.
// Only the empty restrict_scope is no restriction.
func TestRestrictScopeTargets(t *testing.T) {
	if got := RestrictScopeTargets(""); got != nil {
		t.Fatalf("empty scope: %q", got)
	}
	for scope, want := range map[string]int{" ": 1, ",": 2, "self": 1, "self, user:u1": 2} {
		if got := RestrictScopeTargets(scope); len(got) != want {
			t.Fatalf("scope %q: %q, want %d targets", scope, got, want)
		}
	}
	if got := RestrictScopeTargets(" self , node:n1 "); got[0] != "self" || got[1] != "node:n1" {
		t.Fatalf("targets not trimmed: %q", got)
	}
}

func TestRouteCompressPublicOnly(t *testing.T) {
	r := testRoute()
	r.Compress, r.CrossOrigin = true, true
	if err := r.Validate(); err != nil {
		t.Fatalf("public route with compress: %v", err)
	}
	for _, access := range []string{AccessUser, AccessMesh} {
		r.Access, r.AllowedUsers = access, []string{"alice"}
		if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "public routes only") {
			t.Errorf("%s route with compress: %v", access, err)
		}
		r.Status = RouteDisabled
		if err := r.Validate(); err == nil {
			t.Errorf("disabled %s route with compress accepted", access)
		}
		r.Status = RouteActive
	}
	r.Compress = false
	if err := r.Validate(); err != nil {
		t.Fatalf("mesh route with cross-origin: %v", err)
	}
}
