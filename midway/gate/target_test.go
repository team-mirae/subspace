// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
)

// meshTargetOnly is the rule as the gate ships it.
var meshTargetOnly = targetAddr

// The package's test upstreams listen on loopback, which the gate
// otherwise never proxies to: for the tests loopback counts as a mesh
// address. Everything else stays under the rule.
func init() {
	targetAddr = func(ip netip.Addr) error {
		if ip.IsLoopback() {
			return nil
		}
		return meshTargetOnly(ip)
	}
}

// A route is proxied only to a mesh address. The configuration names the
// target, and a route whose target is the gate host itself, a link-local
// or public address, or none, is closed instead of dialled.
func TestRouteTargetMustBeAMeshAddress(t *testing.T) {
	for addr, ok := range map[string]bool{
		"10.77.0.9": true, "172.16.5.1": true, "192.168.1.20": true, "fd00:77::9": true, "::ffff:10.77.0.9": true,
		"127.0.0.1": false, "::1": false, "::ffff:127.0.0.1": false,
		"169.254.169.254": false, "fe80::1": false,
		"0.0.0.0": false, "::": false, "203.0.113.9": false, "100.64.0.1": false, "2001:db8::1": false,
		"224.0.0.1": false, "255.255.255.255": false,
	} {
		if err := meshTargetOnly(netip.MustParseAddr(addr)); (err == nil) != ok {
			t.Errorf("target %s: %v, want allowed = %v", addr, err, ok)
		}
	}
	if err := meshTargetOnly(netip.Addr{}); err == nil {
		t.Error("a route with no target address is served")
	}

	// Through the gate, under the shipped rule: the upstream (on loopback
	// here, as a service on the gate host would be) is never reached.
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/"}})
	if rec := w.do("GET", "app.midway.test", "/", nil, ""); rec.Code != 200 {
		t.Fatalf("setup: %d", rec.Code)
	}
	relaxed := targetAddr
	targetAddr = meshTargetOnly
	t.Cleanup(func() { targetAddr = relaxed })
	reached := 0
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool { reached++; return false }
	w.cfg.Version++
	w.refresh(t)
	if rec := w.do("GET", "app.midway.test", "/", nil, ""); rec.Code != 503 || reached != 0 {
		t.Fatalf("a route to %v: status %d, upstream reached %d times", w.cfg.Routes[0].TargetIP, rec.Code, reached)
	}
	if why := Unserved(w.cfg.Routes[0], w.cfg.GateDomain); !strings.Contains(why, "not a mesh address") {
		t.Fatalf("Unserved says %q", why)
	}
}
