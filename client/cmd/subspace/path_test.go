// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/relaynet"
)

func TestPathWords(t *testing.T) {
	p := daemon.PeerRoutes{Name: "mini", Relay: "aws", Routes: []daemon.Route{{Addr: "192.0.2.1:41820", Answers: true}, {Addr: "10.0.0.2:41820", Answers: true}, {Addr: "[2001:db8::1]:41820"}}}
	for _, c := range []struct {
		words, want []string
	}{
		{[]string{"2", "1"}, []string{"10.0.0.2", "192.0.2.1"}},
		{[]string{"10.0.0.2", "2001:db8::1"}, []string{"10.0.0.2", "2001:db8::1"}},
		{[]string{"192.0.2.1:41820"}, []string{"192.0.2.1"}},
		{[]string{"4"}, nil}, // the relay
		{[]string{"0"}, nil},
		{[]string{"9"}, nil},
		{[]string{"10.0.0.9"}, nil},
	} {
		got, err := orderFrom(p, c.words)
		if (err == nil) != (c.want != nil) || !slices.Equal(got, c.want) {
			t.Errorf("order %v: %v, %v; want %v", c.words, got, err, c.want)
		}
	}
	if got, _ := routesFrom(p, nil); len(got) != 2 {
		t.Errorf("a test of all routes takes %v", got)
	}
	p.Routes = p.Routes[2:]
	if got, _ := routesFrom(p, nil); len(got) != 1 {
		t.Errorf("with none that answers: %v", got)
	}
}

func TestWritePaths(t *testing.T) {
	now := time.Now()
	var b strings.Builder
	writePaths(&b, []daemon.PeerRoutes{
		{Name: "gone", MeshIP: "10.192.0.9"},
		{Name: "mi\x1bni", MeshIP: "10.192.0.2", Relay: "aws", RelayRTT: 5 * time.Millisecond, Order: []string{"10.0.0.2", "10.0.0.3"}, Routes: []daemon.Route{
			{Addr: "10.0.0.2:41820", Via: "bridge0", Order: 1, InUse: true, Asked: true, Answers: true, RTT: 300 * time.Microsecond, Test: &relaynet.RouteTest{At: now.Add(-2 * time.Minute), Up: 3.1e9, Down: 940e6}},
			{Addr: "192.0.2.1:41820", Asked: true}}},
	}, look{}, false, now)
	out := b.String()
	for _, want := range []string{"your order", "in use", "0.30 ms", "3.10 Gbit/s", "940 Mbit/s", "2m ago", "no answer", "relay aws", "5.00 ms to it", "10.0.0.3 is in your order", "1 more without a direct route", `mi\x1bni`} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("a control character reaches the terminal")
	}
}
