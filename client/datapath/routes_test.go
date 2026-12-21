// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

type fakeNet struct {
	added  []netip.Prefix
	fail   map[netip.Prefix]error
	guard  error
	addr   netip.Addr
	closed bool
}

func (f *fakeNet) setAddress(_ string, ip netip.Addr) error { f.addr = ip; return nil }
func (f *fakeNet) up(string) error                          { return nil }
func (f *fakeNet) close(string)                             { f.closed = true }
func (f *fakeNet) guardErr() error                          { return f.guard }
func (f *fakeNet) guardChanges() <-chan struct{}            { return nil }
func (f *fakeNet) deleteRoute(_ string, p netip.Prefix) error {
	f.added = slices.DeleteFunc(f.added, func(x netip.Prefix) bool { return x == p })
	return nil
}
func (f *fakeNet) addRoute(_ string, p netip.Prefix) error {
	if err := f.fail[p]; err != nil {
		return err
	}
	f.added = append(f.added, p)
	return nil
}

// Routes are added once and stay (finding #28): there is no call that
// removes one before the interface goes. A route that fails doesn't stop
// the others, and is tried again next time.
func TestAddRoutes(t *testing.T) {
	pfx := netip.MustParsePrefix
	a, b, c := pfx("10.96.0.2/32"), pfx("10.96.0.3/32"), pfx("10.96.0.0/12")
	f := &fakeNet{fail: map[netip.Prefix]error{b: errors.New("route exists")}}
	var r routes
	if err := r.add(f, "t0", peerRoutes, []netip.Prefix{a, b, c}); err == nil {
		t.Fatal("a failed route was not reported")
	}
	if len(f.added) != 2 || !r.have[a] || r.have[b] || !r.have[c] {
		t.Fatalf("after one failure: added %v, have %v", f.added, r.have)
	}
	f.fail = nil
	// A smaller peer set: nothing is removed, the failed one is retried.
	if err := r.add(f, "t0", peerRoutes, []netip.Prefix{b}); err != nil {
		t.Fatal(err)
	}
	if len(f.added) != 3 || !r.have[a] || !r.have[b] || !r.have[c] {
		t.Fatalf("after the retry: added %v, have %v", f.added, r.have)
	}
	if err := r.add(f, "t0", peerRoutes, []netip.Prefix{a, b, c}); err != nil || len(f.added) != 3 {
		t.Fatalf("routes added twice: %v (%v)", f.added, err)
	}
}

// A route that can't be added is an error the caller can show, and ask for
// again later, not only a log line (finding #111): it names the prefix and
// the interface, every failure is in it, and what is still not routed is
// kept until it is routed or no longer wanted.
func TestFailedRoutes(t *testing.T) {
	pfx := netip.MustParsePrefix
	peerA, peerB := pfx("10.96.0.2/32"), pfx("10.96.0.3/32")
	mesh4, mesh6 := pfx("10.96.0.0/12"), pfx("fd7a:115c:a1e0::/48")
	exists := errors.New("route: writing to routing socket: File exists")
	f := &fakeNet{fail: map[netip.Prefix]error{mesh4: exists, mesh6: exists, peerB: exists}}
	var r routes

	err := r.add(f, "utun7", rangeRoutes, []netip.Prefix{mesh4, mesh6})
	if err == nil {
		t.Fatal("failed mesh ranges were not reported")
	}
	// One line that names both ranges, and each failure can be picked out.
	if msg := err.Error(); strings.Contains(msg, "\n") || !strings.Contains(msg, "10.96.0.0/12 is not routed to utun7: ") ||
		!strings.Contains(msg, "fd7a:115c:a1e0::/48 is not routed to utun7: ") || !strings.Contains(msg, "File exists") {
		t.Fatalf("error to show: %q", msg)
	}
	var re *RouteError
	if !errors.As(err, &re) || re.Prefix != mesh4 || re.Interface != "utun7" || !errors.Is(err, exists) {
		t.Fatalf("not a RouteError for the first range: %#v", err)
	}
	if err := r.add(f, "utun7", peerRoutes, []netip.Prefix{peerA, peerB}); !errors.As(err, &re) || re.Prefix != peerB {
		t.Fatalf("peer route failure: %v", err)
	}
	got := r.failures()
	if len(got) != 3 || got[0].Prefix != mesh4 || got[1].Prefix != peerB || got[2].Prefix != mesh6 {
		t.Fatalf("failed routes %v", got)
	}

	// The peer leaves before its route could be added: nothing to report
	// about it any more. The IPv4 range's conflict is gone: routed now.
	delete(f.fail, mesh4)
	if err := r.add(f, "utun7", peerRoutes, []netip.Prefix{peerA}); err != nil {
		t.Fatal(err)
	}
	if err := r.add(f, "utun7", rangeRoutes, []netip.Prefix{mesh4, mesh6}); !errors.As(err, &re) || re.Prefix != mesh6 {
		t.Fatalf("after the IPv4 conflict went: %v", err)
	}
	if got := r.failures(); len(got) != 1 || got[0].Prefix != mesh6 {
		t.Fatalf("failed routes %v", got)
	}
	delete(f.fail, mesh6)
	if err := r.add(f, "utun7", rangeRoutes, []netip.Prefix{mesh4, mesh6}); err != nil {
		t.Fatal(err)
	}
	if got := r.failures(); len(got) != 0 {
		t.Fatalf("failed routes after all were added: %v", got)
	}

	// A datapath that keeps no such record reports none.
	if FailedRoutes(nopDatapath{}) != nil || GuardErr(nopDatapath{}) != nil {
		t.Fatal("a datapath without the optional methods reported something")
	}
}

// nopDatapath is a Datapath with none of the optional methods.
type nopDatapath struct{ Datapath }
