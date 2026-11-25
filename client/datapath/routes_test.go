// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"net/netip"
	"testing"
)

type fakeNet struct {
	added []netip.Prefix
	fail  netip.Prefix
}

func (f *fakeNet) setAddress(string, netip.Addr) error { return nil }
func (f *fakeNet) up(string) error                     { return nil }
func (f *fakeNet) close(string)                        {}
func (f *fakeNet) addRoute(_ string, p netip.Prefix) error {
	if p == f.fail {
		return errors.New("route exists")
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
	f := &fakeNet{fail: b}
	have := map[netip.Prefix]bool{}
	if err := addRoutes(f, "t0", have, []netip.Prefix{a, b, c}); err == nil {
		t.Fatal("a failed route was not reported")
	}
	if len(f.added) != 2 || !have[a] || have[b] || !have[c] {
		t.Fatalf("after one failure: added %v, have %v", f.added, have)
	}
	f.fail = netip.Prefix{}
	// A smaller peer set: nothing is removed, the failed one is retried.
	if err := addRoutes(f, "t0", have, []netip.Prefix{b}); err != nil {
		t.Fatal(err)
	}
	if len(f.added) != 3 || !have[a] || !have[b] || !have[c] {
		t.Fatalf("after the retry: added %v, have %v", f.added, have)
	}
	if err := addRoutes(f, "t0", have, []netip.Prefix{a, b, c}); err != nil || len(f.added) != 3 {
		t.Fatalf("routes added twice: %v (%v)", f.added, err)
	}
}
