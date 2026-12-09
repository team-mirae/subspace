// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"fmt"
	"net/http"
	"net/netip"
	"testing"
)

// A 6to4 (2002::/16) or NAT64 (64:ff9b::/96) address counts as the IPv4
// address it carries, as on the coordinator: one IPv4 address is one
// client and its /24 one site, not a /48 site of 65,536 clients.
func TestEmbeddedIPv4CountsAsIPv4(t *testing.T) {
	for in, want := range map[string]string{
		"2002:c633:6401::1":        "198.51.100.1",
		"2002:c633:6401:ffff:1::2": "198.51.100.1",
		"64:ff9b::c633:6401":       "198.51.100.1",
		"::ffff:198.51.100.1":      "198.51.100.1",
		"198.51.100.1":             "198.51.100.1",
		"2001:db8::1":              "2001:db8::1",
		"64:ff9b:1::c633:6401":     "64:ff9b:1::c633:6401", // the local-use NAT64 prefix is a site's own
		"2003:c633:6401::1":        "2003:c633:6401::1",
	} {
		if got := embeddedIPv4(netip.MustParseAddr(in).Unmap()); got.String() != want {
			t.Errorf("embeddedIPv4(%s) = %s, want %s", in, got, want)
		}
	}
	for ip, want := range map[string]string{
		"2002:c633:6401:1234::5": "198.51.100.1",
		"64:ff9b::c633:6402":     "198.51.100.2",
	} {
		if keys, n := clientKeys(ip); n != 1 || keys[0] != want {
			t.Errorf("clientKeys(%s) = %q, want [%s]", ip, keys[:n], want)
		}
	}
	if s := siteOf("2002:c633:6409::1"); s.String() != "198.51.100.0" {
		t.Errorf("siteOf(6to4) = %s", s)
	}

	// One IPv4 address gets one client's allowance through 6to4 however
	// many /64s it rotates through.
	l := NewConnLimiter(0, 0, 0)
	n := 0
	for i := range 2 * DefaultMaxPerSource {
		if _, _, ok := l.testAdmit(fmt.Sprintf("[2002:c633:6401:%x::1]:443", i)); ok {
			n++
		}
	}
	if n != DefaultMaxPerSource {
		t.Fatalf("one IPv4 address held %d connections through 6to4, want %d", n, DefaultMaxPerSource)
	}

	// 16 IPv4 /24s through 6to4 are 16 sites, not 4,096: holding every
	// connection busy doesn't keep a visitor out.
	l = NewConnLimiter(0, 0, 0)
	for net24 := range 16 {
		for host := range 256 {
			if lc, _, ok := l.testAdmit(fmt.Sprintf("[2002:c633:%02x%02x::1]:443", net24, host)); ok {
				l.ConnState(lc, http.StateActive)
			}
		}
	}
	if s := len(l.bySite); s != 16 {
		t.Fatalf("16 IPv4 /24s through 6to4 are %d sites", s)
	}
	if _, _, ok := l.testAdmit("203.0.113.7:5555"); !ok {
		t.Fatal("a visitor is refused while 16 IPv4 /24s hold every connection busy through 6to4")
	}
}
