// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net/netip"
	"testing"
)

func TestPickEndpoint(t *testing.T) {
	ap := netip.MustParseAddrPort
	pub := netip.MustParseAddr("121.157.62.64")
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.0.10/24")}
	peer := []netip.AddrPort{ap("10.0.5.7:41820"), ap("121.157.62.64:41820"), ap("192.168.0.20:41820")}
	for _, tc := range []struct {
		name  string
		eps   []netip.AddrPort
		self  netip.Addr
		local []netip.Prefix
		want  string
	}{
		{"different NAT: public address", peer, netip.MustParseAddr("3.39.186.200"), lan, "121.157.62.64:41820"},
		{"self public unknown (old coordinator): public address", peer, netip.Addr{}, lan, "121.157.62.64:41820"},
		{"same NAT: LAN address on our subnet", peer, pub, lan, "192.168.0.20:41820"},
		{"same NAT, no shared subnet: first private address", peer, pub, nil, "10.0.5.7:41820"},
		{"same NAT, no private candidates: public address", []netip.AddrPort{ap("121.157.62.64:41820")}, pub, lan, "121.157.62.64:41820"},
		{"no public candidate: first", []netip.AddrPort{ap("10.0.5.7:41820")}, netip.Addr{}, nil, "10.0.5.7:41820"},
	} {
		if got := pickEndpoint(tc.eps, tc.self, tc.local).String(); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
	if got := pickEndpoint(nil, pub, lan); got.IsValid() {
		t.Errorf("no candidates: got %v", got)
	}
}
