// SPDX-License-Identifier: BSD-2-Clause

package filter

import (
	"net/netip"
	"testing"
)

// An exit node passes its clients' packets to public IPv4 addresses on to
// the OS, and nothing else that isn't addressed to it: not from other
// peers, not to private, link-local (the cloud's metadata service), mesh
// or IPv6 addresses.
func TestExitForwarding(t *testing.T) {
	a := netip.MustParseAddr
	self, client, other := a("10.99.0.1"), a("10.96.0.1"), a("10.97.0.1")
	mesh := []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}
	f := New()
	f.SetLocal(self)
	pub := a("93.184.215.14")
	if f.Inbound(tcp(client, pub, 40000, 443, syn)) {
		t.Fatal("forwarded before SetExit")
	}
	f.SetExit([]netip.Addr{client}, mesh)
	if !f.Inbound(tcp(client, pub, 40000, 443, syn)) || !f.Inbound(udp(client, pub, 40000, 53)) {
		t.Fatal("the exit client's packets to a public address were dropped")
	}
	if f.Inbound(tcp(other, pub, 40000, 443, syn)) {
		t.Error("a peer that is no exit client was forwarded")
	}
	for _, dst := range []string{"169.254.169.254", "172.31.0.2", "10.97.0.1", "127.0.0.1", "192.168.1.1", "100.100.1.1", "224.0.0.1", "0.1.2.3"} {
		if f.Inbound(tcp(client, a(dst), 40000, 80, syn)) {
			t.Errorf("forwarded to %s", dst)
		}
	}
	if f.Exited() != 2 {
		t.Errorf("exited %d, want 2", f.Exited())
	}
	// Its own address still follows the rules (none here).
	if f.Inbound(tcp(client, self, 40000, 22, syn)) {
		t.Error("being an exit opened the node's own address")
	}
	f.SetExit(nil, nil)
	if f.Inbound(tcp(client, pub, 40001, 443, syn)) {
		t.Error("forwarded after the exit was turned off")
	}
}
