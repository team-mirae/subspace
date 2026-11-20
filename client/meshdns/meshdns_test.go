// SPDX-License-Identifier: BSD-2-Clause

package meshdns

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/dns"
)

func query(t *testing.T, srv netip.AddrPort, name string, typ uint16) (int, []netip.Addr) {
	t.Helper()
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(srv))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write(dns.BuildQuery(77, name, typ))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	rcode, addrs, err := dns.ParseAnswers(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	return rcode, addrs
}

// fakeUpstream answers every query with 192.0.2.1.
func fakeUpstream(t *testing.T) netip.AddrPort {
	c, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			q, err := dns.ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			c.WriteToUDPAddrPort(q.Reply(0, 60, []netip.Addr{netip.MustParseAddr("192.0.2.1")}), from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestResolver(t *testing.T) {
	s, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetUpstreams([]netip.AddrPort{fakeUpstream(t)})
	s.Update(&api.NetMap{MeshDomain: "subspace.teammirae.dev", DNS: []api.DNSRecord{
		{Name: "vps.cloud.subspace.teammirae.dev", Addr: netip.MustParseAddr("10.97.0.2")},
	}})
	addr := s.Addr()

	if rc, a := query(t, addr, "VPS.cloud.subspace.teammirae.dev.", dns.TypeA); rc != 0 || len(a) != 1 || a[0].String() != "10.97.0.2" {
		t.Fatalf("mesh A: %d %v", rc, a)
	}
	if rc, a := query(t, addr, "vps.cloud.subspace.teammirae.dev", dns.TypeAAAA); rc != 0 || len(a) != 0 {
		t.Fatalf("mesh AAAA on v4-only node: %d %v", rc, a)
	}
	// Service names under a reachable node resolve to the node.
	if rc, a := query(t, addr, "grafana.vps.cloud.subspace.teammirae.dev", dns.TypeA); rc != 0 || len(a) != 1 || a[0].String() != "10.97.0.2" {
		t.Fatalf("service name: %d %v", rc, a)
	}
	if rc, _ := query(t, addr, "a.b.vps.cloud.subspace.teammirae.dev", dns.TypeA); rc != dns.RcodeNXDomain {
		t.Fatal("two levels below a node should not resolve")
	}
	// A name the map doesn't give (e.g. a higher-trust node): NXDOMAIN.
	if rc, _ := query(t, addr, "mac.core.subspace.teammirae.dev", dns.TypeA); rc != dns.RcodeNXDomain {
		t.Fatalf("hidden name: rcode %d", rc)
	}
	// Outside the mesh: forwarded.
	if rc, a := query(t, addr, "example.com", dns.TypeA); rc != 0 || len(a) != 1 || a[0].String() != "192.0.2.1" {
		t.Fatalf("forwarded: %d %v", rc, a)
	}
	// No upstream: SERVFAIL rather than silence.
	s.SetUpstreams(nil)
	if rc, _ := query(t, addr, "example.org", dns.TypeA); rc != dns.RcodeServFail {
		t.Fatalf("no upstream: %d", rc)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(dns.BuildQuery(1, "a.b.c", dns.TypeA))
	f.Fuzz(func(t *testing.T, b []byte) {
		if q, err := dns.ParseQuery(b); err == nil {
			_ = q.Reply(0, 1, []netip.Addr{netip.MustParseAddr("10.0.0.1")})
		}
		dns.ParseAnswers(b)
	})
}
