// SPDX-License-Identifier: BSD-2-Clause

package meshdns

import (
	"net"
	"net/netip"
	"sync/atomic"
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
	s.Update(&api.NetMap{MeshDomain: "subspace.example.com", DNS: []api.DNSRecord{
		{Name: "vps.cloud.subspace.example.com", Addr: netip.MustParseAddr("10.97.0.2")},
	}})
	addr := s.Addr()

	if rc, a := query(t, addr, "VPS.cloud.subspace.example.com.", dns.TypeA); rc != 0 || len(a) != 1 || a[0].String() != "10.97.0.2" {
		t.Fatalf("mesh A: %d %v", rc, a)
	}
	if rc, a := query(t, addr, "vps.cloud.subspace.example.com", dns.TypeAAAA); rc != 0 || len(a) != 0 {
		t.Fatalf("mesh AAAA on v4-only node: %d %v", rc, a)
	}
	// Service names under a reachable node resolve to the node.
	if rc, a := query(t, addr, "grafana.vps.cloud.subspace.example.com", dns.TypeA); rc != 0 || len(a) != 1 || a[0].String() != "10.97.0.2" {
		t.Fatalf("service name: %d %v", rc, a)
	}
	if rc, _ := query(t, addr, "a.b.vps.cloud.subspace.example.com", dns.TypeA); rc != dns.RcodeNXDomain {
		t.Fatal("two levels below a node should not resolve")
	}
	// A name the map doesn't give (e.g. a higher-trust node): NXDOMAIN.
	if rc, _ := query(t, addr, "mac.core.subspace.example.com", dns.TypeA); rc != dns.RcodeNXDomain {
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
		dns.Names(b)
	})
}

// upstreamAnswering answers every query with rcode and addr, over UDP and
// TCP on the same port, and counts the queries it got.
func upstreamAnswering(t *testing.T, rcode int, addr string) (netip.AddrPort, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	var u *net.UDPConn
	var l *net.TCPListener
	for try := 0; l == nil; try++ { // another program may have the TCP port of that number
		var err error
		if u, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
			t.Fatal(err)
		}
		if l, err = net.ListenTCP("tcp", net.TCPAddrFromAddrPort(u.LocalAddr().(*net.UDPAddr).AddrPort())); err != nil {
			u.Close()
			if try == 9 {
				t.Fatal(err)
			}
		}
	}
	ap := u.LocalAddr().(*net.UDPAddr).AddrPort()
	t.Cleanup(func() { u.Close(); l.Close() })
	reply := func(pkt []byte) []byte {
		n.Add(1)
		q, err := dns.ParseQuery(pkt)
		if err != nil {
			return nil
		}
		var as []netip.Addr
		if rcode == 0 {
			as = []netip.Addr{netip.MustParseAddr(addr)}
		}
		return q.Reply(rcode, 60, as)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			k, from, err := u.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			u.WriteToUDPAddrPort(reply(buf[:k]), from)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if pkt, err := readTCPMessage(c); err == nil {
				writeTCPMessage(c, reply(pkt))
			}
			c.Close()
		}
	}()
	return ap, &n
}

// deadUpstream is a port nothing answers on.
func deadUpstream(t *testing.T) netip.AddrPort {
	c, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	ap := c.LocalAddr().(*net.UDPAddr).AddrPort()
	c.Close()
	return ap
}

func firstAddr(t *testing.T, srv netip.AddrPort, name string) string {
	t.Helper()
	_, addrs := query(t, srv, name, dns.TypeA)
	if len(addrs) == 0 {
		return ""
	}
	return addrs[0].String()
}

// Non-mesh names go to the fallback resolvers in order, then to the
// system's own; unreachable fallbacks are skipped for a while.
func TestFallbackOrder(t *testing.T) {
	s, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	google, gq := upstreamAnswering(t, 0, "192.0.2.8")
	cloudflare, _ := upstreamAnswering(t, 0, "192.0.2.1")
	own, oq := upstreamAnswering(t, 0, "192.0.2.53")
	s.SetUpstreams([]netip.AddrPort{own})

	s.SetFallback([]netip.AddrPort{google, cloudflare})
	if got := firstAddr(t, s.Addr(), "example.com"); got != "192.0.2.8" || oq.Load() != 0 {
		t.Fatalf("first fallback: %s (own asked %d times)", got, oq.Load())
	}
	// The first is down: the second answers.
	s.SetFallback([]netip.AddrPort{deadUpstream(t), cloudflare})
	if got := firstAddr(t, s.Addr(), "example.com"); got != "192.0.2.1" {
		t.Fatalf("second fallback: %s", got)
	}
	// SERVFAIL from a fallback: try the next, then the system's own.
	broken, _ := upstreamAnswering(t, dns.RcodeServFail, "")
	s.SetFallback([]netip.AddrPort{broken})
	if got := firstAddr(t, s.Addr(), "example.com"); got != "192.0.2.53" {
		t.Fatalf("after SERVFAIL: %s", got)
	}
	// It answered, so it is not skipped next time.
	before := oq.Load()
	s.SetFallback([]netip.AddrPort{google})
	firstAddr(t, s.Addr(), "example.com")
	if oq.Load() != before {
		t.Fatal("own resolvers asked although the fallback answered")
	}
	// All fallbacks unreachable: the system's own answers, and the
	// fallbacks are skipped until the pause ends.
	dead := deadUpstream(t)
	s.SetFallback([]netip.AddrPort{dead})
	if got := firstAddr(t, s.Addr(), "example.com"); got != "192.0.2.53" {
		t.Fatalf("all fallbacks down: %s", got)
	}
	start := time.Now()
	if got := firstAddr(t, s.Addr(), "example.org"); got != "192.0.2.53" || time.Since(start) > fallbackTimeout {
		t.Fatalf("not skipped: %s after %v", got, time.Since(start))
	}
	// A new fallback list starts fresh.
	g := gq.Load()
	s.SetFallback([]netip.AddrPort{google})
	if got := firstAddr(t, s.Addr(), "example.com"); got != "192.0.2.8" || gq.Load() != g+1 {
		t.Fatalf("new list: %s", got)
	}
	// No fallbacks: the system's own only (the pre-v0.5.0 behavior).
	s.SetFallback(nil)
	if got := firstAddr(t, s.Addr(), "example.com"); got != "192.0.2.53" {
		t.Fatalf("no fallbacks: %s", got)
	}
}

// The stub answers over TCP too, for mesh names and forwarded ones.
func TestTCP(t *testing.T) {
	s, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	up, _ := upstreamAnswering(t, 0, "192.0.2.8")
	s.SetFallback([]netip.AddrPort{up})
	s.Update(&api.NetMap{MeshDomain: "mesh.test", DNS: []api.DNSRecord{{Name: "db.mesh.test", Addr: netip.MustParseAddr("10.96.0.7")}}})
	ask := func(name string) string {
		c, err := net.Dial("tcp", s.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if err := writeTCPMessage(c, dns.BuildQuery(9, name, dns.TypeA)); err != nil {
			t.Fatal(err)
		}
		r, err := readTCPMessage(c)
		if err != nil {
			t.Fatal(err)
		}
		_, addrs, err := dns.ParseAnswers(r)
		if err != nil || len(addrs) == 0 {
			t.Fatalf("%s: %v %v", name, addrs, err)
		}
		return addrs[0].String()
	}
	if got := ask("db.mesh.test"); got != "10.96.0.7" {
		t.Fatalf("mesh over TCP: %s", got)
	}
	if got := ask("example.com"); got != "192.0.2.8" {
		t.Fatalf("forwarded over TCP: %s", got)
	}
}

func TestLocalOnly(t *testing.T) {
	for name, want := range map[string]bool{
		"router": true, "hs123.": true, "printer.local": true, "nas.lan": true, "box.home.arpa": true,
		"db.corp": true, "x.internal": true, "4.3.2.10.in-addr.arpa": true, "1.1.20.172.in-addr.arpa": true,
		"1.1.32.172.in-addr.arpa": false, "8.8.8.8.in-addr.arpa": false, "example.com": false, "www.google.com.": false,
	} {
		if got := LocalOnly(name); got != want {
			t.Errorf("LocalOnly(%q) = %v, want %v", name, got, want)
		}
	}
}

// A record the map gives as an IPv4-mapped IPv6 address is an IPv4 one: it
// answers A queries, and AAAA queries get nothing from it.
func TestMappedRecordsAreIPv4(t *testing.T) {
	s, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.Update(&api.NetMap{MeshDomain: "subspace.example.com", DNS: []api.DNSRecord{
		{Name: "vps.cloud.subspace.example.com", Addr: netip.MustParseAddr("::ffff:10.97.0.2")},
	}})
	if rc, a := query(t, s.Addr(), "vps.cloud.subspace.example.com", dns.TypeA); rc != 0 || len(a) != 1 || a[0].String() != "10.97.0.2" {
		t.Fatalf("A: %d %v", rc, a)
	}
	if rc, a := query(t, s.Addr(), "vps.cloud.subspace.example.com", dns.TypeAAAA); rc != 0 || len(a) != 0 {
		t.Fatalf("AAAA: %d %v", rc, a)
	}
}

// Names the public resolvers don't know, and local names, still resolve
// through the system's own resolvers.
func TestLocalNames(t *testing.T) {
	s, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	public, pq := upstreamAnswering(t, dns.RcodeNXDomain, "")
	own, _ := upstreamAnswering(t, 0, "192.168.1.10")
	s.SetFallback([]netip.AddrPort{public})
	s.SetUpstreams([]netip.AddrPort{own})
	// A LAN name: straight to the system's own, the fallback never asked.
	if got := firstAddr(t, s.Addr(), "nas.lan"); got != "192.168.1.10" || pq.Load() != 0 {
		t.Fatalf("local name: %s (fallback asked %d times)", got, pq.Load())
	}
	// A company-internal name the public resolvers deny: the system's own answers.
	if got := firstAddr(t, s.Addr(), "wiki.example.co.kr"); got != "192.168.1.10" || pq.Load() != 1 {
		t.Fatalf("internal name: %s", got)
	}
	// Neither knows it: NXDOMAIN.
	nx, _ := upstreamAnswering(t, dns.RcodeNXDomain, "")
	s.SetUpstreams([]netip.AddrPort{nx})
	if rc, _ := query(t, s.Addr(), "nope.example.com", dns.TypeA); rc != dns.RcodeNXDomain {
		t.Fatalf("unknown name: rcode %d", rc)
	}
}

// Overrides of outside names (master dns records outside the mesh
// domain) answer for the name and every name under it, before any resolver.
func TestOverride(t *testing.T) {
	s, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	up, uq := upstreamAnswering(t, 0, "192.0.2.1")
	s.SetUpstreams([]netip.AddrPort{up})
	s.SetFallback([]netip.AddrPort{up})
	s.Update(&api.NetMap{MeshDomain: "subspace.example.com", DNS: []api.DNSRecord{
		{Name: "vps.cloud.subspace.example.com", Addr: netip.MustParseAddr("10.97.0.2")},
		{Name: "ad.daum.net", Addr: netip.MustParseAddr("0.0.0.0")},
		{Name: "ad.daum.net", Addr: netip.MustParseAddr("::")},
		{Name: "printer.example.com", Addr: netip.MustParseAddr("192.168.1.9")},
	}})
	addr := s.Addr()
	for _, name := range []string{"ad.daum.net", "display.ad.daum.net", "a.b.ad.daum.net."} {
		if rc, a := query(t, addr, name, dns.TypeA); rc != 0 || len(a) != 1 || a[0].String() != "0.0.0.0" {
			t.Fatalf("%s A: %d %v", name, rc, a)
		}
		if rc, a := query(t, addr, name, dns.TypeAAAA); rc != 0 || len(a) != 1 || a[0].String() != "::" {
			t.Fatalf("%s AAAA: %d %v", name, rc, a)
		}
	}
	// A type it has no answer for: empty, not forwarded.
	if rc, a := query(t, addr, "display.ad.daum.net", 65); rc != 0 || len(a) != 0 {
		t.Fatalf("HTTPS: %d %v", rc, a)
	}
	if rc, a := query(t, addr, "printer.example.com", dns.TypeAAAA); rc != 0 || len(a) != 0 {
		t.Fatalf("v4-only override AAAA: %d %v", rc, a)
	}
	if n := uq.Load(); n != 0 {
		t.Fatalf("overridden names reached the resolvers %d times", n)
	}
	// Parents and siblings of an override are not covered.
	for _, name := range []string{"daum.net", "bad.daum.net", "example.com"} {
		if rc, a := query(t, addr, name, dns.TypeA); rc != 0 || len(a) != 1 || a[0].String() != "192.0.2.1" {
			t.Fatalf("%s should be forwarded: %d %v", name, rc, a)
		}
	}
	// Mesh names keep the mesh rules (two levels below a node: NXDOMAIN).
	if rc, _ := query(t, addr, "a.b.vps.cloud.subspace.example.com", dns.TypeA); rc != dns.RcodeNXDomain {
		t.Fatal("mesh rules changed")
	}
}
