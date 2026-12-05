// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/meshdns"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/dns"
)

// enrolledSession is a test session of a daemon enrolled as "laptop".
func enrolledSession(t *testing.T) (*Daemon, *testSession) {
	t.Helper()
	d := testDaemon(t)
	newMeshPKI(t).enroll(d, "https://hyperspace.example", "laptop", time.Now().Add(7*24*time.Hour))
	return d, newTestSession(t, d)
}

// Every address a map names becomes a route into the tunnel. One outside
// the mesh's ranges is ignored: this node's own, a peer's, or one of two a
// peer has (finding #111).
func TestApplyKeepsToMeshRanges(t *testing.T) {
	d, ts := enrolledSession(t)
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()

	in, out, half := testPeer(t, "db", "10.96.0.9"), testPeer(t, "dns", "8.8.8.8"), testPeer(t, "web", "10.97.3.1")
	in.MeshIP6 = netip.MustParseAddr("fd7a:5ab::9")
	half.MeshIP6 = netip.MustParseAddr("2606:4700:4700::1111")
	lan := testPeer(t, "nas", "192.168.1.10") // private, and not the mesh's
	ts.apply(testMap(1, in, out, half, lan))

	ts.dp.mu.Lock()
	addr, ranges, peers := ts.dp.addr, ts.dp.ranges, ts.dp.peers
	ts.dp.mu.Unlock()
	if addr != testAddr || !slices.Equal(ranges, testRanges) {
		t.Fatalf("address %v, ranges %v; want %v and %v", addr, ranges, testAddr, testRanges)
	}
	got := map[string][]netip.Prefix{}
	for _, p := range peers {
		got[p.PublicKey.String()] = p.AllowedIPs
	}
	want := map[string][]netip.Prefix{
		wgKey(in).String():   {netip.MustParsePrefix("10.96.0.9/32"), netip.MustParsePrefix("fd7a:5ab::9/128")},
		wgKey(half).String(): {netip.MustParsePrefix("10.97.3.1/32")},
	}
	if len(got) != len(want) {
		t.Fatalf("%d peers configured, want %d (those with an address in the mesh): %v", len(got), len(want), got)
	}
	for k, w := range want {
		if !slices.Equal(got[k], w) {
			t.Errorf("peer %s: allowed IPs %v, want %v", k, got[k], w)
		}
	}
	st := d.Status()
	for _, name := range []string{"8.8.8.8", "2606:4700:4700::1111", "192.168.1.10"} {
		if !strings.Contains(st.Error, name) {
			t.Errorf("status error %q doesn't name the ignored address %s", st.Error, name)
		}
	}
	// Nothing that was left out is known to the path selector or the PQ
	// manager either.
	if ts.paths.Has([32]byte(wgKey(out))) || ts.paths.Has([32]byte(wgKey(lan))) {
		t.Error("a peer with no address in the mesh is still a peer of the path selector")
	}

	// This node's own address outside the ranges: not set.
	_, ts2 := enrolledSession(t)
	m := testMap(1, in)
	m.Self.MeshIP4 = netip.MustParseAddr("192.168.0.77")
	ts2.apply(m)
	if n := ts2.dp.called("address"); n != 0 {
		t.Errorf("an address outside the mesh's ranges was set on the interface (%d calls)", n)
	}
	// Ranges that aren't private are no ranges: nothing is in them.
	_, ts3 := enrolledSession(t)
	m = testMap(1, in)
	m.MeshRanges = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("10.96.0.0/7")}
	ts3.apply(m)
	if a, r, p := ts3.dp.called("address"), ts3.dp.called("ranges"), len(ts3.dp.peerKeys()); a != 0 || r != 0 || p != 0 {
		t.Errorf("with no private range in the map: address set %d times, ranges %d times, %d peers; want none of it", a, r, p)
	}
}

func TestFallbackResolvers(t *testing.T) {
	ap := netip.MustParseAddrPort
	m := testMap(1)
	m.DNSUpstreams = []netip.AddrPort{
		ap("8.8.8.8:53"),
		ap("127.0.0.1:53"),               // this machine: the stub itself, or anyone
		ap("[::1]:53"),                   //
		ap("0.0.0.0:53"),                 // unspecified
		ap("10.96.0.53:53"),              // inside the mesh
		ap("[fd7a:5ab::53]:53"),          //
		ap("[::ffff:10.96.0.53]:53"),     // the same, mapped
		ap("224.0.0.251:5353"),           // multicast
		ap("1.1.1.1:0"),                  // no port
		ap("[fe80::1%en0]:53"),           // a zone
		ap("192.168.1.1:53"),             // private, not the mesh's: a LAN resolver
		ap("[2606:4700:4700::1111]:853"), //
		ap("8.8.8.8:53"),                 // twice
		{},
	}
	want := []netip.AddrPort{ap("8.8.8.8:53"), ap("192.168.1.1:53"), ap("[2606:4700:4700::1111]:853")}
	if got := fallbackResolvers(m); !slices.Equal(got, want) {
		t.Fatalf("fallback resolvers: got %v, want %v", got, want)
	}
}

// localResolver is a resolver of the "local network" that answers every
// query with 192.0.2.1.
func localResolver(t *testing.T) netip.AddrPort {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if q, err := dns.ParseQuery(buf[:n]); err == nil {
				c.WriteToUDPAddrPort(q.Reply(dns.RcodeSuccess, 60, []netip.Addr{netip.MustParseAddr("192.0.2.1")}), from)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

// resolve asks the stub for name's A record.
func resolve(t *testing.T, stub netip.AddrPort, name string) (rcode int, addrs []netip.Addr) {
	t.Helper()
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(stub))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(dns.BuildQuery(77, name, dns.TypeA))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no answer for %s: %v", name, err)
	}
	if rcode, addrs, err = dns.ParseAnswers(buf[:n]); err != nil {
		t.Fatal(err)
	}
	return rcode, addrs
}

// Failed closed, the short names the last live map made resolvable are
// answered NXDOMAIN by the stub, not asked of the local network's resolver
// (finding #111); a live map lets them through again.
func TestClosedNamesWhileFailedClosed(t *testing.T) {
	_, ts := enrolledSession(t)
	stub, err := meshdns.Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ts.dns = stub
	ts.hook.upstreams = []netip.AddrPort{localResolver(t)}
	local, mesh := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("10.96.0.9")

	live := testMap(1, testPeer(t, "db", "10.96.0.9"))
	live.DNS = []api.DNSRecord{{Name: "db.core." + meshDomain, Addr: mesh}}
	check := func(when, name string, wantCode int, want netip.Addr) {
		t.Helper()
		code, addrs := resolve(t, stub.Addr(), name)
		if code != wantCode || (want.IsValid() && !slices.Contains(addrs, want)) || (!want.IsValid() && len(addrs) != 0) {
			t.Errorf("%s: %s answered rcode %d %v, want rcode %d %v", when, name, code, addrs, wantCode, want)
		}
	}
	ts.apply(live)
	check("live", "db.core."+meshDomain, dns.RcodeSuccess, mesh)
	check("live", "db", dns.RcodeSuccess, local) // a bare name is the local network's
	check("live", "printer", dns.RcodeSuccess, local)

	for _, c := range []struct {
		when   string
		closed *api.NetMap
	}{
		{"lease over", closedMap(live, time.Now())},
		{"quarantined", func() *api.NetMap { q := testMap(2); q.Quarantined = true; return q }()},
	} {
		ts.apply(c.closed)
		check(c.when, "db.core."+meshDomain, dns.RcodeNXDomain, netip.Addr{})
		check(c.when, "db", dns.RcodeNXDomain, netip.Addr{})
		check(c.when, "printer", dns.RcodeSuccess, local) // never a mesh name: the local network's still
		live.Version += 2
		live.Issued = time.Now()
		ts.apply(live)
		check("live again after "+c.when, "db", dns.RcodeSuccess, local)
		check("live again after "+c.when, "db.core."+meshDomain, dns.RcodeSuccess, mesh)
	}

	// A map kept from the last run whose lease is over: its names are
	// closed from the start.
	d2, ts2 := enrolledSession(t)
	stub2, err := meshdns.Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ts2.dns = stub2
	ts2.hook.upstreams = ts.hook.upstreams
	pki := newMeshPKI(t)
	d2.mu.Lock()
	d2.st.CoordinatorKey = pki.pub
	d2.mu.Unlock()
	ts2.key = pki.pub
	old := testMap(7, testPeer(t, "db", "10.96.0.9"))
	old.DNS, old.LeaseExpires = live.DNS, time.Now().Add(-time.Minute)
	ts2.applyStored(pki.sign(old))
	if n := len(ts2.dp.peerKeys()); n != 0 {
		t.Fatalf("%d peers configured from a stored map whose lease is over", n)
	}
	code, addrs := resolve(t, stub2.Addr(), "db")
	if code != dns.RcodeNXDomain || len(addrs) != 0 {
		t.Errorf("after a restart with the lease over: db answered rcode %d %v, want NXDOMAIN", code, addrs)
	}
}

// A mesh range or address that couldn't be routed to the tunnel is in the
// status, not only in the log.
func TestStatusShowsFailedRoutes(t *testing.T) {
	d, ts := enrolledSession(t)
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	ts.apply(testMap(1))
	if st := d.Status(); len(st.RouteErrors) != 0 {
		t.Fatalf("route errors with every route in place: %v", st.RouteErrors)
	}
	ts.dp.mu.Lock()
	ts.dp.routes = []*datapath.RouteError{{Prefix: testRanges[0], Interface: "utun-test", Err: errors.New("file exists")}}
	ts.dp.mu.Unlock()
	st := d.Status()
	if len(st.RouteErrors) != 1 || !strings.Contains(st.RouteErrors[0], "10.96.0.0/12") || !strings.Contains(st.RouteErrors[0], "file exists") {
		t.Fatalf("route errors %v, want the range that isn't routed and why", st.RouteErrors)
	}
}

// A mesh address belongs to one node: peers that the map gives another
// node's address (a peer's, or this node's own) are left out, and status
// says so.
func TestApplyLeavesOutSharedMeshAddresses(t *testing.T) {
	d, ts := enrolledSession(t)
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()

	ok := testPeer(t, "db", "10.96.0.9")
	a, b := testPeer(t, "web", "10.97.3.1"), testPeer(t, "web2", "10.97.3.2")
	b.MeshIP6 = netip.MustParseAddr("fd7a:5ab::3")
	a.MeshIP6 = b.MeshIP6 // the IPv6 address shared
	me := testPeer(t, "me", testAddr.String())
	ts.apply(testMap(1, ok, a, b, me))

	keys := ts.dp.peerKeys()
	if len(keys) != 1 || keys[0] != wgKey(ok) {
		t.Fatalf("configured peers %v, want only %v", keys, wgKey(ok))
	}
	st := d.Status()
	for _, id := range []string{"web", "web2", "me"} {
		if !strings.Contains(st.Error, "peer "+id+"'s address") {
			t.Errorf("status error %q doesn't name peer %s", st.Error, id)
		}
	}
}
