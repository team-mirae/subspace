// SPDX-License-Identifier: BSD-2-Clause

package meshdns

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/dns"
)

// fast are limits that keep the timing tests short: resolvers get 400 ms,
// the next is asked after 100 ms, and a pause lasts 300 ms.
var fast = limits{queries: maxForwarding, tcpConns: maxConns, raceDelay: 100 * time.Millisecond,
	fallbackTimeout: 400 * time.Millisecond, ownTimeout: 800 * time.Millisecond, fallbackPause: 300 * time.Millisecond}

func stub(t *testing.T, l limits) *Server {
	t.Helper()
	s, err := listen(netip.MustParseAddrPort("127.0.0.1:0"), nil, l)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.Update(testMapForStub())
	return s
}

func testMapForStub() *api.NetMap {
	return &api.NetMap{MeshDomain: "mesh.test", SearchDomains: []string{"core.mesh.test"},
		DNS: []api.DNSRecord{{Name: "db.core.mesh.test", Addr: netip.MustParseAddr("10.96.0.7")}}}
}

// resolver is an upstream whose behaviour a test can change as it goes.
type resolver struct {
	addr   netip.AddrPort
	hits   atomic.Int64 // queries received (probes included)
	probes atomic.Int64 // of those, questions for the root
	silent atomic.Bool  // receive, never answer
	delay  atomic.Int64 // answer after this long (ns)
	bogus  atomic.Bool  // send a datagram with another id before the answer
	rcode  atomic.Int64
	answer string
}

func newResolver(t *testing.T, answer string) *resolver {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	r := &resolver{addr: c.LocalAddr().(*net.UDPAddr).AddrPort(), answer: answer}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			q, err := dns.ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			r.hits.Add(1)
			if q.Name == "" {
				r.probes.Add(1)
			}
			if r.silent.Load() {
				continue
			}
			reply := q.Reply(int(r.rcode.Load()), 60, nil)
			if r.rcode.Load() == dns.RcodeSuccess {
				reply = q.Reply(dns.RcodeSuccess, 60, []netip.Addr{netip.MustParseAddr(r.answer)})
			}
			go func() {
				time.Sleep(time.Duration(r.delay.Load()))
				if r.bogus.Load() {
					other := append([]byte(nil), reply...)
					other[0] ^= 0xff
					other[len(other)-1] ^= 0xff // and another address
					c.WriteToUDPAddrPort(other, from)
				}
				c.WriteToUDPAddrPort(reply, from)
			}()
		}
	}()
	return r
}

// ask sends one query and returns the answer's first address ("" if none),
// its rcode and how long it took.
func ask(t *testing.T, s *Server, name string) (string, int, time.Duration) {
	t.Helper()
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(s.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	start := time.Now()
	c.Write(dns.BuildQuery(0x1234, name, dns.TypeA))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("%s: no answer: %v", name, err)
	}
	took := time.Since(start)
	rc, addrs, err := dns.ParseAnswers(buf[:n])
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(addrs) == 0 {
		return "", rc, took
	}
	return addrs[0].String(), rc, took
}

func waitUntil(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 400 {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// Four fallbacks that never answer (a network that drops queries to public
// resolvers): they are raced, not each given its whole timeout in turn, and
// after that no client waits for them again, not after the pause either.
// The stub probes them itself and uses them again once they answer (P9).
func TestSilentFallbacksAreRacedThenProbed(t *testing.T) {
	s := stub(t, fast)
	var fb []*resolver
	var addrs []netip.AddrPort
	for range 4 {
		r := newResolver(t, "192.0.2.8")
		r.silent.Store(true)
		fb, addrs = append(fb, r), append(addrs, r.addr)
	}
	own := newResolver(t, "192.0.2.53")
	s.SetFallback(addrs)
	s.SetUpstreams([]netip.AddrPort{own.addr})

	// The first lookup: all four asked within three delays, and the list
	// gets one timeout in all; then the system's own. In sequence it took
	// four timeouts.
	got, _, took := ask(t, s, "www.example.org")
	if got != "192.0.2.53" || took < fast.fallbackTimeout || took > fast.fallbackTimeout+250*time.Millisecond {
		t.Fatalf("first lookup: %q after %v (raced: about %v; in sequence: %v)", got, took, fast.fallbackTimeout, 4*fast.fallbackTimeout)
	}
	for i, r := range fb {
		if r.hits.Load() == 0 {
			t.Fatalf("fallback %d was never asked", i)
		}
	}
	// Right after: straight to the system's own.
	if got, _, took := ask(t, s, "www.example.net"); got != "192.0.2.53" || took > fast.raceDelay {
		t.Fatalf("second lookup: %q after %v", got, took)
	}
	// Each silent resolver got a probe of the stub's own, not a client's query.
	waitUntil(t, "the probes", func() bool { return fb[0].probes.Load() >= 1 && fb[3].probes.Load() >= 1 })

	// The pause is over and they are still silent: the client doesn't wait
	// to find that out (it used to: every 30 s a lookup took 6 s again).
	time.Sleep(fast.fallbackPause + fast.fallbackTimeout + 100*time.Millisecond)
	before := fb[0].hits.Load() - fb[0].probes.Load()
	for i := range 3 {
		if got, _, took := ask(t, s, "www.example.com"); got != "192.0.2.53" || took > fast.raceDelay {
			t.Fatalf("lookup %d after the pause: %q after %v", i, got, took)
		}
	}
	if after := fb[0].hits.Load() - fb[0].probes.Load(); after != before {
		t.Fatalf("a client's query went to a resolver that hasn't answered since it was paused (%d more)", after-before)
	}
	waitUntil(t, "a second probe", func() bool { return fb[0].probes.Load() >= 2 })

	// They answer again: a probe finds out, and lookups return to them.
	for _, r := range fb {
		r.silent.Store(false)
	}
	waitUntil(t, "the fallbacks to be used again", func() bool {
		got, _, _ := ask(t, s, "www.example.com")
		return got == "192.0.2.8"
	})
}

// One fallback is down, the next is fine: the second answers after one
// delay, and once that has happened twice the first is left out, so
// lookups stop paying the delay.
func TestSlowFallbackIsLeftOut(t *testing.T) {
	s := stub(t, fast)
	down, up := newResolver(t, "192.0.2.8"), newResolver(t, "192.0.2.1")
	down.silent.Store(true)
	s.SetFallback([]netip.AddrPort{down.addr, up.addr})
	for i := range strikeOut {
		got, _, took := ask(t, s, "www.example.org")
		if got != "192.0.2.1" || took < fast.raceDelay || took > fast.raceDelay+200*time.Millisecond {
			t.Fatalf("lookup %d: %q after %v, want the second resolver after about %v", i, got, took, fast.raceDelay)
		}
	}
	asked := down.hits.Load()
	got, _, took := ask(t, s, "www.example.org")
	if got != "192.0.2.1" || took >= fast.raceDelay {
		t.Fatalf("after %d slow answers: %q after %v, want the second resolver at once", strikeOut, got, took)
	}
	if down.hits.Load() != asked {
		t.Fatal("the resolver that was left out was asked a client's query")
	}
	// A resolver that is only slow now and then is not left out: one
	// answer clears its count.
	s2 := stub(t, fast)
	slowish, other := newResolver(t, "192.0.2.8"), newResolver(t, "192.0.2.1")
	s2.SetFallback([]netip.AddrPort{slowish.addr, other.addr})
	for range 3 {
		slowish.delay.Store(int64(2 * fast.raceDelay))
		if got, _, _ := ask(t, s2, "www.example.org"); got != "192.0.2.1" {
			t.Fatalf("slow first resolver: %q", got)
		}
		slowish.delay.Store(0)
		time.Sleep(3 * fast.raceDelay) // its late answer is not waited for
		if got, _, took := ask(t, s2, "www.example.org"); got != "192.0.2.8" || took >= fast.raceDelay {
			t.Fatalf("the first resolver, quick again: %q after %v", got, took)
		}
	}
}

// A datagram with another id from the resolver's address is not its
// answer and not its failure: the stub keeps reading, and the real answer
// that follows is used (finding #126). The next resolver is not needed.
func TestOtherIDIsNotTheAnswer(t *testing.T) {
	s := stub(t, fast)
	first, second := newResolver(t, "192.0.2.8"), newResolver(t, "192.0.2.1")
	first.bogus.Store(true)
	s.SetFallback([]netip.AddrPort{first.addr, second.addr})
	for range 5 {
		if got, rc, _ := ask(t, s, "www.example.org"); got != "192.0.2.8" || rc != dns.RcodeSuccess {
			t.Fatalf("answer %q rcode %d, want the first resolver's real answer", got, rc)
		}
	}
	if n := second.hits.Load(); n != 0 {
		t.Fatalf("the second resolver was asked %d times: the first was given up on a stray datagram", n)
	}
}

// The system's own resolvers are raced too, and stay in use even when none
// of them has been answering: there is nothing after them.
func TestOwnResolversRaced(t *testing.T) {
	s := stub(t, fast)
	down, up := newResolver(t, "192.0.2.52"), newResolver(t, "192.0.2.53")
	down.silent.Store(true)
	s.SetUpstreams([]netip.AddrPort{down.addr, up.addr})
	if got, _, took := ask(t, s, "printer.lan"); got != "192.0.2.53" || took > fast.raceDelay+200*time.Millisecond {
		t.Fatalf("second own resolver: %q after %v", got, took)
	}
	// Both silent: SERVFAIL, and the next query still asks them.
	up.silent.Store(true)
	if _, rc, _ := ask(t, s, "printer.lan"); rc != dns.RcodeServFail {
		t.Fatalf("no resolver answers: rcode %d", rc)
	}
	before := up.hits.Load() - up.probes.Load()
	up.silent.Store(false)
	down.silent.Store(false)
	if got, rc, _ := ask(t, s, "printer.lan"); rc != dns.RcodeSuccess || got == "" {
		t.Fatalf("own resolvers back: %q rcode %d", got, rc)
	}
	if up.hits.Load()-up.probes.Load() == before && down.hits.Load() == 0 {
		t.Fatal("paused own resolvers were not asked although there is no other")
	}
}

// A name under the mesh domain never reaches a resolver, whatever it is and
// however it is asked: known or not, any type, over UDP or TCP, with the
// resolvers answering, silent or paused.
func TestMeshNamesAreNeverForwarded(t *testing.T) {
	s := stub(t, fast)
	fb, own := newResolver(t, "192.0.2.8"), newResolver(t, "192.0.2.53")
	s.SetFallback([]netip.AddrPort{fb.addr})
	s.SetUpstreams([]netip.AddrPort{own.addr})
	names := []string{"db.core.mesh.test", "DB.Core.Mesh.Test.", "grafana.db.core.mesh.test", "nope.core.mesh.test",
		"a.b.db.core.mesh.test", "core.mesh.test", "mesh.test", "hidden.vault.mesh.test"}
	askAll := func() {
		t.Helper()
		for _, name := range names {
			for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeNS, 16 /* TXT */, 255 /* ANY */} {
				c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(s.Addr()))
				if err != nil {
					t.Fatal(err)
				}
				c.SetDeadline(time.Now().Add(3 * time.Second))
				c.Write(dns.BuildQuery(7, name, typ))
				buf := make([]byte, 1500)
				if _, err := c.Read(buf); err != nil {
					t.Fatalf("%s type %d: %v", name, typ, err)
				}
				c.Close()
			}
			if s.answer(dns.BuildQuery(8, name, dns.TypeA), true) == nil {
				t.Fatalf("%s over TCP: no answer", name)
			}
		}
	}
	askAll()
	fb.silent.Store(true)
	if _, rc, _ := ask(t, s, "www.example.org"); rc != dns.RcodeSuccess { // pauses the fallback; the own resolver answers
		t.Fatalf("outside name: rcode %d", rc)
	}
	askAll()
	if n := fb.hits.Load() - fb.probes.Load(); n != 1 {
		t.Fatalf("the fallback resolver got %d queries, want only the outside name", n)
	}
	if n := own.hits.Load(); n != 1 {
		t.Fatalf("the system's own resolver got %d queries, want only the outside name", n)
	}
	// The names the map does have are answered all along.
	if got, _, _ := ask(t, s, "db.core.mesh.test"); got != "10.96.0.7" {
		t.Fatalf("known mesh name: %q", got)
	}
}

// Failed closed, the short names the last map made resolvable are answered
// NXDOMAIN, not forwarded to the system's resolvers (finding #111); mesh
// names are never forwarded, closed or not.
func TestClosedNames(t *testing.T) {
	s := stub(t, fast)
	own := newResolver(t, "192.0.2.66") // whoever answers on the local network
	fb := newResolver(t, "192.0.2.8")
	s.SetUpstreams([]netip.AddrPort{own.addr})
	s.SetFallback([]netip.AddrPort{fb.addr})

	m := &api.NetMap{MeshDomain: "mesh.test", SearchDomains: []string{"core.mesh.test", "Cloud.Mesh.Test."},
		DNS: []api.DNSRecord{
			{Name: "db.core.mesh.test", Addr: netip.MustParseAddr("10.96.0.7")},
			{Name: "DB.core.mesh.test", Addr: netip.MustParseAddr("fd7a::7")},
			{Name: "web.cloud.mesh.test", Addr: netip.MustParseAddr("10.97.0.3")},
			{Name: "grafana.web.cloud.mesh.test", Addr: netip.MustParseAddr("10.97.0.3")}, // two labels under a zone
			{Name: "edge1.edge.mesh.test", Addr: netip.MustParseAddr("10.98.0.2")},        // not a search domain
			{Name: "ad.example.net", Addr: netip.MustParseAddr("0.0.0.0")},                // an override
		}}
	short := ShortNames(m)
	if len(short) != 2 || short[0] != "db" || short[1] != "web" {
		t.Fatalf("short names %q", short)
	}

	// The node fails closed: the mesh domain stays, its names go.
	closed := *m
	closed.DNS = nil
	s.Update(&closed)
	s.SetClosedNames(short)
	for _, name := range []string{"db", "DB.", "web"} {
		if got, rc, _ := ask(t, s, name); rc != dns.RcodeNXDomain || got != "" {
			t.Fatalf("%s while failed closed: %q rcode %d, want NXDOMAIN", name, got, rc)
		}
	}
	if got, rc, _ := ask(t, s, "db.core.mesh.test"); rc != dns.RcodeNXDomain || got != "" {
		t.Fatalf("a mesh name while failed closed: %q rcode %d", got, rc)
	}
	if own.hits.Load() != 0 || fb.hits.Load() != 0 {
		t.Fatalf("mesh names reached resolvers while failed closed (own %d, fallback %d)", own.hits.Load(), fb.hits.Load())
	}
	// Other single labels are the local network's, as before.
	if got, _, _ := ask(t, s, "printer"); got != "192.0.2.66" {
		t.Fatalf("another short name: %q", got)
	}

	// A live map again: the names resolve in the mesh, and the bare name is
	// the local network's business once more.
	s.Update(m)
	s.SetClosedNames(nil)
	if got, _, _ := ask(t, s, "db.core.mesh.test"); got != "10.96.0.7" {
		t.Fatalf("mesh name with a live map: %q", got)
	}
	if got, _, _ := ask(t, s, "db"); got != "192.0.2.66" {
		t.Fatalf("short name with a live map: %q", got)
	}
	// Only single labels can be closed: nothing else is taken from the resolvers.
	s.SetClosedNames([]string{"www.example.org", "", "."})
	if got, _, _ := ask(t, s, "www.example.org"); got != "192.0.2.8" {
		t.Fatalf("a full name was closed: %q", got)
	}
}

// The stub listens on TCP as well as UDP or not at all (finding #64): with
// the TCP port in someone else's hands it would answer UDP only, and
// clients that retry over TCP would be asking whoever holds the port.
func TestListenNeedsTCP(t *testing.T) {
	squatter, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer squatter.Close()
	addr := squatter.Addr().(*net.TCPAddr).AddrPort()
	if s, err := Listen(addr, nil); err == nil {
		s.Close()
		t.Fatalf("listening on %v although its TCP port is taken", addr)
	}
	// And the UDP port was not kept.
	u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatalf("the UDP port was left bound: %v", err)
	}
	u.Close()

	// A second address that can't be had on TCP is refused; the first works on.
	s := stub(t, fast)
	if err := s.AddListener(addr); err == nil {
		t.Fatal("AddListener took an address whose TCP port is taken")
	}
	if s.Listening(addr) {
		t.Fatal("the refused address counts as listening")
	}
	if got, _, _ := ask(t, s, "db.core.mesh.test"); got != "10.96.0.7" {
		t.Fatalf("after a refused listener: %q", got)
	}
	// Both protocols answer on every address it did take.
	other, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	free := other.LocalAddr().(*net.UDPAddr).AddrPort()
	other.Close()
	if err := s.AddListener(free); err != nil {
		t.Skipf("port %v was taken meanwhile: %v", free, err)
	}
	c, err := net.Dial("tcp", free.String())
	if err != nil {
		t.Fatalf("no TCP on the second address: %v", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	writeTCPMessage(c, dns.BuildQuery(5, "db.core.mesh.test", dns.TypeA))
	r, err := readTCPMessage(c)
	if _, a, perr := dns.ParseAnswers(r); err != nil || perr != nil || len(a) != 1 {
		t.Fatalf("TCP answer on the second address: %v %v %v", a, err, perr)
	}
}

// Local clients can't make the stub hold more than a fixed number of
// forwarded queries and TCP connections (finding #64). Names it answers
// itself are not affected.
func TestForwardingIsBounded(t *testing.T) {
	l := fast
	l.queries, l.tcpConns, l.ownTimeout = 3, 2, 700*time.Millisecond
	s := stub(t, l)
	slow := newResolver(t, "192.0.2.53")
	slow.silent.Store(true)
	s.SetUpstreams([]netip.AddrPort{slow.addr})

	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(s.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := range 20 {
		c.Write(dns.BuildQuery(uint16(100+i), "printer.lan", dns.TypeA))
	}
	waitUntil(t, "the flood to be read", func() bool { return s.dropped.Load() >= 17 })
	if n := len(s.forwarding); n != 3 {
		t.Fatalf("%d forwarded queries in progress, want the limit of 3", n)
	}
	if n := slow.hits.Load(); n > 3 {
		t.Fatalf("%d queries reached the resolver, want at most 3", n)
	}
	// Mesh names are answered meanwhile.
	if got, _, took := ask(t, s, "db.core.mesh.test"); got != "10.96.0.7" || took > 200*time.Millisecond {
		t.Fatalf("mesh name during a flood: %q after %v", got, took)
	}
	// When the slow ones are done there is room again.
	slow.silent.Store(false)
	waitUntil(t, "the slots to free up", func() bool { return len(s.forwarding) == 0 })
	if got, _, _ := ask(t, s, "printer.lan"); got != "192.0.2.53" {
		t.Fatalf("after the flood: %q", got)
	}

	// TCP: two connections may be open; a third is closed at once.
	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", s.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(3 * time.Second))
		return c
	}
	works := func(c net.Conn) bool {
		if writeTCPMessage(c, dns.BuildQuery(9, "db.core.mesh.test", dns.TypeA)) != nil {
			return false
		}
		_, err := readTCPMessage(c)
		return err == nil
	}
	a, b := dial(), dial()
	if !works(a) || !works(b) {
		t.Fatal("the first two connections don't work")
	}
	if third := dial(); works(third) {
		t.Fatal("a third connection was served")
	}
	a.Close()
	waitUntil(t, "a connection slot", func() bool { return len(s.conns) < 2 })
	if !works(dial()) {
		t.Fatal("no room after a connection closed")
	}
}

// A resolver is asked under an id of the stub's own, another for each query,
// over UDP and TCP; the answer the asker gets has the id it asked with.
func TestForwardedUnderAnotherID(t *testing.T) {
	const asked = 0x1234
	var uc *net.UDPConn
	var tl *net.TCPListener
	for range 20 { // (a port that is free for both)
		var err error
		if uc, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
			t.Fatal(err)
		}
		if tl, err = net.ListenTCP("tcp", net.TCPAddrFromAddrPort(uc.LocalAddr().(*net.UDPAddr).AddrPort())); err == nil {
			break
		}
		uc.Close()
	}
	if tl == nil {
		t.Fatal("no port is free for UDP and TCP")
	}
	defer uc.Close()
	defer tl.Close()
	ids := map[string]chan uint16{"udp": make(chan uint16, 100), "tcp": make(chan uint16, 100)}
	answer := func(network string, pkt []byte) []byte {
		q, err := dns.ParseQuery(pkt)
		if err != nil || q.Name == "" {
			return nil
		}
		ids[network] <- binary.BigEndian.Uint16(pkt)
		return q.Reply(dns.RcodeSuccess, 60, []netip.Addr{netip.MustParseAddr("192.0.2.8")})
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := uc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			uc.WriteToUDPAddrPort(answer("udp", buf[:n]), from)
		}
	}()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			if m, err := readTCPMessage(c); err == nil {
				writeTCPMessage(c, answer("tcp", m))
			}
			c.Close()
		}
	}()
	s := stub(t, fast)
	s.SetFallback([]netip.AddrPort{uc.LocalAddr().(*net.UDPAddr).AddrPort()})

	const n = 4
	for network, seen := range ids {
		used := map[uint16]bool{}
		for i := range n {
			c, err := net.Dial(network, s.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			q := dns.BuildQuery(asked, fmt.Sprintf("www%d.example.org", i), dns.TypeA)
			var r []byte
			if network == "tcp" {
				if err = writeTCPMessage(c, q); err == nil {
					r, err = readTCPMessage(c)
				}
			} else if _, err = c.Write(q); err == nil {
				b := make([]byte, 4096)
				var k int
				k, err = c.Read(b)
				r = b[:k]
			}
			if err != nil || !dns.AnswersQuery(r, q) {
				t.Fatalf("%s: the answer %x is not one to the query %x: %v", network, r, q, err)
			}
			used[<-seen] = true
		}
		// (Two of them can be the same by chance, or one the asker's. Not all.)
		if len(used) < 2 {
			t.Errorf("%s: %d queries were forwarded under the ids %v", network, n, used)
		}
	}
}

// Reading a resolver's answer takes a pooled buffer, not a new 64 KiB one
// per query (P9).
func TestExchangePoolsBuffers(t *testing.T) {
	up := newResolver(t, "192.0.2.8")
	query := dns.BuildQuery(7, "www.example.org", dns.TypeA)
	for range 20 { // warm the pool
		if exchange(context.Background(), query, up.addr, time.Second, false) == nil {
			t.Fatal("no answer")
		}
	}
	const n = 200
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range n {
		if exchange(context.Background(), query, up.addr, time.Second, false) == nil {
			t.Fatal("no answer")
		}
	}
	runtime.ReadMemStats(&after)
	// A few hundred bytes each normally. Under the race detector sync.Pool
	// drops a quarter of what is put back, which makes it about 16 KiB.
	if per := (after.TotalAlloc - before.TotalAlloc) / n; per > 40<<10 {
		t.Fatalf("%d bytes allocated per forwarded query (the resolver's side included); a 64 KiB buffer each?", per)
	}
}

// With a resolver filter set (the node sends its internet traffic through
// an exit node), a resolver the filter refuses is sent nothing: no query
// for an outside name, none for a name only the local network could know,
// and no probe. A name no allowed resolver answers is SERVFAIL. Mesh names
// are answered as ever, and without the filter everything is as before.
func TestResolverFilter(t *testing.T) {
	s := stub(t, fast)
	through, beside := newResolver(t, "192.0.2.8"), newResolver(t, "192.0.2.9")
	lan := newResolver(t, "192.0.2.53")
	s.SetFallback([]netip.AddrPort{beside.addr, through.addr})
	s.SetUpstreams([]netip.AddrPort{lan.addr})
	s.SetResolverFilter(func(u netip.AddrPort) bool { return u == through.addr })

	if got, rc, _ := ask(t, s, "example.com"); rc != dns.RcodeSuccess || got != "192.0.2.8" {
		t.Fatalf("through the allowed resolver: %q rcode %d", got, rc)
	}
	// The allowed one doesn't know the name: the others are still not asked.
	through.rcode.Store(dns.RcodeNXDomain)
	if _, rc, _ := ask(t, s, "intranet.example.com"); rc != dns.RcodeNXDomain {
		t.Fatalf("a name the allowed resolver doesn't know: rcode %d", rc)
	}
	if _, rc, _ := ask(t, s, "printer.lan"); rc != dns.RcodeServFail {
		t.Fatalf("a local-only name: rcode %d", rc)
	}
	through.silent.Store(true)
	if _, rc, _ := ask(t, s, "example.org"); rc != dns.RcodeServFail {
		t.Fatalf("no allowed resolver answers: rcode %d", rc)
	}
	if got, rc, _ := ask(t, s, "db.core.mesh.test"); rc != dns.RcodeSuccess || got != "10.96.0.7" {
		t.Fatalf("a mesh name: %q rcode %d", got, rc)
	}
	time.Sleep(2 * fast.fallbackPause) // long enough for a probe to have gone out
	ask(t, s, "example.net")
	time.Sleep(50 * time.Millisecond)
	if n := beside.hits.Load() + lan.hits.Load(); n != 0 {
		t.Fatalf("%d queries reached resolvers the filter refuses", n)
	}

	// No filter: the fallbacks in order, then the system's own.
	s.SetResolverFilter(nil)
	if got, rc, _ := ask(t, s, "example.com"); rc != dns.RcodeSuccess || got != "192.0.2.9" {
		t.Fatalf("without the filter: %q rcode %d", got, rc)
	}
	if got, rc, _ := ask(t, s, "printer.lan"); rc != dns.RcodeSuccess || got != "192.0.2.53" {
		t.Fatalf("a local-only name without the filter: %q rcode %d", got, rc)
	}
}

// hostileAnswer is an answer to query of nearly 64 KiB made to cost its
// reader: one TXT record whose data holds a chain of name parts, each
// ending in a pointer to the one before, then as many A records as fit
// (or as records says) whose owner is a two-byte pointer to the chain.
// parts are the labels in each part of the chain.
func hostileAnswer(query []byte, records int, parts ...int) []byte {
	b := make([]byte, 12, 65535)
	copy(b, query[:2])
	b[2], b[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(b[4:], 1)
	b = append(b, query[12:]...)
	b = append(b, 0, 0, 16, 0, 1, 0, 0, 0, 0)
	lenAt := len(b)
	b = append(b, 0, 0)
	start, prev := len(b), -1
	for _, n := range parts {
		at := len(b)
		for range n {
			b = append(b, 1, 'a')
		}
		if prev < 0 {
			b = append(b, 0)
		} else {
			b = append(b, 0xc0|byte(prev>>8), byte(prev))
		}
		prev = at
	}
	binary.BigEndian.PutUint16(b[lenAt:], uint16(len(b)-start))
	n := 1
	for len(b)+16 <= 65535 && n < records {
		b = append(b, 0xc0|byte(prev>>8), byte(prev), 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1)
		n++
	}
	binary.BigEndian.PutUint16(b[6:], uint16(n))
	return b
}

// What an outside resolver's answer costs the stub to check is bounded by
// the stub, not chosen by the resolver: an answer made of
// thousands of records whose names are each a pointer into a chain of
// thousands of bytes took 140 ms and 170 MiB, and is now refused at its
// first such name; so is one with more records than dns.MaxRecords; and
// the most an answer within the bounds can cost is small.
func TestHostileAnswerIsCheapToRefuse(t *testing.T) {
	s := stub(t, fast)
	var recs []api.DNSRecord
	for i := range 60 {
		recs = append(recs, api.DNSRecord{Name: fmt.Sprintf("n%d.core.mesh.test", i), Addr: netip.MustParseAddr("10.96.0.7")})
	}
	s.Update(&api.NetMap{MeshDomain: "mesh.test", SearchDomains: []string{"core.mesh.test"}, DNS: recs})
	query := dns.BuildQuery(1, "www.example.org", dns.TypeA)
	cost := func(resp []byte) (local bool, bytes uint64, took time.Duration) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		local = s.claimsLocal(resp)
		took = time.Since(start)
		runtime.ReadMemStats(&after)
		return local, after.TotalAlloc - before.TotalAlloc, took
	}
	for name, c := range map[string]struct {
		resp  []byte
		local bool
	}{
		"the audit's answer":                          {hostileAnswer(query, 1<<16, 127, 126, 126, 126, 126, 126, 126, 126), true},
		"names of 2,000 bytes through eight pointers": {hostileAnswer(query, dns.MaxRecords, 127, 126, 126, 126, 126, 126, 126, 126), true},
		"more records than are read":                  {hostileAnswer(query, dns.MaxRecords+1, 27, 100), true},
		"the most that is read":                       {hostileAnswer(query, dns.MaxRecords, 27, 100), false},
	} {
		if !dns.AnswersQuery(c.resp, query) {
			t.Fatalf("%s: not taken as the answer", name)
		}
		local, bytes, took := cost(c.resp)
		t.Logf("%s (%d bytes): %v, %d KiB allocated", name, len(c.resp), took, bytes>>10)
		if local != c.local {
			t.Errorf("%s: refused %v, want %v", name, local, c.local)
		}
		if bytes > 1<<20 {
			t.Errorf("%s: %d KiB allocated to check one answer", name, bytes>>10)
		}
	}
}
