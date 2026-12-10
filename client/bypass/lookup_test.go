// SPDX-License-Identifier: BSD-2-Clause

package bypass

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/dns"
)

// testResolver answers on loopback: every A question with v4, every AAAA
// question with v6 (rcode: not at all, with that code), and counts.
func testResolver(t *testing.T, rcode int, v4, v6 string) (netip.AddrPort, *atomic.Int32) {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			asked.Add(1)
			q, err := dns.ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			var addrs []netip.Addr
			if a := map[uint16]string{dns.TypeA: v4, dns.TypeAAAA: v6}[q.Type]; a != "" && rcode == dns.RcodeSuccess {
				addrs = []netip.Addr{netip.MustParseAddr(a)}
			}
			c.WriteToUDPAddrPort(q.Reply(rcode, 60, addrs), from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort(), &asked
}

// set puts the package in the state of a daemon whose sockets are pinned
// (or not) and whose own lookups ask ups, without pinning anything.
func set(t *testing.T, active bool, ups ...netip.AddrPort) {
	t.Helper()
	mu.Lock()
	wasOn, was := on, resolvers
	on, resolvers = active, func() []netip.AddrPort { return ups }
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		on, resolvers = wasOn, was
		mu.Unlock()
	})
}

// While the daemon's sockets are pinned its own lookups go to the resolvers
// it was given, in order, IPv4 addresses first; otherwise, and for an
// address, they go nowhere near them.
func TestLookupAsksTheGivenResolvers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	failing, nFailing := testResolver(t, dns.RcodeServFail, "", "")
	good, nGood := testResolver(t, dns.RcodeSuccess, "192.0.2.7", "2001:db8::7")
	set(t, true, failing, good)
	addrs, err := Lookup(ctx, "control.example")
	want := []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::7")}
	if err != nil || !slices.Equal(addrs, want) {
		t.Fatalf("%v, %v; want %v", addrs, err, want)
	}
	if nFailing.Load() != 2 || nGood.Load() != 2 {
		t.Fatalf("the first resolver was asked %d times, the second %d; want 2 and 2", nFailing.Load(), nGood.Load())
	}
	if addrs, err := Lookup(ctx, "192.0.2.9"); err != nil || len(addrs) != 1 || nGood.Load() != 2 {
		t.Fatalf("an address: %v, %v, resolvers asked", addrs, err)
	}

	set(t, false, failing, good)
	if addrs, err := Lookup(ctx, "localhost"); err != nil || len(addrs) == 0 || nFailing.Load() != 2 || nGood.Load() != 2 {
		t.Fatalf("with the sockets not pinned: %v, %v; the given resolvers were asked", addrs, err)
	}
}

// DialContext connects to what Lookup found while the sockets are pinned.
func TestDialContextResolvesByItself(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	r, asked := testResolver(t, dns.RcodeSuccess, "127.0.0.1", "")
	set(t, true, r)
	_, port, _ := net.SplitHostPort(l.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := DialContext(&net.Dialer{})(ctx, "tcp", net.JoinHostPort("control.example", port))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if asked.Load() == 0 {
		t.Fatal("the given resolver was not asked")
	}
}
