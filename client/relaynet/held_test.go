// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"crypto/rand"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// A direct address that relayed datagrams are given as their source is held
// for the peer they were relabelled for (finding #57): PunchHeld names that
// peer, for as long as DeliverFrom uses the address and a while after.
func TestPunchHeld(t *testing.T) {
	m := managerWith(t, "aws")
	var p *Paths
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	var a, b Key
	a[0], b[0] = 1, 2
	addrA, addrB := netip.MustParseAddrPort("203.0.113.7:41820"), netip.MustParseAddrPort("198.51.100.9:41820")
	p.SetPeers(map[Key][]netip.AddrPort{a: {addrA}, b: {addrB}})

	// Nobody was moved after a punch: relayed datagrams keep their virtual
	// source, and no direct address is anyone's in particular.
	if got := p.DeliverFrom(a); got != p.Virtual(a, VirtualWGPort) {
		t.Fatalf("a relayed peer's datagram is delivered from %v, want its virtual address", got)
	}
	for _, addr := range []netip.AddrPort{addrA, addrB} {
		if k, ok := p.PunchHeld(addr); ok {
			t.Fatalf("%v is held for %x with no punch", addr, k[:1])
		}
	}

	// a was moved to its punched address: its relayed datagrams now come
	// "from" there.
	p.mu.Lock()
	p.peers[a].mode, p.peers[a].since, p.peers[a].endpoint = ModePunched, time.Now(), addrA
	p.mu.Unlock()
	if k, ok := p.PunchHeld(addrA); ok {
		t.Fatalf("%v is held for %x before any relayed datagram was given it", addrA, k[:1])
	}
	if got := p.DeliverFrom(a); got != addrA {
		t.Fatalf("after the punch, a's relayed datagram is delivered from %v, want %v", got, addrA)
	}
	if k, ok := p.PunchHeld(addrA); !ok || k != a {
		t.Fatalf("PunchHeld(%v) = %x, %v; want a's", addrA, k[:1], ok)
	}
	// The same address as a dual-stack socket reports it.
	mapped := netip.AddrPortFrom(netip.AddrFrom16(addrA.Addr().As16()), addrA.Port())
	if k, ok := p.PunchHeld(mapped); !ok || k != a {
		t.Fatalf("PunchHeld(%v) = %x, %v; want a's", mapped, k[:1], ok)
	}
	if _, ok := p.PunchHeld(addrB); ok {
		t.Fatalf("%v is held although nothing was relabelled with it", addrB)
	}
	if _, ok := p.PunchHeld(netip.AddrPortFrom(addrA.Addr(), 1)); ok {
		t.Fatal("another port of a held address is held too")
	}
	// b's datagrams keep b's virtual address throughout.
	if got := p.DeliverFrom(b); got != p.Virtual(b, VirtualWGPort) {
		t.Fatalf("b's relayed datagram is delivered from %v", got)
	}

	// The peer goes: what was relabelled for it may still be queued, and
	// the address stays its own until the hold is over.
	p.SetPeers(map[Key][]netip.AddrPort{b: {addrB}})
	if k, ok := p.PunchHeld(addrA); !ok || k != a {
		t.Fatalf("after a left, PunchHeld(%v) = %x, %v; want still a's", addrA, k[:1], ok)
	}

	// The hold runs out punchHold after the last relabelled datagram.
	p.mu.Lock()
	h := p.held[addrA]
	h.until = time.Now().Add(-time.Millisecond)
	p.held[addrA] = h
	p.mu.Unlock()
	if _, ok := p.PunchHeld(addrA); ok {
		t.Fatal("an address is still held after its hold ran out")
	}
	// The next look drops it, and a hold that isn't over stays.
	p.mu.Lock()
	p.held[addrB] = heldAddr{b, time.Now().Add(punchHold)}
	p.mu.Unlock()
	p.Evaluate(nil, time.Now())
	if k, ok := p.PunchHeld(addrB); !ok || k != b || len(p.held) != 1 {
		t.Fatalf("after a look, %v is held for %x (%v), %d holds; want b's alone", addrB, k[:1], ok, len(p.held))
	}
	p.Evaluate(nil, time.Now().Add(punchHold+time.Second))
	if len(p.held) != 0 || p.heldUntil.Load() != 0 {
		t.Fatalf("%d holds are left after they ran out, the latest until %d", len(p.held), p.heldUntil.Load())
	}
	// With no hold in place the question is answered without the lock: it
	// is asked for every packet the device takes.
	p.mu.Lock()
	defer p.mu.Unlock()
	done := make(chan bool, 1)
	go func() {
		_, ok := p.PunchHeld(addrA)
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("an address is held with no hold in place")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PunchHeld waits for the selector's lock with no hold in place")
	}
}

// Only a relay's delivery may have a virtual address for its source: a
// datagram that arrives on the socket with one is dropped.
func TestSockDropsVirtualSources(t *testing.T) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := wireguard.GeneratePrivateKey(rand.Reader)
	s := NewSock(udp, priv)
	defer s.Close()
	m := managerWith(t, "aws")
	var p *Paths
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	var peer Key
	peer[0] = 9
	p.SetPeers(map[Key][]netip.AddrPort{peer: nil})
	s.SetRelay(m, p)
	virt := p.Virtual(peer, VirtualWGPort)
	read := func() (string, netip.AddrPort, bool) {
		select {
		case pkt := <-s.in:
			return string(*pkt.b), pkt.from, true
		case <-time.After(100 * time.Millisecond):
			return "", netip.AddrPort{}, false
		}
	}

	// From the network, claiming the relayed peer's address: dropped.
	s.received([]byte("forged"), virt)
	s.received([]byte("forged"), netip.AddrPortFrom(virt.Addr(), 41820))
	if b, from, ok := read(); ok {
		t.Fatalf("a datagram from the network with the virtual source %v reached the device: %q", from, b)
	}
	// From the network, from a real address: taken.
	real := netip.MustParseAddrPort("203.0.113.7:41820")
	s.received([]byte("direct"), real)
	if b, from, ok := read(); !ok || b != "direct" || from != real {
		t.Fatalf("a datagram from %v: got %q from %v (%v)", real, b, from, ok)
	}
	// What a relay delivered for the peer: taken, under the virtual address.
	s.Deliver(peer, []byte("relayed"))
	if b, from, ok := read(); !ok || b != "relayed" || from != virt {
		t.Fatalf("a relay's delivery: got %q from %v (%v), want it from %v", b, from, ok, virt)
	}
}

// A socket whose reads keep failing is read with a pause that grows, and
// its owner is told once (findings P11). It used to close itself at the
// first failed read.
func TestSockReadFailuresAreReported(t *testing.T) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := wireguard.GeneratePrivateKey(rand.Reader)
	s := NewSock(udp, priv)
	var mu sync.Mutex
	var got []error
	s.SetOnFatal(func(err error) { mu.Lock(); got = append(got, err); mu.Unlock() })
	told := func() int { mu.Lock(); defer mu.Unlock(); return len(got) }

	start := time.Now()
	udp.Close() // the socket dies under the Sock, which was not closed
	for told() == 0 {
		if time.Since(start) > 10*time.Second {
			t.Fatal("the owner was never told that the socket's reads keep failing")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if d := time.Since(start); d < 500*time.Millisecond {
		t.Fatalf("reported after %v: the reads did not back off", d)
	}
	select {
	case <-s.closed:
		t.Fatal("the socket closed itself although its owner was told")
	default:
	}
	time.Sleep(1500 * time.Millisecond)
	if n := told(); n != 1 {
		t.Fatalf("the owner was told %d times, want once", n)
	}
	// The owner closes it, and the reader ends.
	s.Close()
	if _, _, err := s.ReadFromUDPAddrPort(make([]byte, 16)); err != ErrClosed {
		t.Fatalf("read after Close: %v", err)
	}
}

// With nobody to tell, the socket closes itself once the reads have kept
// failing, and whoever reads it learns that way.
func TestSockClosesWithoutAnOwnerToTell(t *testing.T) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := wireguard.GeneratePrivateKey(rand.Reader)
	s := NewSock(udp, priv)
	start := time.Now()
	udp.Close()
	done := make(chan error, 1)
	go func() {
		_, _, err := s.ReadFromUDPAddrPort(make([]byte, 16))
		done <- err
	}()
	select {
	case err := <-done:
		if err != ErrClosed {
			t.Fatalf("read: %v, want %v", err, ErrClosed)
		}
		if d := time.Since(start); d < 500*time.Millisecond {
			t.Fatalf("closed after %v: the reads did not back off first", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a socket whose reads keep failing never closed")
	}
}
