// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// mac2Initiator holds a cookie from b for src, so the initiations it makes
// carry a valid mac2 there, and leaves b under load.
func mac2Initiator(t *testing.T, b *Device, key wireguard.PrivateKey, src netip.AddrPort) *wireguard.Peer {
	t.Helper()
	local, _ := wireguard.NewLocal(key)
	hp := local.NewPeer(b.Public())
	first, _ := hp.CreateInitiation(1)
	for i := 0; i < loadThreshold+1; i++ {
		b.underLoad(b.now())
	}
	reply, err := b.local.CreateCookieReply(first, cookieSource(src))
	if err != nil {
		t.Fatal(err)
	}
	if err := hp.ConsumeCookieReply(reply); err != nil {
		t.Fatal(err)
	}
	return hp
}

// The same initiation, repeated byte for byte from one source, is worked on
// once: a repeat costs no DH.
func TestReplayedInitiationIsWorkedOnOnce(t *testing.T) {
	p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
	src := netip.MustParseAddrPort("192.0.2.7:4242")
	hp := mac2Initiator(t, p.b, p.ka, src)
	msg, _ := hp.CreateInitiation(2)
	if !p.b.local.CheckMAC2(msg, cookieSource(src)) {
		t.Fatal("mac2 not valid")
	}
	before := p.b.hsWorked.Load()
	for i := 0; i < 2000; i++ {
		p.b.handleInitiation(msg, src)
	}
	if got := p.b.hsWorked.Load() - before; got != 1 {
		t.Fatalf("a replayed initiation was worked on %d times, want 1", got)
	}
}

// Under load, fresh initiations with a valid mac2 from one source are
// limited to a burst and then a rate.
func TestMac2InitiationsArePerSourceLimited(t *testing.T) {
	p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
	src := netip.MustParseAddrPort("192.0.2.7:4242")
	hp := mac2Initiator(t, p.b, p.ka, src)
	before := p.b.hsWorked.Load()
	start := time.Now()
	for i := 0; i < 500; i++ {
		msg, _ := hp.CreateInitiation(uint32(i + 10))
		p.b.underLoad(p.b.now()) // stay under load however long this takes
		p.b.handleInitiation(msg, src)
	}
	took := time.Since(start).Seconds()
	got := p.b.hsWorked.Load() - before
	if limit := uint64(initSourceBurst + initSourceRate*took + 2); got > limit {
		t.Fatalf("%d initiations from one source worked on in %.2fs, want at most %d", got, took, limit)
	}
	// Another IPv6 address in the same /64 shares the limit; another
	// source has its own.
	if p.b.initSource(netip.MustParseAddrPort("[2001:db8::1]:1")) != p.b.initSource(netip.MustParseAddrPort("[2001:db8::ffff]:2")) {
		t.Fatal("one /64, two sources")
	}
	if !p.b.allowInitiation(netip.MustParseAddrPort("198.51.100.1:1"), time.Now()) {
		t.Fatal("a new source was refused")
	}
}

// A flood of one mac2-valid initiation, replayed at the socket, does not
// stop transport packets from other peers.
func TestReplayFloodLeavesDataFlowing(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
	ak, _ := wireguard.GeneratePrivateKey(nil) // knows only B's public key
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	src := netip.MustParseAddrPort(sock.LocalAddr().String())
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), p.b.Port())
	p.ta.in <- udpPacket(ipA, ipB, []byte("warm"))
	expect(t, p.tb.out, udpPacket(ipA, ipB, []byte("warm")), 3*time.Second)
	count := func(d time.Duration) int {
		n := 0
		for end := time.Now().Add(d); time.Now().Before(end); {
			p.ta.in <- udpPacket(ipA, ipB, []byte("x"))
			select {
			case <-p.tb.out:
				n++
			case <-time.After(50 * time.Millisecond):
			}
		}
		return n
	}
	base := count(time.Second)
	hp := mac2Initiator(t, p.b, ak, src)
	msg, _ := hp.CreateInitiation(999)
	var stop atomic.Bool
	done := make(chan struct{})
	go func() { // about 40,000 datagrams a second
		defer close(done)
		for !stop.Load() {
			for i := 0; i < 400; i++ {
				sock.WriteToUDPAddrPort(msg, dst)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	time.Sleep(100 * time.Millisecond)
	under := count(time.Second)
	stop.Store(true)
	<-done
	t.Logf("A->B packets in 1 s: %d before, %d during the flood", base, under)
	if under < base/5 {
		t.Fatalf("data fell from %d to %d packets during a replay flood", base, under)
	}
}
