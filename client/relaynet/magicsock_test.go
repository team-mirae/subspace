// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"crypto/rand"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

// A punch answered from an IPv4 address must confirm the IPv4 candidate,
// although the dual-stack socket reports the sender as ::ffff:a.b.c.d.
func TestPunchConfirmsOnDualStackSocket(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified})
		if err != nil {
			t.Skip("no dual-stack UDP socket:", err)
		}
		return c
	}
	pa, _ := wireguard.GeneratePrivateKey(rand.Reader)
	pb, _ := wireguard.GeneratePrivateKey(rand.Reader)
	ka, kb := Key(pa.Public()), Key(pb.Public())
	a, b := NewSock(listen(), pa), NewSock(listen(), pb)
	defer a.Close()
	defer b.Close()
	m := managerWith(t, "r")
	var p *Paths
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	a.SetRelay(m, p)
	pbPaths := NewPaths(m, func(Key) netip.AddrPort { return netip.AddrPort{} })
	pbPaths.SetPeers(map[Key][]netip.AddrPort{ka: nil})
	b.SetRelay(m, pbPaths)
	bAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(b.LocalAddr().(*net.UDPAddr).Port))
	p.SetPeers(map[Key][]netip.AddrPort{kb: {bAddr}})
	p.mu.Lock()
	p.peers[kb].mode = ModeRelay
	p.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for {
		a.Probe(kb, []netip.AddrPort{bAddr})
		time.Sleep(50 * time.Millisecond)
		p.mu.Lock()
		got := p.peers[kb].confirmed
		p.mu.Unlock()
		if got == bAddr {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("punch to %v not confirmed (confirmed %v)", bAddr, got)
		}
	}
}

// A node answers punch probes only from current peers with a valid MAC;
// the answer carries no key. Strangers, forgeries and unauthenticated
// (v0.2.1-style) probes get nothing back.
func TestPunchAuthenticated(t *testing.T) {
	pa, _ := wireguard.GeneratePrivateKey(rand.Reader)
	pb, _ := wireguard.GeneratePrivateKey(rand.Reader)
	pc, _ := wireguard.GeneratePrivateKey(rand.Reader)
	ka, kb, kc := Key(pa.Public()), Key(pb.Public()), Key(pc.Public())
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	b := NewSock(sock, pb)
	defer b.Close()
	m := managerWith(t, "r")
	paths := NewPaths(m, func(Key) netip.AddrPort { return netip.AddrPort{} })
	paths.SetPeers(map[Key][]netip.AddrPort{ka: nil})
	b.SetRelay(m, paths)
	bAddr := b.LocalAddr().(*net.UDPAddr).AddrPort()

	prober, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer prober.Close()
	answer := func(probe []byte) []byte {
		t.Helper()
		prober.WriteToUDPAddrPort(probe, bAddr)
		buf := make([]byte, 256)
		prober.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, err := prober.ReadFromUDPAddrPort(buf)
		if err != nil {
			return nil
		}
		return buf[:n]
	}
	var tx [relayproto.TxIDLen]byte
	tx[0] = 42
	kAB, _ := relayproto.PunchKey(Key(pa), ka, kb)
	kCB, _ := relayproto.PunchKey(Key(pc), kc, kb)

	// v0.2.1 probe (SR1, no MAC), a stranger's valid probe, a forgery
	// claiming to be a, and a probe with a's key MAC'd by someone else.
	v1 := append([]byte{'S', 'R', 1, relayproto.TypePunch}, append(ka[:], tx[:]...)...)
	forged := relayproto.Punch(kAB, ka, tx)
	forged[len(forged)-1] ^= 1
	for name, probe := range map[string][]byte{
		"v0.2.1":   v1,
		"stranger": relayproto.Punch(kCB, kc, tx),
		"forged":   forged,
		"wrong":    relayproto.Punch(kCB, ka, tx),
	} {
		if got := answer(probe); got != nil {
			t.Fatalf("%s probe answered: %x", name, got)
		}
	}
	// The peer's probe is answered, MAC'd, without b's key.
	probe := relayproto.Punch(kAB, ka, tx)
	ack := answer(probe)
	if ack == nil {
		t.Fatal("peer's probe not answered")
	}
	gtx, obs, err := relayproto.ParsePunchAck(ack)
	if err != nil || gtx != tx || obs != prober.LocalAddr().(*net.UDPAddr).AddrPort() || !relayproto.CheckMAC(kAB, ack) {
		t.Fatalf("ack: %v %v %v", gtx, obs, err)
	}
	if len(ack) > len(probe) {
		t.Fatal("ack larger than the probe")
	}
	for i := 0; i+relayproto.KeyLen <= len(ack); i++ {
		if Key(ack[i:i+relayproto.KeyLen]) == kb {
			t.Fatal("ack carries b's key")
		}
	}
}

// A PunchAck must be MAC'd by the peer probed: a forged answer from the
// probed address doesn't confirm the path.
func TestForgedPunchAckIgnored(t *testing.T) {
	pa, _ := wireguard.GeneratePrivateKey(rand.Reader)
	pb, _ := wireguard.GeneratePrivateKey(rand.Reader)
	kb := Key(pb.Public())
	sa, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	a := NewSock(sa, pa)
	defer a.Close()
	fake, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer fake.Close()
	fakeAddr := fake.LocalAddr().(*net.UDPAddr).AddrPort()
	m := managerWith(t, "r")
	var p *Paths
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	a.SetRelay(m, p)
	p.SetPeers(map[Key][]netip.AddrPort{kb: {fakeAddr}})
	p.mu.Lock()
	p.peers[kb].mode = ModeRelay
	p.mu.Unlock()
	a.Probe(kb, []netip.AddrPort{fakeAddr})
	buf := make([]byte, 256)
	fake.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := fake.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	_, tx, err := relayproto.ParsePunch(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	// Answer with a key that isn't the a–b pair's.
	fake.WriteToUDPAddrPort(relayproto.PunchAck(make([]byte, 32), tx, from), from)
	time.Sleep(200 * time.Millisecond)
	p.mu.Lock()
	got := p.peers[kb].confirmed
	p.mu.Unlock()
	if got.IsValid() {
		t.Fatalf("forged ack confirmed %v", got)
	}
	// The genuine answer does.
	k, _ := relayproto.PunchKey(Key(pb), kb, Key(pa.Public()))
	fake.WriteToUDPAddrPort(relayproto.PunchAck(k, tx, from), from)
	deadline := time.Now().Add(2 * time.Second)
	for {
		p.mu.Lock()
		got = p.peers[kb].confirmed
		p.mu.Unlock()
		if got == fakeAddr {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("genuine ack not confirmed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
