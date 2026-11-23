// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// pipeTUN is an in-memory TUN: the test writes "OS" packets into in and
// reads delivered packets from out.
type pipeTUN struct {
	in, out chan []byte
	done    chan struct{}
}

func newPipe() *pipeTUN {
	return &pipeTUN{in: make(chan []byte, 64), out: make(chan []byte, 64), done: make(chan struct{})}
}

func (p *pipeTUN) Read(b []byte) (int, error) {
	select {
	case pkt := <-p.in:
		return copy(b, pkt), nil
	case <-p.done:
		return 0, errors.New("closed")
	}
}

func (p *pipeTUN) Write(b []byte) (int, error) {
	select {
	case p.out <- append([]byte(nil), b...):
	default:
	}
	return len(b), nil
}

func (p *pipeTUN) Close() error {
	select {
	case <-p.done:
	default:
		close(p.done)
	}
	return nil
}

// udpPacket builds a minimal IPv4/UDP packet with a payload.
func udpPacket(src, dst netip.Addr, payload []byte) []byte {
	p := make([]byte, 28+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8], p[9] = 64, 17
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[20:], 1000)
	binary.BigEndian.PutUint16(p[22:], 2000)
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(payload)))
	copy(p[28:], payload)
	return p
}

var (
	ipA = netip.MustParseAddr("10.96.0.2")
	ipB = netip.MustParseAddr("10.96.0.3")
)

type pair struct {
	a, b   *Device
	ta, tb *pipeTUN
	ka, kb wireguard.PrivateKey
}

func newPair(t *testing.T, pskA, pskB wireguard.PresharedKey, filterB Filter) *pair {
	t.Helper()
	ka, _ := wireguard.GeneratePrivateKey(nil)
	kb, _ := wireguard.GeneratePrivateKey(nil)
	lo := netip.MustParseAddrPort("127.0.0.1:0")
	p := &pair{ta: newPipe(), tb: newPipe(), ka: ka, kb: kb}
	var err error
	if p.a, err = New(ka, lo, p.ta, nil, nil); err != nil {
		t.Fatal(err)
	}
	if p.b, err = New(kb, lo, p.tb, filterB, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.a.Close(); p.b.Close() })
	p.a.SetPeers([]PeerConfig{{PublicKey: kb.Public(), PSK: pskA, Endpoint: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), p.b.Port()),
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(ipB, 32)}}})
	// B learns A's endpoint from A's initiation (roaming).
	p.b.SetPeers([]PeerConfig{{PublicKey: ka.Public(), PSK: pskB, AllowedIPs: []netip.Prefix{netip.PrefixFrom(ipA, 32)}}})
	return p
}

func expect(t *testing.T, ch chan []byte, want []byte, within time.Duration) {
	t.Helper()
	select {
	case got := <-ch:
		if !bytes.Equal(got, want) {
			t.Fatalf("delivered packet differs:\n got %x\nwant %x", got, want)
		}
	case <-time.After(within):
		t.Fatal("packet not delivered")
	}
}

func expectNone(t *testing.T, ch chan []byte, within time.Duration) {
	t.Helper()
	select {
	case got := <-ch:
		t.Fatalf("unexpected delivery: %x", got)
	case <-time.After(within):
	}
}

func TestDataBothWays(t *testing.T) {
	for _, psk := range []wireguard.PresharedKey{{}, {9, 9, 9}} {
		p := newPair(t, psk, psk, nil)
		ab := udpPacket(ipA, ipB, []byte("hello from A, odd length"))
		p.ta.in <- ab // triggers the handshake; queued, then sent
		expect(t, p.tb.out, ab, 3*time.Second)
		ba := udpPacket(ipB, ipA, []byte("reply"))
		p.tb.in <- ba
		expect(t, p.ta.out, ba, 3*time.Second)
		for i := 0; i < 50; i++ {
			pkt := udpPacket(ipA, ipB, bytes.Repeat([]byte{byte(i)}, i*17))
			p.ta.in <- pkt
			expect(t, p.tb.out, pkt, time.Second)
		}
		st := p.a.Stats()
		if len(st) != 1 || st[0].LastHandshake.IsZero() || st[0].TxBytes == 0 {
			t.Fatalf("stats: %+v", st)
		}
	}
}

func TestPSKMismatchBlocks(t *testing.T) {
	p := newPair(t, wireguard.PresharedKey{1}, wireguard.PresharedKey{2}, nil)
	p.ta.in <- udpPacket(ipA, ipB, []byte("x"))
	expectNone(t, p.tb.out, 1500*time.Millisecond)
}

func TestPSKRotation(t *testing.T) {
	p := newPair(t, wireguard.PresharedKey{1}, wireguard.PresharedKey{1}, nil)
	pkt := udpPacket(ipA, ipB, []byte("before"))
	p.ta.in <- pkt
	expect(t, p.tb.out, pkt, 3*time.Second)
	hs1 := p.a.Stats()[0].LastHandshake
	// Real rotations come RekeyAfterTime apart. An initiation within the
	// same ~16 ms TAI64N bucket as the last one is (correctly) rejected as a
	// replay by the responder, so leave a realistic gap.
	time.Sleep(100 * time.Millisecond)
	// Both sides install a new PSK (as the PQ exchange would); A rekeys.
	newPSK := wireguard.PresharedKey{7, 7}
	p.b.SetPSK(p.ka.Public(), newPSK, false)
	time.Sleep(10 * time.Millisecond)
	p.a.SetPSK(p.kb.Public(), newPSK, true)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !p.a.Stats()[0].LastHandshake.After(hs1) {
		time.Sleep(20 * time.Millisecond)
	}
	if !p.a.Stats()[0].LastHandshake.After(hs1) {
		t.Fatal("no new handshake after PSK rotation")
	}
	pkt = udpPacket(ipA, ipB, []byte("after"))
	p.ta.in <- pkt
	expect(t, p.tb.out, pkt, 3*time.Second)
}

func TestSpoofedSourceAndFilter(t *testing.T) {
	blocked := netip.MustParseAddr("10.96.0.2")
	var filtered atomic.Int32
	filter := func(_ wireguard.PublicKey, pkt []byte, inbound bool) bool {
		if inbound && binary.BigEndian.Uint16(pkt[22:24]) == 2000 && bytes.Contains(pkt, []byte("deny")) {
			filtered.Add(1)
			return false
		}
		return true
	}
	p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, filter)
	ok := udpPacket(ipA, ipB, []byte("allow"))
	p.ta.in <- ok
	expect(t, p.tb.out, ok, 3*time.Second)
	// Inner source outside A's allowed IPs: dropped by cryptokey routing.
	p.ta.in <- udpPacket(netip.MustParseAddr("10.96.0.99"), ipB, []byte("spoof"))
	expectNone(t, p.tb.out, 300*time.Millisecond)
	// Filter hook rejects.
	p.ta.in <- udpPacket(blocked, ipB, []byte("deny"))
	expectNone(t, p.tb.out, 300*time.Millisecond)
	if filtered.Load() != 1 {
		t.Fatalf("filter saw %d packets", filtered.Load())
	}
	// Unknown destination: nothing sent at all.
	p.ta.in <- udpPacket(ipA, netip.MustParseAddr("10.96.0.50"), []byte("nowhere"))
	expectNone(t, p.tb.out, 200*time.Millisecond)
}

func TestPeerRemoval(t *testing.T) {
	p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
	pkt := udpPacket(ipA, ipB, []byte("1"))
	p.ta.in <- pkt
	expect(t, p.tb.out, pkt, 3*time.Second)
	p.b.SetPeers(nil) // B forgets A: A's packets are no longer accepted
	p.ta.in <- udpPacket(ipA, ipB, []byte("2"))
	expectNone(t, p.tb.out, 500*time.Millisecond)
}

// Retiring a session index happens with the peer locked (rotateIn, tick,
// initiate). It must not wait for the device lock: Stats and SetPeers take
// the device lock and then the peer's, and the two orders together hung a
// node's whole datapath (public-edge, 2026-11-22).
func TestRetireIndexWithPeerLocked(t *testing.T) {
	p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
	d := p.a
	d.mu.RLock() // a reader mid-flight, as Stats is while it walks the peers
	defer d.mu.RUnlock()
	pr := d.peers[p.kb.Public()]
	done := make(chan struct{})
	go func() {
		defer close(done)
		pr.mu.Lock()
		defer pr.mu.Unlock()
		idx := d.newIndex(pr)
		d.dropIndex(idx)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("retiring an index with the peer locked waits for the device lock")
	}
}

// Rekeys (which retire indexes) while Stats runs flat out on both ends.
func TestRekeyWhileReadingStats(t *testing.T) {
	psk := wireguard.PresharedKey{3}
	p := newPair(t, psk, psk, nil)
	pkt := udpPacket(ipA, ipB, []byte("before"))
	p.ta.in <- pkt
	expect(t, p.tb.out, pkt, 3*time.Second)
	stop, done := make(chan struct{}), make(chan struct{}, 2)
	for _, d := range []*Device{p.a, p.b} {
		go func() {
			defer func() { done <- struct{}{} }()
			for {
				select {
				case <-stop:
					return
				default:
					d.Stats()
				}
			}
		}()
	}
	for range 20 {
		time.Sleep(30 * time.Millisecond) // past the responder's replay bucket
		p.a.SetPSK(p.kb.Public(), psk, true)
	}
	close(stop)
	for range 2 {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Stats hung while sessions rotated")
		}
	}
	pkt = udpPacket(ipA, ipB, []byte("after"))
	p.ta.in <- pkt
	expect(t, p.tb.out, pkt, 3*time.Second)
}

// Finding 8: a burst of initiations gets cookie replies instead of
// handshake work, and the device keeps working for real peers afterwards.
func TestCookieUnderLoad(t *testing.T) {
	p := newPair(t, wireguard.PresharedKey{}, wireguard.PresharedKey{}, nil)
	attackerKey, _ := wireguard.GeneratePrivateKey(nil)
	local, _ := wireguard.NewLocal(attackerKey)
	hp := local.NewPeer(p.kb.Public())
	sock, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), p.b.Port())
	for i := 0; i < loadThreshold+20; i++ {
		msg, err := hp.CreateInitiation(uint32(i + 1))
		if err != nil {
			t.Fatal(err)
		}
		sock.WriteToUDPAddrPort(msg, dst)
	}
	sock.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	cookies := 0
	for {
		n, _, err := sock.ReadFromUDPAddrPort(buf)
		if err != nil {
			break
		}
		if n == wireguard.MessageCookieReplySize && buf[0] == wireguard.MessageCookieReplyType {
			cookies++
		}
	}
	if cookies == 0 {
		t.Fatal("no cookie replies under load")
	}
	// After the load window, real traffic still flows.
	time.Sleep(loadWindow + 100*time.Millisecond)
	pkt := udpPacket(ipA, ipB, []byte("after the flood"))
	p.ta.in <- pkt
	expect(t, p.tb.out, pkt, 5*time.Second)
}
