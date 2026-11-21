// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// relayFrames sets up a Manager with one registered relay at addr whose
// session key is key, delivering into the returned slice.
func relayFrames(t *testing.T, isPeer func(Key) bool) (*Manager, *relay, netip.AddrPort, []byte, *[]Key) {
	m := managerWith(t, "r")
	r := m.relays["r"]
	addr := netip.MustParseAddrPort("192.0.2.1:41900")
	key := bytes.Repeat([]byte{7}, 32)
	r.udpAddr, r.key = addr, key
	var got []Key
	m.cfg.Deliver = func(src Key, _ byte, _ []byte) { got = append(got, src) }
	m.cfg.IsPeer = isPeer
	return m, r, addr, key, &got
}

// Relay → node frames over UDP must carry the session MAC and a fresh
// counter; spoofs from the relay's address are dropped (finding #19).
func TestSpoofedRelayFramesDropped(t *testing.T) {
	var peer Key
	peer[0] = 1
	m, r, addr, key, got := relayFrames(t, func(k Key) bool { return k == peer })
	other := bytes.Repeat([]byte{8}, 32)
	far := time.Now().Add(100 * 24 * time.Hour)

	m.HandleUDP(relayproto.Deliver(nil, 0, peer, relayproto.ChannelWG, []byte("x")), addr)
	m.HandleUDP(relayproto.Deliver(other, 1, peer, relayproto.ChannelWG, []byte("x")), addr)
	m.HandleUDP(relayproto.Status(nil, 0, relayproto.StatusLimitReached, peer, far), addr)
	m.HandleUDP(relayproto.Status(other, 1, relayproto.StatusLimitReached, peer, far), addr)
	m.HandleUDP(relayproto.Status(other, 2, relayproto.StatusBadSession, peer, time.Time{}), addr)
	if len(*got) != 0 || !r.exhaustedUntil.IsZero() {
		t.Fatalf("spoofed frames applied: delivered %d, exhausted until %v", len(*got), r.exhaustedUntil)
	}

	// Authentic, then replayed.
	d := relayproto.Deliver(key, 1, peer, relayproto.ChannelWG, []byte("x"))
	m.HandleUDP(d, addr)
	m.HandleUDP(d, addr)
	if len(*got) != 1 {
		t.Fatalf("delivered %d, want 1 (replay dropped)", len(*got))
	}
	// From another address: not this relay.
	m.HandleUDP(relayproto.Deliver(key, 2, peer, relayproto.ChannelWG, []byte("x")), netip.MustParseAddrPort("192.0.2.9:41900"))
	if len(*got) != 1 {
		t.Fatal("frame from another address delivered")
	}
}

// A LimitReached keeps the relay unused for at most about a day, whatever
// resume time it names (finding #19).
func TestResumeAtCapped(t *testing.T) {
	m, r, addr, key, _ := relayFrames(t, nil)
	var dst Key
	before := time.Now()
	m.HandleUDP(relayproto.Status(key, 1, relayproto.StatusLimitReached, dst, before.Add(365*24*time.Hour)), addr)
	if r.exhaustedUntil.After(time.Now().Add(maxExhausted)) || r.exhaustedUntil.Before(before.Add(maxExhausted)) {
		t.Fatalf("exhausted until %v, want now+%v", r.exhaustedUntil, maxExhausted)
	}
	resume := time.Now().Add(3 * time.Hour).Truncate(time.Second)
	m.HandleUDP(relayproto.Status(key, 2, relayproto.StatusLimitReached, dst, resume), addr)
	if !r.exhaustedUntil.Equal(resume) {
		t.Fatalf("exhausted until %v, want %v", r.exhaustedUntil, resume)
	}
	if len(m.Usable(dst)) != 0 {
		t.Fatal("exhausted relay usable")
	}
}

// Deliveries from keys that aren't current peers never reach the
// datapath, and the kernel forwarder opens no socket for them (#19).
func TestUnknownSourceDropped(t *testing.T) {
	var peer, stranger Key
	peer[0], stranger[0] = 1, 2
	m, _, addr, key, got := relayFrames(t, nil) // no predicate: nothing passes
	m.HandleUDP(relayproto.Deliver(key, 1, peer, relayproto.ChannelWG, []byte("x")), addr)
	if len(*got) != 0 {
		t.Fatal("delivered without an IsPeer predicate")
	}
	m.cfg.IsPeer = func(k Key) bool { return k == peer }
	m.HandleUDP(relayproto.Deliver(key, 2, stranger, relayproto.ChannelWG, []byte("x")), addr)
	m.HandleUDP(relayproto.Deliver(key, 3, peer, relayproto.ChannelWG, []byte("x")), addr)
	if len(*got) != 1 || (*got)[0] != peer {
		t.Fatalf("delivered %x", *got)
	}

	// Kernel forwarder: Deliver for a stranger opens nothing.
	wg, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer wg.Close()
	var p *Paths
	f := NewForwarder(uint16(wg.LocalAddr().(*net.UDPAddr).Port), m, func() *Paths { return p })
	defer f.Close()
	p = NewPaths(m, f.Endpoint)
	p.SetPeers(map[Key][]netip.AddrPort{peer: nil})
	for i := range 100 {
		var k Key
		k[0], k[1] = 9, byte(i)
		f.Deliver(k, []byte("junk"))
	}
	f.Deliver(peer, []byte("wg"))
	f.mu.Lock()
	n := len(f.socks)
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("forwarder has %d sockets, want 1 (the peer's)", n)
	}
	buf := make([]byte, 64)
	wg.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _, err := wg.ReadFromUDPAddrPort(buf); err != nil || string(buf[:n]) != "wg" {
		t.Fatalf("peer delivery: %q %v", buf[:n], err)
	}
}
