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

// A relay can mark unreachable only current peers that a frame just went to
// through it, and never more than maxTracked of them: a stream of Status
// frames for made-up keys must not grow the node's memory (finding #34).
func TestStatusFloodBounded(t *testing.T) {
	var peer Key
	peer[0] = 1
	m, r, addr, key, _ := relayFrames(t, func(k Key) bool { return k == peer })
	m.cfg.SendUDP = func([]byte, netip.AddrPort) error { return nil }
	r.udpOK = time.Now() // Send goes out over UDP
	nth := func(i int) (k Key) {
		k[0], k[1], k[2], k[3] = 9, byte(i>>16), byte(i>>8), byte(i)
		return k
	}
	for i := range 20000 {
		m.HandleUDP(relayproto.Status(key, uint64(i+1), relayproto.StatusNotRegistered, nth(i), time.Time{}), addr)
		m.handleFrame(r, relayproto.Status(nil, 0, relayproto.StatusDenied, nth(i), time.Time{}), false)
	}
	if n := len(r.unreachable); n != 0 {
		t.Fatalf("%d entries for keys that aren't peers", n)
	}
	// A peer, but nothing was sent to it through this relay.
	m.handleFrame(r, relayproto.Status(nil, 0, relayproto.StatusNotRegistered, peer, time.Time{}), false)
	if len(r.unreachable) != 0 || len(m.Usable(peer)) != 1 {
		t.Fatal("Status applied for a destination nothing was sent to")
	}
	// The answer to a frame of ours counts, for unreachableFor.
	if err := m.Send("r", peer, relayproto.ChannelWG, []byte("x")); err != nil {
		t.Fatal(err)
	}
	m.handleFrame(r, relayproto.Status(nil, 0, relayproto.StatusNotRegistered, peer, time.Time{}), false)
	if len(m.Usable(peer)) != 0 {
		t.Fatal("NotRegistered for a peer we sent to was ignored")
	}
	r.prune(time.Now().Add(statusWindow + time.Second))
	if len(r.unreachable) != 0 || len(r.sentTo) != 0 || len(m.Usable(peer)) != 1 {
		t.Fatalf("expired state kept: %d unreachable, %d sent", len(r.unreachable), len(r.sentTo))
	}
	// Even with every key a peer and a frame sent to each, the tables stop
	// at maxTracked.
	m.cfg.IsPeer = func(Key) bool { return true }
	for i := range maxTracked + 500 {
		m.Send("r", nth(i), relayproto.ChannelWG, []byte("x"))
		m.handleFrame(r, relayproto.Status(nil, 0, relayproto.StatusDenied, nth(i), time.Time{}), false)
	}
	if len(r.unreachable) > maxTracked || len(r.sentTo) > maxTracked {
		t.Fatalf("tables grew past the cap: %d unreachable, %d sent", len(r.unreachable), len(r.sentTo))
	}
	// So does the one whose entries last longer than those of the others.
	for i, at := range []time.Time{time.Now(), time.Now().Add(statusWindow + time.Second)} {
		for j := range maxTracked {
			r.sent(nth(i*maxTracked+j), at)
			r.status(relayproto.StatusNotRegistered, nth(i*maxTracked+j), time.Time{}, at)
		}
	}
	if n := len(r.away); n != maxTracked {
		t.Fatalf("%d relays' answers that a peer isn't there are kept, want %d", n, maxTracked)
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
