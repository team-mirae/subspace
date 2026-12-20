// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

// A relay names the sender of what it delivers. The kernel would take a
// peer's packets from whichever forwarder socket they arrive on and move
// the peer's endpoint there, so the forwarder passes a relayed datagram
// only if it is the named peer's: an initiation must carry that peer's
// static key, anything else a receiver index the kernel used with that
// peer through here.
func TestForwarderDropsRelabelledDatagrams(t *testing.T) {
	m, _, _, _, _ := relayFrames(t, nil)
	kernel, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer kernel.Close()
	nk, _ := wireguard.GeneratePrivateKey(nil)
	qk, _ := wireguard.GeneratePrivateKey(nil)
	pk, _ := wireguard.GeneratePrivateKey(nil)
	q, p := Key(qk.Public()), Key(pk.Public())

	var paths *Paths
	f := NewForwarder(uint16(kernel.LocalAddr().(*net.UDPAddr).Port), m, func() *Paths { return paths })
	defer f.Close()
	if err := f.SetIdentity(nk); err != nil {
		t.Fatal(err)
	}
	paths = NewPaths(m, f.Endpoint)
	paths.SetPeers(map[Key][]netip.AddrPort{q: nil, p: nil})

	// got reports what the kernel received next, and from which peer's
	// forwarder socket.
	got := func() (string, Key) {
		t.Helper()
		buf := make([]byte, 2048)
		kernel.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, from, err := kernel.ReadFromUDPAddrPort(buf)
		if err != nil {
			return "", Key{}
		}
		for _, k := range []Key{q, p} {
			if f.Endpoint(k) == from {
				return string(buf[:n]), k
			}
		}
		return string(buf[:n]), Key{}
	}

	// Q's initiation, delivered as P's, doesn't reach the kernel; as Q's,
	// it does.
	lq, _ := wireguard.NewLocal(qk)
	init, err := lq.NewPeer(nk.Public()).CreateInitiation(7)
	if err != nil {
		t.Fatal(err)
	}
	f.Endpoint(p)
	f.Endpoint(q)
	f.Deliver(p, init)
	if s, _ := got(); s != "" {
		t.Fatal("Q's initiation reached the kernel as P's")
	}
	f.Deliver(q, init)
	if s, from := got(); s != string(init) || from != q {
		t.Fatal("Q's initiation did not reach the kernel as Q's")
	}

	// The kernel sends Q a handshake message with its index 0x1234 (an
	// initiation; a response works the same).
	hs := make([]byte, wireguard.MessageInitiationSize)
	hs[0] = wireguard.MessageInitiationType
	binary.LittleEndian.PutUint32(hs[4:], 0x1234)
	if _, err := kernel.WriteToUDPAddrPort(hs, f.Endpoint(q)); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); ; {
		f.mu.Lock()
		owner, ok := f.owner[0x1234]
		f.mu.Unlock()
		if ok && owner == q {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the kernel's index was not learned")
		}
		time.Sleep(5 * time.Millisecond)
	}

	transport := func(idx uint32) []byte {
		b := make([]byte, wireguard.MessageTransportMinSize+16)
		b[0] = wireguard.MessageTransportType
		binary.LittleEndian.PutUint32(b[4:], idx)
		return b
	}
	resp := make([]byte, wireguard.MessageResponseSize)
	resp[0] = wireguard.MessageResponseType
	binary.LittleEndian.PutUint32(resp[8:], 0x1234)

	for _, msg := range [][]byte{transport(0x1234), resp} {
		f.Deliver(p, msg)
		if s, _ := got(); s != "" {
			t.Fatalf("Q's message (type %d) reached the kernel as P's", msg[0])
		}
		f.Deliver(q, msg)
		if s, from := got(); s != string(msg) || from != q {
			t.Fatalf("Q's message (type %d) did not reach the kernel", msg[0])
		}
	}
	// An index the kernel never sent through here.
	f.Deliver(q, transport(0x9999))
	if s, _ := got(); s != "" {
		t.Fatal("a message for an unknown index reached the kernel")
	}

	// A peer that leaves takes its indexes along.
	f.Retain(map[Key]bool{p: true})
	f.mu.Lock()
	_, ok := f.owner[0x1234]
	f.mu.Unlock()
	if ok {
		t.Fatal("a removed peer's index was kept")
	}
}

// What the kernel sends a relayed peer goes to the relay, up to the most a
// relay carries; anything larger is dropped at the forwarder, whole, and
// what comes after it still goes.
func TestForwarderSendsWhatARelayCarries(t *testing.T) {
	m, r, _, _, _ := relayFrames(t, nil)
	r.udpOK = time.Now().Add(time.Hour)
	sent := make(chan int, 8)
	m.cfg.SendUDP = func(b []byte, _ netip.AddrPort) error {
		d, err := relayproto.ParseData(b, true)
		if err != nil {
			t.Error(err)
		}
		sent <- len(d.Payload)
		return nil
	}
	kernel, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer kernel.Close()
	var peer Key
	peer[0] = 1
	var paths *Paths
	f := NewForwarder(uint16(kernel.LocalAddr().(*net.UDPAddr).Port), m, func() *Paths { return paths })
	defer f.Close()
	paths = NewPaths(m, f.Endpoint)
	paths.SetPeers(map[Key][]netip.AddrPort{peer: nil})

	for _, n := range []int{relayproto.MaxPayload, relayproto.MaxPayload + 1, 9000, 200} {
		msg := make([]byte, n)
		msg[0] = wireguard.MessageTransportType
		if _, err := kernel.WriteToUDPAddrPort(msg, f.Endpoint(peer)); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []int{relayproto.MaxPayload, 200} {
		select {
		case n := <-sent:
			if n != want {
				t.Fatalf("a %d-byte payload went to the relay, want %d", n, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("the %d-byte datagram did not go to the relay", want)
		}
	}
	select {
	case n := <-sent:
		t.Fatalf("a %d-byte payload went to the relay", n)
	case <-time.After(100 * time.Millisecond):
	}
}
