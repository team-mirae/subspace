// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/udpio"
)

// Queued datagrams keep their own bytes until the device reads them, even
// though their buffers are reused, and queueing one allocates nothing.
func TestQueuedDatagramsKeepTheirBytes(t *testing.T) {
	s := &Sock{in: make(chan inPacket, 4), closed: make(chan struct{})}
	from := netip.MustParseAddrPort("192.0.2.1:51820")
	big := bytes.Repeat([]byte{7}, inBufSize+100)
	src := []byte("first")
	s.push(src, from)
	copy(src, "XXXXX") // the caller's buffer is its own again at once
	s.push([]byte("second"), from)
	s.push(big, from)
	buf := make([]byte, 65535)
	for _, want := range [][]byte{[]byte("first"), []byte("second"), big} {
		n, got, err := s.ReadFromUDPAddrPort(buf)
		if err != nil || got != from || !bytes.Equal(buf[:n], want) {
			t.Fatalf("read %d bytes %q from %v (%v), want %d bytes", n, buf[:min(n, 16)], got, err, len(want))
		}
	}
	// Buffers that come back from the pool hold what was queued last.
	for i := range 4 {
		s.push(bytes.Repeat([]byte{byte(i)}, 100), from)
	}
	for i := range 4 {
		if n, _, _ := s.ReadFromUDPAddrPort(buf); !bytes.Equal(buf[:n], bytes.Repeat([]byte{byte(i)}, 100)) {
			t.Fatalf("read %d: %v", i, buf[:min(n, 16)])
		}
	}
	// A full queue drops, and the next read is still the right datagram.
	for i := range 6 {
		s.push([]byte{byte(i)}, from)
	}
	for i := range 4 {
		if n, _, _ := s.ReadFromUDPAddrPort(buf); n != 1 || buf[0] != byte(i) {
			t.Fatalf("read %d: %v", i, buf[:n])
		}
	}
	pkt := bytes.Repeat([]byte{1}, 1420)
	if a := testing.AllocsPerRun(1000, func() {
		s.push(pkt, from)
		s.ReadFromUDPAddrPort(buf)
	}); a > 0.1 {
		t.Errorf("%.2f allocations per queued datagram", a)
	}
}

// A read of the socket brings up to 16 messages of 64 datagrams at once
// (package udpio). While the device is busy they all wait for it, whether
// they came from a peer or through a relay, and none is lost.
func TestQueueHoldsARead(t *testing.T) {
	const oneRead = 16 * 64
	for _, relayed := range []bool{false, true} {
		n, p := newPunchNode(t), newRawPeer(t)
		n.paths.SetPeers(map[Key][]netip.AddrPort{p.key: nil})
		mac := bytes.Repeat([]byte{7}, 32)
		m, _ := n.sock.relays()
		r := m.relays["r"]
		r.udpAddr, r.key, r.macs = p.addr, mac, newMACers(mac)
		m.cfg.IsPeer = func(k Key) bool { return k == p.key }
		m.cfg.Deliver = func(src Key, _ byte, b []byte) { n.sock.Deliver(src, b) }
		n.sock.SetRelay(m, n.paths)

		datagram := func(i int) []byte { return binary.BigEndian.AppendUint32([]byte{4, 0, 0, 0}, uint32(i)) }
		w := udpio.NewWriter(p.udp)
		for i := 0; i < oneRead; {
			var ds []udpio.Datagram
			for range 64 {
				b := datagram(i)
				if relayed {
					b = relayproto.Deliver(mac, uint64(i+1), p.key, relayproto.ChannelWG, b)
				}
				ds = append(ds, udpio.Datagram{B: b, Addr: n.addr})
				i++
			}
			w.Send(ds)
			// (All of it is in the queue before there is more, so that none
			// is lost in the socket's own buffer.)
			for deadline := time.Now().Add(5 * time.Second); len(n.sock.in) < i; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("relayed %v: %d of %d datagrams wait for the device", relayed, len(n.sock.in), i)
				}
			}
		}
		buf := make([]byte, 2048)
		for i := range oneRead {
			if k, _, err := n.sock.ReadFromUDPAddrPort(buf); err != nil || !bytes.Equal(buf[:k], datagram(i)) {
				t.Fatalf("relayed %v: datagram %d is %x (%v)", relayed, i, buf[:k], err)
			}
		}
	}
}

// With the queue full nobody waits: what comes for the device is dropped,
// and the socket is still read, so that a peer's probe is answered (as an
// answer of a relay would be taken) while the device does nothing.
func TestFullQueueHoldsNobodyUp(t *testing.T) {
	n, p := newPunchNode(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{p.key: nil})
	fill := func() {
		for range inQueue + 10 {
			n.sock.push([]byte{4, 0, 0, 0}, p.addr)
		}
	}
	fill()
	if len(n.sock.in) != inQueue {
		t.Fatalf("%d datagrams in a queue of %d", len(n.sock.in), inQueue)
	}
	done := make(chan struct{})
	go func() {
		n.sock.Deliver(p.key, []byte{4, 0, 0, 1})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a relay's delivery waits for the device")
	}
	p.udp.WriteToUDPAddrPort([]byte{4, 0, 0, 2}, n.addr) // finds no room either
	if ack := p.answer(n, relayproto.Punch(p.punchKey(n.key), p.key, [relayproto.TxIDLen]byte{1})); ack == nil {
		t.Fatal("a probe got no answer while datagrams waited for the device")
	}
	// What was dropped takes no room afterwards.
	buf := make([]byte, 2048)
	for range inQueue {
		n.sock.ReadFromUDPAddrPort(buf)
	}
	fill()
	if len(n.sock.in) != inQueue {
		t.Fatalf("%d datagrams fit a queue of %d the second time", len(n.sock.in), inQueue)
	}
}

// The queue takes 4 MiB at the most, whatever the size of what is in it.
func TestQueueMemoryIsBounded(t *testing.T) {
	s := &Sock{in: make(chan inPacket, inQueue), closed: make(chan struct{})}
	from := netip.MustParseAddrPort("192.0.2.1:51820")
	for _, size := range []int{1, inBufSize, inBufSize + 1, 16 << 10, 65507} {
		b := make([]byte, size)
		for range 2 * inQueue {
			s.push(b, from)
		}
		count, held := len(s.in), 0
		if want := min(inQueue, (4<<20)/max(size, inBufSize)); count != want {
			t.Errorf("%d datagrams of %d bytes fit, want %d", count, size, want)
		}
		buf := make([]byte, 65535)
		for range count {
			n, _, _ := s.ReadFromUDPAddrPort(buf)
			held += n
		}
		if held > 4<<20 || s.inBytes.Load() != 0 {
			t.Errorf("%d bytes were queued, and %d count when none is", held, s.inBytes.Load())
		}
	}
}
