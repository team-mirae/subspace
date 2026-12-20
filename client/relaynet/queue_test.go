// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bytes"
	"net/netip"
	"testing"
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
