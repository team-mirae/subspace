// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// ipChecksumOK verifies an Internet checksum over b (which includes the
// checksum field).
func ipChecksumOK(pseudo uint32, b []byte) bool { return checksum(pseudo, b) == 0xffff }

// Findings P11: the whole mesh range is routed into the tunnel, and a
// packet for a mesh address no peer has was dropped in silence: a
// connection to it hung for its own timeout. It is answered with an ICMP
// "host unreachable" now.
func TestUnreachableIsAnswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		nowhere := netip.MustParseAddr("10.96.0.50")
		pkt := udpPacket(ipA, nowhere, bytes.Repeat([]byte("to nobody "), 100))
		// A device that was not given its peers yet says nothing: it
		// doesn't know who is there.
		fresh := n.node(t, "192.0.2.9:41820", ipA, Options{})
		defer fresh.dev.Close()
		fresh.tun.in <- pkt
		synctest.Wait()
		if fresh.tun.got() != nil {
			t.Fatal("an ICMP error from a device that has not been told its peers")
		}
		// Told that there are none (the node failed closed): it answers.
		fresh.dev.SetPeers(nil)
		fresh.tun.in <- pkt
		synctest.Wait()
		if fresh.tun.got() == nil {
			t.Fatal("no ICMP error from a device with no peers")
		}

		a, b := established(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		a.tun.in <- pkt
		synctest.Wait()
		reply := a.tun.got()
		if len(reply) != maxICMPv4 || reply[0] != 0x45 || reply[9] != protoICMP {
			t.Fatalf("no ICMP error for a packet to an address no peer has (%d bytes written back)", len(reply))
		}
		src, _ := srcAddr(reply)
		dst, _ := dstAddr(reply)
		if src != nowhere || dst != ipA {
			t.Fatalf("the error goes from %v to %v, want from the missing address to the sender", src, dst)
		}
		if reply[20] != 3 || reply[21] != 1 {
			t.Fatalf("ICMP type %d code %d, want destination unreachable, host unreachable", reply[20], reply[21])
		}
		if int(binary.BigEndian.Uint16(reply[2:4])) != len(reply) || !ipChecksumOK(0, reply[:20]) || !ipChecksumOK(0, reply[20:]) {
			t.Fatal("bad length or checksum in the ICMP error")
		}
		if !bytes.Equal(reply[28:], pkt[:len(reply)-28]) {
			t.Fatal("the error doesn't quote the packet")
		}
		if got := b.tun.got(); got != nil {
			t.Fatal("the packet went to a peer")
		}

		// A burst is answered a few times, not every time.
		for range 200 {
			a.tun.in <- pkt
		}
		synctest.Wait()
		burst := 0
		for a.tun.got() != nil {
			burst++
		}
		if burst == 0 || burst > unreachBurst {
			t.Fatalf("%d errors for a burst of 200 packets, want up to %d", burst, unreachBurst)
		}
		time.Sleep(10 * time.Second)

		// IPv6.
		v6 := func(src, dst netip.Addr, next byte, payload []byte) []byte {
			p := make([]byte, 40+len(payload))
			p[0] = 0x60
			binary.BigEndian.PutUint16(p[4:], uint16(len(payload)))
			p[6], p[7] = next, 64
			s, d := src.As16(), dst.As16()
			copy(p[8:], s[:])
			copy(p[24:], d[:])
			copy(p[40:], payload)
			return p
		}
		a6, n6 := netip.MustParseAddr("fd00:96::2"), netip.MustParseAddr("fd00:96::50")
		pkt6 := v6(a6, n6, 17, make([]byte, 1300))
		a.tun.in <- pkt6
		synctest.Wait()
		reply = a.tun.got()
		if len(reply) != maxICMPv6 || reply[0]>>4 != 6 || reply[6] != protoICMPv6 || reply[40] != 1 || reply[41] != 3 {
			t.Fatalf("no ICMPv6 address-unreachable error (%d bytes written back)", len(reply))
		}
		src, _ = srcAddr(reply)
		dst, _ = dstAddr(reply)
		if src != n6 || dst != a6 || int(binary.BigEndian.Uint16(reply[4:6])) != len(reply)-40 {
			t.Fatalf("ICMPv6 error from %v to %v, payload length %d", src, dst, binary.BigEndian.Uint16(reply[4:6]))
		}
		pseudo := uint32(checksum(0, reply[8:40])) + uint32(len(reply)-40) + protoICMPv6
		if !ipChecksumOK(pseudo, reply[40:]) {
			t.Fatal("bad ICMPv6 checksum")
		}
		if !bytes.Equal(reply[48:], pkt6[:len(reply)-48]) {
			t.Fatal("the ICMPv6 error doesn't quote the packet")
		}

		// Never about an error, a later fragment, multicast or a packet
		// with no proper source; an echo request is answered.
		quiet := map[string][]byte{}
		icmpErr := udpPacket(ipA, nowhere, make([]byte, 40))
		icmpErr[9], icmpErr[20] = protoICMP, 3
		quiet["an ICMP error"] = icmpErr
		frag := udpPacket(ipA, nowhere, make([]byte, 40))
		binary.BigEndian.PutUint16(frag[6:], 100)
		quiet["a later fragment"] = frag
		quiet["multicast"] = udpPacket(ipA, netip.MustParseAddr("224.0.0.251"), make([]byte, 40))
		quiet["broadcast"] = udpPacket(ipA, netip.MustParseAddr("255.255.255.255"), make([]byte, 40))
		quiet["no source"] = udpPacket(netip.MustParseAddr("0.0.0.0"), nowhere, make([]byte, 40))
		quiet["IPv6 multicast"] = v6(a6, netip.MustParseAddr("ff02::fb"), 17, make([]byte, 40))
		quiet["an ICMPv6 error"] = v6(a6, n6, protoICMPv6, []byte{1, 0, 0, 0, 0, 0, 0, 0})
		quiet["a neighbour solicitation"] = v6(a6, n6, protoICMPv6, []byte{135, 0, 0, 0, 0, 0, 0, 0})
		quiet["a truncated packet"] = udpPacket(ipA, nowhere, nil)[:24]
		// IPv6 extension headers: next header, length in 8-byte units past
		// the first, six bytes of padding; a fragment header's offset is in
		// its third and fourth bytes.
		ext := func(next byte, payload ...byte) []byte { return append([]byte{next, 0, 1, 4, 0, 0, 0, 0}, payload...) }
		fragment := func(next byte, offset uint16, payload ...byte) []byte {
			return append([]byte{next, 0, byte(offset >> 5), byte(offset<<3) | 1, 0, 0, 0, 7}, payload...)
		}
		quiet["an ICMPv6 error behind a hop-by-hop header"] = v6(a6, n6, 0, ext(protoICMPv6, 1, 0, 0, 0, 0, 0, 0, 0))
		quiet["an ICMPv6 error behind two headers"] = v6(a6, n6, 0, ext(60, ext(protoICMPv6, 3, 0, 0, 0, 0, 0, 0, 0)...))
		quiet["a later IPv6 fragment"] = v6(a6, n6, 44, fragment(17, 185, make([]byte, 8)...))
		quiet["an ICMPv6 error in a first fragment"] = v6(a6, n6, 44, fragment(protoICMPv6, 0, 1, 0, 0, 0, 0, 0, 0, 0))
		quiet["an IPv6 packet that ends in its extension headers"] = v6(a6, n6, 0, []byte{17, 5, 1, 4, 0, 0, 0, 0})
		quiet["an IPv6 packet of nothing but extension headers"] = v6(a6, n6, 0, bytes.Repeat(ext(0), 12))
		for name, p := range quiet {
			a.tun.in <- p
			synctest.Wait()
			if got := a.tun.got(); got != nil {
				t.Errorf("%s was answered with an ICMP error", name)
			}
		}
		time.Sleep(10 * time.Second)
		echo := udpPacket(ipA, nowhere, make([]byte, 40))
		echo[9], echo[20] = protoICMP, 8
		answered := map[string][]byte{
			"an echo request":                             echo,
			"an ICMPv6 echo request":                      v6(a6, n6, protoICMPv6, []byte{128, 0, 0, 0, 0, 0, 0, 0}),
			"an ICMPv6 echo request behind a header":      v6(a6, n6, 60, ext(protoICMPv6, 128, 0, 0, 0, 0, 0, 0, 0)),
			"a first IPv6 fragment":                       v6(a6, n6, 44, fragment(17, 0, make([]byte, 8)...)),
			"UDP behind hop-by-hop and routing headers":   v6(a6, n6, 0, ext(43, ext(17, make([]byte, 8)...)...)),
			"UDP behind an authentication header":         v6(a6, n6, 51, append([]byte{17, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, make([]byte, 8)...)),
			"TCP to a missing address, as any connect is": v6(a6, n6, 6, make([]byte, 20)),
		}
		for name, p := range answered {
			a.tun.in <- p
			synctest.Wait()
			if a.tun.got() == nil {
				t.Errorf("%s to a missing address got no error", name)
			}
		}
	})
}
