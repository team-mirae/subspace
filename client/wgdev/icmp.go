// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import "encoding/binary"

// The whole mesh range is routed into the tunnel, so that traffic for a
// mesh address never leaves by another route (findings #28). A packet for
// an address no peer has was dropped without a word, and whatever sent it
// waited out its own timeout. The device answers such a packet the way a
// router with no route does, with an ICMP error written back to the TUN,
// so a connection to a mesh address that isn't there fails at once
// (findings P11).

const (
	protoICMP   = 1
	protoICMPv6 = 58

	// How much of the packet an error quotes: all that fits in the
	// smallest datagram every host accepts (576 bytes for IPv4, RFC 1812;
	// 1280 for IPv6, RFC 4443).
	maxICMPv4 = 576
	maxICMPv6 = 1280
)

// unreachable answers pkt, which the OS sent into the tunnel for an
// address no peer has, with "host unreachable", up to a few a second. Not
// before the device was given its peers: in the moment between a start and
// the first SetPeers a peer's address is merely not known yet, and an
// error would fail a connection that a retransmission carries.
func (d *Device) unreachable(pkt []byte, w *work) {
	if !d.configured.Load() || !answerable(pkt) {
		return
	}
	d.limitMu.Lock()
	ok := d.unreach.take(d.now(), unreachRate, unreachBurst)
	d.limitMu.Unlock()
	if !ok {
		return
	}
	w.icmp = appendUnreachable(w.icmp[:0], pkt)
	d.tun.Write(w.icmp)
}

// answerable reports whether an ICMP error may be sent about pkt: not about
// another error (or any ICMP but an echo request), a fragment other than
// the first, or a packet to or from an address that is not one host's.
func answerable(pkt []byte) bool {
	switch {
	case len(pkt) >= 20 && pkt[0]>>4 == 4:
		ihl := int(pkt[0]&0xf) * 4
		if ihl < 20 || len(pkt) < ihl+8 || binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
			return false
		}
		src, dst := pkt[12:16], pkt[16:20]
		if src[0] == 0 || src[0] == 127 || src[0] >= 224 || dst[0] == 0 || dst[0] >= 224 {
			return false // unspecified, loopback, multicast, broadcast
		}
		return pkt[9] != protoICMP || pkt[ihl] == 8
	case len(pkt) >= 48 && pkt[0]>>4 == 6:
		src, dst := pkt[8:24], pkt[24:40]
		if src[0] == 0xff || dst[0] == 0xff || [16]byte(src) == [16]byte{} {
			return false // multicast, unspecified
		}
		// What the packet carries may come after extension headers: an
		// ICMPv6 error is one behind them too, and of a fragment other
		// than the first there is no telling what it is.
		next, off := pkt[6], 40
		for range 8 {
			if len(pkt) < off+8 {
				return false
			}
			switch next {
			case 0, 43, 60: // hop-by-hop options, routing, destination options
				next, off = pkt[off], off+8+int(pkt[off+1])*8
			case 51: // authentication
				next, off = pkt[off], off+8+int(pkt[off+1])*4
			case 44: // fragment
				if binary.BigEndian.Uint16(pkt[off+2:])&0xfff8 != 0 {
					return false
				}
				next, off = pkt[off], off+8
			default:
				return next != protoICMPv6 || pkt[off] == 128
			}
		}
	}
	return false
}

// appendUnreachable appends to b the ICMP (or ICMPv6) destination
// unreachable error for pkt, which answerable accepted. Its source is the
// address that isn't there: the answer seems to come from where the packet
// was going, as from a host on the way, and no address of this node (which
// the OS would refuse as a source on its own interface) is needed.
func appendUnreachable(b, pkt []byte) []byte {
	if pkt[0]>>4 == 4 {
		quoted := pkt[:min(len(pkt), maxICMPv4-28)]
		b = append(b,
			0x45, 0xc0, 0, 0, // version and header length, class (internetwork control), length (below)
			0, 0, 0x40, 0, // id, flags (don't fragment) and fragment offset
			64, protoICMP, 0, 0) // TTL, protocol, checksum (below)
		b = append(b, pkt[16:20]...) // from the packet's destination
		b = append(b, pkt[12:16]...) // to its source
		b = append(b, 3, 1, 0, 0, 0, 0, 0, 0)
		b = append(b, quoted...)
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		binary.BigEndian.PutUint16(b[10:], ^checksum(0, b[:20]))
		binary.BigEndian.PutUint16(b[22:], ^checksum(0, b[20:]))
		return b
	}
	quoted := pkt[:min(len(pkt), maxICMPv6-48)]
	b = append(b, 0x60, 0, 0, 0, 0, 0, protoICMPv6, 64) // version, payload length (below), next header, hop limit
	b = append(b, pkt[24:40]...)
	b = append(b, pkt[8:24]...)
	b = append(b, 1, 3, 0, 0, 0, 0, 0, 0) // destination unreachable: address unreachable
	b = append(b, quoted...)
	n := len(b) - 40
	binary.BigEndian.PutUint16(b[4:], uint16(n))
	// The ICMPv6 checksum covers a pseudo-header: both addresses, the
	// length and the next header.
	sum := uint32(checksum(0, b[8:40])) + uint32(n) + protoICMPv6
	binary.BigEndian.PutUint16(b[42:], ^checksum(sum, b[40:]))
	return b
}

// checksum adds the Internet checksum (RFC 1071) of b to sum and folds it:
// the 16-bit one's complement sum, not yet inverted.
func checksum(sum uint32, b []byte) uint16 {
	for len(b) >= 2 {
		sum += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}
