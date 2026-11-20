// SPDX-License-Identifier: BSD-2-Clause

package wgpeer

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// checksum is the Internet checksum (RFC 1071).
func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// ICMP message types used here.
const (
	icmpEchoReply   = 0
	icmpEchoRequest = 8
)

// buildICMP returns an IPv4 packet carrying an ICMP echo message.
func buildICMP(src, dst netip.Addr, typ uint8, id, seq uint16, payload []byte) []byte {
	icmp := make([]byte, 8+len(payload))
	icmp[0] = typ
	binary.BigEndian.PutUint16(icmp[4:], id)
	binary.BigEndian.PutUint16(icmp[6:], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:], checksum(icmp))

	ip := make([]byte, 20+len(icmp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	ip[8] = 64 // TTL
	ip[9] = 1  // ICMP
	s, d := src.As4(), dst.As4()
	copy(ip[12:16], s[:])
	copy(ip[16:20], d[:])
	binary.BigEndian.PutUint16(ip[10:], checksum(ip[:20]))
	copy(ip[20:], icmp)
	return ip
}

// echo is a parsed ICMP echo request or reply.
type echo struct {
	src, dst netip.Addr
	typ      uint8
	id, seq  uint16
	payload  []byte
}

var errNotEcho = errors.New("not an ICMP echo packet")

// parseICMP parses a (possibly zero-padded) IPv4 ICMP echo packet.
func parseICMP(p []byte) (echo, error) {
	if len(p) < 28 || p[0]>>4 != 4 || p[9] != 1 {
		return echo{}, errNotEcho
	}
	ihl := int(p[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(p[2:]))
	if ihl < 20 || total > len(p) || total < ihl+8 {
		return echo{}, errNotEcho
	}
	if checksum(p[:ihl]) != 0 {
		return echo{}, errors.New("bad IPv4 header checksum")
	}
	icmp := p[ihl:total]
	if checksum(icmp) != 0 {
		return echo{}, errors.New("bad ICMP checksum")
	}
	if icmp[0] != icmpEchoReply && icmp[0] != icmpEchoRequest {
		return echo{}, errNotEcho
	}
	return echo{
		src:     netip.AddrFrom4([4]byte(p[12:16])),
		dst:     netip.AddrFrom4([4]byte(p[16:20])),
		typ:     icmp[0],
		id:      binary.BigEndian.Uint16(icmp[4:]),
		seq:     binary.BigEndian.Uint16(icmp[6:]),
		payload: icmp[8:],
	}, nil
}
