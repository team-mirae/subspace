// SPDX-License-Identifier: BSD-2-Clause

package relayproto

import (
	"crypto/hmac"
	"encoding/binary"
)

// ---- compact Deliver ----
//
// Every byte a relay sends is paid for, and a Deliver over UDP spends 61 of
// them around the payload: magic and type (4), counter (8), the sender's
// key (32), channel (1), MAC (16). In a session that agreed on it
// (api.RelayCapCompactDeliver) the relay says the same in 21, and leaves out
// of a WireGuard transport message the 8 to 11 bytes of its header that say
// nothing:
//
//	UDP:    lead (1) | sender (1 or 2) | counter (3) | body | MAC (16)
//	stream: lead (1) | sender (1 or 2) | body
//
// lead is 1000wkkk in binary. No other datagram on a node's sockets starts
// with such a byte: a frame with the magic starts with 'S', like a PQ
// exchange message, and a WireGuard message with 1 to 4. w says that sender
// takes two bytes (big-endian) instead of one, kkk what body is:
//
//	0     a ChannelWG payload as it is
//	1     a ChannelPQ payload as it is
//	2..5  a ChannelWG payload that is a WireGuard transport message, less
//	      its type and reserved bytes (always 4, 0, 0, 0) and the high
//	      bytes of its counter that are zero: receiver (4) | the counter's
//	      low kkk-1 bytes (little-endian) | the rest
//
// The receiver puts the payload together again byte for byte, so WireGuard
// sees what the peer sent.
//
// sender is the place of the sender's key in the destinations
// (api.Tickets.Dsts) of the ticket bundle the session was registered with,
// counted from 0. Both ends have that list, from the same signed payload,
// before the first frame, and it stands for as long as the session: nothing
// is announced, so nothing can be lost or come too late. Peer sets are
// mutual; a sender the node's bundle doesn't name (only a newer one does)
// is delivered in the full form, which stays valid in every session.
//
// counter is the low 24 bits of the counter that Deliver, Status and BindAck
// share. The receiver takes the value nearest to the one it expects next
// (compactCounter). It could be wrong only after 2^23 frames in a row that
// never arrived; a relay stops sending to a binding that isn't renewed for a
// minute, and the BindAck that renews it carries the counter in full.
//
// The MAC covers what the full form's does, the whole counter and the
// sender's key included:
//
//	HMAC-SHA256/128(session key, the frame before the MAC | counter (8) | sender's key (32))
//
// so a frame whose counter or sender the receiver would work out wrong is
// dropped, not taken for another's. Its input starts with lead, which no
// other frame's does, so no frame passes for one of another form.
const (
	compactLead    = 0x80
	compactMark    = 0xf0 // the bits of lead that every compact Deliver has the same
	compactWide    = 0x08
	compactBody    = 0x07
	compactWG      = 0
	compactPQ      = 1 // the transport forms follow: 1 + the bytes of WireGuard's counter kept
	compactMaxBody = 5
	compactCounter = 3

	// The WireGuard transport header: type and reserved (4), receiver (4),
	// counter (8, little-endian).
	wgTransport       = 4
	wgTransportHeader = 16
)

// IsCompact reports whether b starts as a compact Deliver does.
func IsCompact(b []byte) bool { return len(b) > 0 && b[0]&compactMark == compactLead }

// maxPlaces is how many destinations of a bundle have a place in compact
// frames.
const maxPlaces = 1 << 16

// SenderPlaces returns the place of each destination of a ticket bundle
// (api.Tickets.Dsts), for a relay that sends compact Delivers in the session
// the bundle was registered for.
func SenderPlaces(dsts [][]byte) map[[KeyLen]byte]uint16 {
	m := make(map[[KeyLen]byte]uint16, len(dsts))
	for i, k := range SenderKeys(dsts) {
		if k != ([KeyLen]byte{}) {
			m[k] = uint16(i)
		}
	}
	return m
}

// SenderKeys returns the keys of a bundle's destinations by their places,
// for the node that receives compact Delivers. An entry that is no key has
// the zero key in its place, which no frame may name.
func SenderKeys(dsts [][]byte) [][KeyLen]byte {
	l := make([][KeyLen]byte, min(len(dsts), maxPlaces))
	for i := range l {
		if len(dsts[i]) == KeyLen {
			l[i] = [KeyLen]byte(dsts[i])
		}
	}
	return l
}

// bodyKind returns the kind of body a payload is sent as, and how many of
// its bytes are left out.
func bodyKind(channel byte, payload []byte) (kind byte, less int) {
	if channel == ChannelPQ {
		return compactPQ, 0
	}
	if len(payload) < wgTransportHeader || binary.LittleEndian.Uint32(payload) != wgTransport {
		return compactWG, 0
	}
	keep := 1
	for c := binary.LittleEndian.Uint64(payload[8:]) >> 8; c != 0; c >>= 8 {
		keep++
	}
	if compactPQ+keep > compactMaxBody {
		return compactWG, 0
	}
	return byte(compactPQ + keep), 4 + 8 - keep
}

// CompactLen is the size of the compact Deliver for a payload from the
// sender at place: over UDP (counter and MAC) or on the TLS stream.
func CompactLen(place uint16, channel byte, payload []byte, udp bool) int {
	_, less := bodyKind(channel, payload)
	n := 1 + 1 + len(payload) - less
	if place > 0xff {
		n++
	}
	if udp {
		n += compactCounter + MACLen
	}
	return n
}

// AppendCompact appends to dst the compact Deliver for a payload from src,
// whose place in the receiving node's bundle is place; m is that node's
// MACer (nil on the TLS stream, where ctr isn't sent either).
func AppendCompact(dst []byte, m *MACer, ctr uint64, place uint16, src [KeyLen]byte, channel byte, payload []byte) []byte {
	at := len(dst)
	kind, less := bodyKind(channel, payload)
	lead := compactLead | kind
	if place > 0xff {
		dst = append(dst, lead|compactWide, byte(place>>8), byte(place))
	} else {
		dst = append(dst, lead, byte(place))
	}
	if m != nil {
		dst = append(dst, byte(ctr>>16), byte(ctr>>8), byte(ctr))
	}
	if less > 0 {
		dst = append(dst, payload[4:wgTransportHeader-(less-4)]...)
		payload = payload[wgTransportHeader:]
	}
	dst = append(dst, payload...)
	if m != nil {
		dst = append(dst, m.compactMAC(dst[at:], ctr, src)...)
	}
	return dst
}

// compactMAC is the MAC of a compact Deliver, b being the frame before it.
func (m *MACer) compactMAC(b []byte, ctr uint64, src [KeyLen]byte) []byte {
	binary.BigEndian.PutUint64(m.tail[:], ctr)
	copy(m.tail[CounterLen:], src[:])
	m.h.Reset()
	m.h.Write(b)
	m.h.Write(m.tail[:])
	return m.h.Sum(m.sum[:0])[:MACLen]
}

// ParseCompact parses a compact Deliver that came over UDP and checks its
// MAC with m's session key. last is the highest counter accepted in the
// session (Replay.Last), senders its bundle's keys (SenderKeys). Check ctr
// against the Replay window Deliver, Status and BindAck share.
//
// The payload is part of b, or, if bytes left out of it had to be put back,
// was written to buf (a new buffer if buf's capacity is too small).
func (m *MACer) ParseCompact(b []byte, last uint64, senders [][KeyLen]byte, buf []byte) (ctr uint64, src [KeyLen]byte, channel byte, payload []byte, err error) {
	kind, src, rest, err := compactHead(b, senders)
	if err != nil {
		return 0, src, 0, nil, err
	}
	if len(rest) < compactCounter+MACLen {
		return 0, src, 0, nil, ErrMalformed
	}
	ctr = nearestCounter(last, uint32(rest[0])<<16|uint32(rest[1])<<8|uint32(rest[2]))
	n := len(b) - MACLen
	if !hmac.Equal(m.compactMAC(b[:n], ctr, src), b[n:]) {
		return 0, src, 0, nil, ErrBadMAC
	}
	channel, payload, err = compactPayload(kind, rest[compactCounter:len(rest)-MACLen], buf)
	return ctr, src, channel, payload, err
}

// ParseCompactStream is ParseCompact for a frame of the TLS stream, which
// carries neither counter nor MAC.
func ParseCompactStream(b []byte, senders [][KeyLen]byte, buf []byte) (src [KeyLen]byte, channel byte, payload []byte, err error) {
	kind, src, rest, err := compactHead(b, senders)
	if err != nil {
		return src, 0, nil, err
	}
	channel, payload, err = compactPayload(kind, rest, buf)
	return src, channel, payload, err
}

// compactHead reads lead and sender; rest is what follows them.
func compactHead(b []byte, senders [][KeyLen]byte) (kind byte, src [KeyLen]byte, rest []byte, err error) {
	if !IsCompact(b) || b[0]&compactBody > compactMaxBody {
		return 0, src, nil, ErrMalformed
	}
	place, n := 0, 2
	if b[0]&compactWide != 0 {
		n = 3
	}
	if len(b) < n {
		return 0, src, nil, ErrMalformed
	}
	for _, x := range b[1:n] {
		place = place<<8 | int(x)
	}
	if place >= len(senders) || senders[place] == ([KeyLen]byte{}) {
		return 0, src, nil, ErrMalformed
	}
	return b[0] & compactBody, senders[place], b[n:], nil
}

// compactPayload is the payload a body stands for.
func compactPayload(kind byte, body, buf []byte) (channel byte, payload []byte, err error) {
	switch kind {
	case compactWG:
		channel, payload = ChannelWG, body
	case compactPQ:
		channel, payload = ChannelPQ, body
	default:
		keep := int(kind) - compactPQ
		if len(body) < 4+keep {
			return 0, nil, ErrMalformed
		}
		var h [wgTransportHeader]byte
		h[0] = wgTransport
		copy(h[4:], body[:4+keep])
		channel, payload = ChannelWG, append(append(buf[:0], h[:]...), body[4+keep:]...)
	}
	if len(payload) > MaxPayload {
		return 0, nil, ErrMalformed
	}
	return channel, payload, nil
}

// nearestCounter is the counter with the low 24 bits low that is nearest to
// the one after last (the later of two that are equally near). Counters end
// at 2^64-1 and don't start over: it compares distances, which don't wrap
// around there as sums would.
func nearestCounter(last uint64, low uint32) uint64 {
	const span = 1 << (8 * compactCounter)
	next := max(last, last+1)
	c := next&^(span-1) | uint64(low)
	switch {
	case c < next && next-c >= span/2 && c+span > c:
		c += span
	case c > next && c-next > span/2 && c >= span:
		c -= span
	}
	return c
}
