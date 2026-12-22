// SPDX-License-Identifier: BSD-2-Clause

// Command compact prints compact Delivers (07 §3.16) in both transports, made
// and taken apart again by an independent implementation of the text (Go
// standard library only), and checks both directions against upstream
// core/relayproto at commit 6e1fb4a (tag v0.5.20).
//
//	go run .     print the vectors (compare with expected-output.txt)
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/team-mirae/subspace/core/relayproto"
)

func hx(b []byte) string { return hex.EncodeToString(b) }

func fill(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func check(ok bool, what string) {
	if !ok {
		panic(what)
	}
}

// ---------------------------------------------------------------- sending (what a relay does)

// body returns kkk and the body for a payload on channel ch (07 §3.16).
func body(ch byte, payload []byte) (kkk byte, b []byte) {
	if ch == 2 {
		return 1, payload
	}
	if len(payload) < 16 || !bytes.Equal(payload[:4], []byte{4, 0, 0, 0}) {
		return 0, payload
	}
	keep := 8
	for keep > 1 && payload[8+keep-1] == 0 {
		keep--
	}
	if keep > 4 {
		return 0, payload
	}
	return byte(1 + keep), cat(payload[4:8], payload[8:8+keep], payload[16:])
}

func head(place int, kkk byte) []byte {
	if place > 0xff {
		return []byte{0x80 | 0x08 | kkk, byte(place >> 8), byte(place)}
	}
	return []byte{0x80 | kkk, byte(place)}
}

func mac(key, before []byte, ctr uint64, sender []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(before)
	h.Write(binary.BigEndian.AppendUint64(nil, ctr))
	h.Write(sender)
	return h.Sum(nil)[:16]
}

func udp(key []byte, ctr uint64, place int, sender []byte, kkk byte, b []byte) []byte {
	f := cat(head(place, kkk), []byte{byte(ctr >> 16), byte(ctr >> 8), byte(ctr)}, b)
	return append(f, mac(key, f, ctr, sender)...)
}

// ---------------------------------------------------------------- receiving (what a node does)

var (
	errMalformed = errors.New("malformed")
	errMAC       = errors.New("bad MAC")
)

// parseHead reads lead and sender.
func parseHead(f []byte, dsts [][]byte) (kkk byte, sender, rest []byte, err error) {
	if len(f) < 1 || f[0]&0xf0 != 0x80 || f[0]&7 > 5 {
		return 0, nil, nil, errMalformed
	}
	n, place := 2, 0
	if f[0]&8 != 0 {
		n = 3
	}
	if len(f) < n {
		return 0, nil, nil, errMalformed
	}
	for _, x := range f[1:n] {
		place = place<<8 | int(x)
	}
	if place >= len(dsts) || len(dsts[place]) != 32 {
		return 0, nil, nil, errMalformed
	}
	return f[0] & 7, dsts[place], f[n:], nil
}

// payloadOf puts the payload together again.
func payloadOf(kkk byte, b []byte) (ch byte, payload []byte, err error) {
	switch kkk {
	case 0:
		ch, payload = 1, b
	case 1:
		ch, payload = 2, b
	default:
		keep := int(kkk) - 1
		if len(b) < 4+keep {
			return 0, nil, errMalformed
		}
		ch, payload = 1, cat([]byte{4, 0, 0, 0}, b[:4], b[4:4+keep], make([]byte, 8-keep), b[4+keep:])
	}
	if len(payload) > 1500 {
		return 0, nil, errMalformed
	}
	return ch, payload, nil
}

func nearest(last uint64, low uint64) uint64 {
	next := last + 1
	c := next&^0xffffff + low
	if c+1<<23 <= next {
		c += 1 << 24
	} else if c > next+1<<23 && c >= 1<<24 {
		c -= 1 << 24
	}
	return c
}

func parseUDP(key, f []byte, last uint64, dsts [][]byte) (ctr uint64, sender []byte, ch byte, payload []byte, err error) {
	kkk, sender, rest, err := parseHead(f, dsts)
	if err != nil {
		return 0, nil, 0, nil, err
	}
	if len(rest) < 3+16 {
		return 0, nil, 0, nil, errMalformed
	}
	ctr = nearest(last, uint64(rest[0])<<16|uint64(rest[1])<<8|uint64(rest[2]))
	if !hmac.Equal(mac(key, f[:len(f)-16], ctr, sender), f[len(f)-16:]) {
		return 0, nil, 0, nil, errMAC
	}
	ch, payload, err = payloadOf(kkk, rest[3:len(rest)-16])
	return ctr, sender, ch, payload, err
}

func parseStream(f []byte, dsts [][]byte) (sender []byte, ch byte, payload []byte, err error) {
	kkk, sender, rest, err := parseHead(f, dsts)
	if err != nil {
		return nil, 0, nil, err
	}
	ch, payload, err = payloadOf(kkk, rest)
	return sender, ch, payload, err
}

// ---------------------------------------------------------------- main

func main() {
	key := fill(32, 0x20) // RelayRegistered.key
	// The dsts of the ticket bundle the session was registered with: 300
	// entries. Entry 3 is no key (31 bytes): it has a place that no frame may
	// name.
	dsts := make([][]byte, 300)
	for i := range dsts {
		s := sha256.Sum256(fmt.Appendf(nil, "subspace compact vector key %d", i))
		dsts[i] = s[:]
	}
	dsts[3] = dsts[3][:31]
	up := relayproto.NewMACer(key)
	senders := relayproto.SenderKeys(dsts)
	places := relayproto.SenderPlaces(dsts)

	fmt.Println("=== session")
	fmt.Println("session_key", hx(key))
	fmt.Println("dsts: 300 entries; entry i is SHA-256(\"subspace compact vector key <i in decimal>\"); of entry 3 only the first 31 bytes (no key)")
	for _, i := range []int{0, 1, 2, 3, 255, 256, 299} {
		fmt.Printf("dsts[%d] %s\n", i, hx(dsts[i]))
	}

	wg := func(counter uint64, rest []byte) []byte { // a WireGuard transport message
		return cat([]byte{4, 0, 0, 0}, []byte{0xa1, 0xb2, 0xc3, 0xd4}, binary.LittleEndian.AppendUint64(nil, counter), rest)
	}
	var frames [][]byte
	good := func(name string, ctr uint64, place int, ch byte, payload []byte) {
		sender := dsts[place]
		kkk, b := body(ch, payload)
		f := udp(key, ctr, place, sender, kkk, b)
		s := cat(head(place, kkk), b)
		var src [32]byte
		copy(src[:], sender)
		check(int(places[src]) == place, "place")
		check(bytes.Equal(f, relayproto.AppendCompact(nil, up, ctr, uint16(place), src, ch, payload)), name+": udp differs from upstream")
		check(bytes.Equal(s, relayproto.AppendCompact(nil, nil, 0, uint16(place), src, ch, payload)), name+": stream differs from upstream")
		check(len(f) == relayproto.CompactLen(uint16(place), ch, payload, true) && len(s) == relayproto.CompactLen(uint16(place), ch, payload, false), "length")
		last := ctr - 1
		c, from, gotCh, p, err := parseUDP(key, f, last, dsts)
		check(err == nil && c == ctr && bytes.Equal(from, sender) && gotCh == ch && bytes.Equal(p, payload), name+": own udp round trip")
		uc, us, uch, upl, err := up.ParseCompact(f, last, senders, nil)
		check(err == nil && uc == ctr && us == src && uch == ch && bytes.Equal(upl, payload), name+": upstream udp")
		from, gotCh, p, err = parseStream(s, dsts)
		check(err == nil && bytes.Equal(from, sender) && gotCh == ch && bytes.Equal(p, payload), name+": own stream round trip")
		us, uch, upl, err = relayproto.ParseCompactStream(s, senders, nil)
		check(err == nil && us == src && uch == ch && bytes.Equal(upl, payload), name+": upstream stream")
		full := relayproto.Deliver(key, ctr, src, ch, payload)
		fmt.Printf("--- %s\n", name)
		fmt.Printf("payload (%d) %s\n", len(payload), hx(payload))
		fmt.Printf("channel %d  sender dsts[%d]  counter %d  last accepted %d\n", ch, place, ctr, last)
		fmt.Printf("lead %02x  kkk %d  body (%d) %s\n", f[0], kkk, len(b), hx(b))
		fmt.Printf("mac_input %s\n", hx(cat(f[:len(f)-16], binary.BigEndian.AppendUint64(nil, ctr), sender)))
		fmt.Printf("mac %s\n", hx(f[len(f)-16:]))
		fmt.Printf("udp (%d; full Deliver: %d) %s\n", len(f), len(full), hx(f))
		fmt.Printf("stream (%d; with length prefix %d) %s\n", len(s), len(s)+2, hx(cat([]byte{byte(len(s) >> 8), byte(len(s))}, s)))
		frames = append(frames, f)
	}
	fmt.Println("=== frames: over UDP, and on the TLS stream with the 2-byte length prefix of 07 §3.11")
	tag := fill(16, 0xe0)
	good("WireGuard keepalive, WireGuard counter 7 (1 byte kept)", 1, 0, 1, wg(7, tag))
	good("transport message, WireGuard counter 0 (1 byte kept: the least is one)", 2, 1, 1, wg(0, cat(fill(16, 0x00), tag)))
	good("transport message, WireGuard counter 0x0102 (2 bytes kept)", 3, 1, 1, wg(0x0102, cat(fill(16, 0x00), tag)))
	good("transport message, WireGuard counter 0x010000 (3 bytes kept)", 4, 1, 1, wg(0x010000, tag))
	good("transport message, WireGuard counter 0xffffffff (4 bytes kept)", 5, 1, 1, wg(0xffffffff, tag))
	good("transport message, WireGuard counter 0x100000000 (5 bytes: sent as it is)", 6, 1, 1, wg(0x100000000, tag))
	good("a payload whose reserved bytes are not zero: sent as it is", 7, 1, 1, cat([]byte{4, 0, 1, 0}, fill(28, 0x10)))
	good("a payload of 15 bytes: sent as it is", 8, 1, 1, cat([]byte{4, 0, 0, 0}, fill(11, 0x10)))
	good("a key-exchange frame (channel 2)", 9, 2, 2, cat([]byte("SQ"), []byte{1, 0xde, 0xad, 0xbe, 0xef, 0, 1}, fill(43, 0x13)))
	good("place 255: one byte", 10, 255, 1, wg(9, tag))
	good("place 256: two bytes", 11, 256, 1, wg(9, tag))
	good("place 299: two bytes; session counter 0x123456789a, of which 24 bits are sent", 0x123456789a, 299, 1, wg(9, tag))
	good("empty payload on channel 1", 13, 0, 1, nil)

	fmt.Println("=== not the shortest form, but valid")
	{ // WireGuard counter 7 with 4 bytes kept; place 1 in two bytes
		f := cat([]byte{0x80 | 0x08 | 5, 0, 1}, []byte{0, 0, 20}, []byte{0xa1, 0xb2, 0xc3, 0xd4, 7, 0, 0, 0}, tag)
		f = append(f, mac(key, f, 20, dsts[1])...)
		_, _, _, p, err := parseUDP(key, f, 19, dsts)
		check(err == nil && bytes.Equal(p, wg(7, tag)), "long form")
		_, _, _, p, err = up.ParseCompact(f, 19, senders, nil)
		check(err == nil && bytes.Equal(p, wg(7, tag)), "long form upstream")
		fmt.Printf("udp, counter 20 %s\npayload %s\n", hx(f), hx(p))
	}

	fmt.Println("=== the counter: last accepted, 24 bits received -> counter")
	for _, c := range []struct{ last, low uint64 }{
		{0, 1}, {0, 5}, {0, 0}, {0, 0x800000}, {0, 0x800001}, {0, 0x800002}, {0, 0xffffff},
		{0xfffffe, 0xffffff}, {0xffffff, 0}, {0xffffff, 0xfffff0}, {0x1000000, 0xffffff},
		{0x17fffff, 0}, {0x1800000, 0}, {0x1800000, 1}, {0x1800000, 2}, {0x1234567899, 0x56789a},
		{0x12345fffff, 0x700000}, {0x12345fffff, 0xdfffff}, {0x12345fffff, 0xe00000}, {0x12345fffff, 0xe00001},
	} {
		got := nearest(c.last, c.low)
		var src [32]byte
		copy(src[:], dsts[0])
		// (upstream takes the frame only if it works out the same counter: the MAC has it)
		f := udp(key, got, 0, dsts[0], 0, nil)
		uc, _, _, _, err := up.ParseCompact(f, c.last, senders, nil)
		check(err == nil && uc == got, fmt.Sprintf("counter %x %x", c.last, c.low))
		fmt.Printf("last %#x low %#06x -> %#x\n", c.last, c.low, got)
	}

	fmt.Println("=== refused (over UDP; last accepted counter 0 unless said)")
	bad := func(name string, last uint64, f []byte, want error) {
		_, _, _, _, err := parseUDP(key, f, last, dsts)
		_, _, _, _, uerr := up.ParseCompact(f, last, senders, nil)
		check(err == want, name+": own")
		check(uerr != nil && (uerr == relayproto.ErrBadMAC) == (want == errMAC), name+": upstream")
		h := hx(f)
		if len(f) > 200 {
			h = fmt.Sprintf("%s... (%d bytes, SHA-256 %x)", hx(f[:32]), len(f), sha256.Sum256(f))
		}
		fmt.Printf("%-62s %-9v %s\n", name, want, h)
	}
	first := frames[0]
	edit := func(i int, x byte) []byte { f := bytes.Clone(first); f[i] ^= x; return f }
	again := func(ctr uint64, place int, sender []byte, lead byte, b []byte) []byte {
		f := cat([]byte{lead, byte(place)}, []byte{byte(ctr >> 16), byte(ctr >> 8), byte(ctr)}, b)
		return append(f, mac(key, f, ctr, sender)...)
	}
	bad("bit 0 of the last byte (MAC) flipped", 0, edit(len(first)-1, 1), errMAC)
	bad("bit 0 of byte 6 (body) flipped", 0, edit(6, 1), errMAC)
	bad("sender 0 changed to 1", 0, edit(1, 1), errMAC)
	bad("kind 2 changed to 3", 0, edit(0, 1), errMAC)
	bad("the counter changed from 1 to 0", 0, edit(4, 1), errMAC)
	bad("the first frame again, last accepted 2^24 + 1 (reads 2^24 + 1)", 1<<24+1, first, errMAC)
	fmt.Println("the next seven have the MAC of the sender they name (place 3: made with its 31 bytes; place 300: with dsts[0])")
	bad("kind 6, body 00 01 02 ... 13", 0, again(1, 0, dsts[0], 0x86, fill(20, 0)), errMalformed)
	bad("kind 7, the same body", 0, again(1, 0, dsts[0], 0x87, fill(20, 0)), errMalformed)
	bad("place 3, which is no key", 0, again(1, 3, dsts[3], 0x80, tag), errMalformed)
	{
		f := cat([]byte{0x88, 0x01, 0x2c, 0, 0, 1}, tag)
		bad("place 300, past the end", 0, append(f, mac(key, f, 1, dsts[0])...), errMalformed)
	}
	bad("kind 3 with the body 00 01 02 03 04 (6 bytes are the least)", 0, again(1, 0, dsts[0], 0x83, fill(5, 0)), errMalformed)
	bad("kind 0, a payload of 1501 zero bytes", 0, again(1, 0, dsts[0], 0x80, make([]byte, 1501)), errMalformed)
	bad("kind 2, a body of 1494 zero bytes: a payload of 1505", 0, again(1, 0, dsts[0], 0x82, make([]byte, 5+1489)), errMalformed)
	bad("shorter than lead, sender, counter and MAC", 0, first[:20], errMalformed)
	bad("lead alone", 0, first[:1], errMalformed)
	bad("no compact Deliver (0x90)", 0, edit(0, 0x10), errMalformed)

	fmt.Println("=== the replay window is the session's (07 §3.12): the first frame twice")
	var w relayproto.Replay
	for range 2 {
		c, _, _, _, err := parseUDP(key, first, w.Last(), dsts)
		check(err == nil, "replay")
		fmt.Printf("counter %d accepted %v\n", c, w.Accept(c))
	}
	fmt.Println("ALL CROSS-CHECKS PASSED")
}
