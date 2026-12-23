// SPDX-License-Identifier: BSD-2-Clause

package relayproto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"testing"
)

// transport is a WireGuard transport message with the counter ctr and n
// bytes after its header.
func transport(receiver uint32, ctr uint64, n int) []byte {
	b := binary.LittleEndian.AppendUint32([]byte{4, 0, 0, 0}, receiver)
	b = binary.LittleEndian.AppendUint64(b, ctr)
	rest := make([]byte, n)
	rand.Read(rest)
	return append(b, rest...)
}

func senders(n int) [][KeyLen]byte {
	l := make([][KeyLen]byte, n)
	for i := range l {
		rand.Read(l[i][:])
	}
	return l
}

// The wire form, spelled out: other clients are written to it.
func TestCompactWireForm(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	from := senders(300)
	mac := func(parts ...[]byte) []byte {
		h := hmac.New(sha256.New, key)
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)[:16]
	}
	const ctr = 0x0102030405
	full := []byte{0, 0, 0, 1, 2, 3, 4, 5}
	wg := append([]byte{4, 0, 0, 0, 0xa1, 0xa2, 0xa3, 0xa4, 0x39, 0x30, 0, 0, 0, 0, 0, 0}, "ciphertext and tag"...)
	for _, c := range []struct {
		name    string
		place   uint16
		channel byte
		payload []byte
		head    []byte // lead and sender
		body    []byte
	}{
		{"transport", 9, ChannelWG, wg, []byte{0x83, 9}, append([]byte{0xa1, 0xa2, 0xa3, 0xa4, 0x39, 0x30}, "ciphertext and tag"...)},
		{"transport, wide place", 0x0123, ChannelWG, wg, []byte{0x8b, 1, 0x23}, append([]byte{0xa1, 0xa2, 0xa3, 0xa4, 0x39, 0x30}, "ciphertext and tag"...)},
		{"other WireGuard", 0, ChannelWG, []byte{2, 0, 0, 0, 1}, []byte{0x80, 0}, []byte{2, 0, 0, 0, 1}},
		{"PQ", 255, ChannelPQ, []byte("SQ"), []byte{0x81, 255}, []byte("SQ")},
	} {
		src := from[c.place]
		stream := append(bytes.Clone(c.head), c.body...)
		if got := AppendCompact(nil, nil, 0, c.place, src, c.channel, c.payload); !bytes.Equal(got, stream) {
			t.Errorf("%s: stream frame %x, want %x", c.name, got, stream)
		}
		udp := append(append(bytes.Clone(c.head), 3, 4, 5), c.body...)
		udp = append(udp, mac(udp, full, src[:])...)
		if got := AppendCompact(nil, NewMACer(key), ctr, c.place, src, c.channel, c.payload); !bytes.Equal(got, udp) {
			t.Errorf("%s: UDP frame %x, want %x", c.name, got, udp)
		}
	}
}

// Whatever the payload, it arrives byte for byte, with the sender, channel
// and counter of the full form; the frame has the size CompactLen says and
// is never larger than the full one.
func TestCompactRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	m := NewMACer(key)
	from := senders(1 << 16)
	odd := transport(1, 5, 40)
	odd[2] = 1 // reserved bytes in use
	payloads := map[string][]byte{
		"empty": {}, "one byte": {4}, "short": {4, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0}, "header only": transport(1, 1, 0),
		"initiation": append([]byte{1, 0, 0, 0}, make([]byte, 144)...), "reserved": odd, "full size": transport(1, 1, MaxPayload-16),
	}
	for _, c := range []uint64{0, 1, 0xff, 0x100, 0xffff, 0x10000, 0xffffff, 0x1000000, 0xffffffff, 0x100000000, 1 << 63} {
		payloads[fmt.Sprintf("transport %#x", c)] = transport(0xdeadbeef, c, 48)
	}
	buf := make([]byte, MaxPayload)
	for name, p := range payloads {
		for _, ch := range []byte{ChannelWG, ChannelPQ} {
			for _, place := range []uint16{0, 255, 256, 65535} {
				const ctr = 1<<24 + 77
				f := AppendCompact([]byte("before"), m, ctr, place, from[place], ch, p)[len("before"):]
				if len(f) != CompactLen(place, ch, p, true) || len(f) > DeliverLen(len(p), true)-39 {
					t.Fatalf("%s: %d bytes, CompactLen %d, full form %d", name, len(f), CompactLen(place, ch, p, true), DeliverLen(len(p), true))
				}
				got, src, c, q, err := m.ParseCompact(f, ctr-1, from, buf)
				if err != nil || got != ctr || src != from[place] || c != ch || !bytes.Equal(q, p) {
					t.Fatalf("%s from %d on %d: counter %d, channel %d, %x, %v", name, place, ch, got, c, q, err)
				}
				s := AppendCompact(nil, nil, 0, place, from[place], ch, p)
				if len(s) != CompactLen(place, ch, p, false) || len(s) > DeliverLen(len(p), false)-34 {
					t.Fatalf("%s on the stream: %d bytes, CompactLen %d", name, len(s), CompactLen(place, ch, p, false))
				}
				src, c, q, err = ParseCompactStream(s, from, buf)
				if err != nil || src != from[place] || c != ch || !bytes.Equal(q, p) {
					t.Fatalf("%s on the stream: channel %d, %x, %v", name, c, q, err)
				}
			}
		}
	}
}

// The bytes a delivery takes, next to the full form: the numbers in
// docs/relay.md.
func TestCompactSaves(t *testing.T) {
	for _, c := range []struct {
		name    string
		channel byte
		payload []byte
		udp     int // bytes saved over UDP
		stream  int
	}{
		{"keepalive early in a session", ChannelWG, transport(1, 9, 16), 51, 46},
		{"full packet", ChannelWG, transport(1, 70000, 1296), 49, 44},
		{"initiation", ChannelWG, append([]byte{1, 0, 0, 0}, make([]byte, 144)...), 40, 35},
		{"PQ fragment", ChannelPQ, make([]byte, 1209), 40, 35},
	} {
		if n := DeliverLen(len(c.payload), true) - CompactLen(3, c.channel, c.payload, true); n != c.udp {
			t.Errorf("%s: %d bytes less over UDP, want %d", c.name, n, c.udp)
		}
		if n := DeliverLen(len(c.payload), false) - CompactLen(3, c.channel, c.payload, false); n != c.stream {
			t.Errorf("%s: %d bytes less on the stream, want %d", c.name, n, c.stream)
		}
	}
}

// A frame that was changed anywhere, made with another key or for another
// list of senders is refused, and so is one that is another frame's bytes.
func TestCompactAuthenticated(t *testing.T) {
	key, other := make([]byte, 32), make([]byte, 32)
	rand.Read(key)
	rand.Read(other)
	from := senders(20)
	m := NewMACer(key)
	p := transport(1, 300, 48)
	f := AppendCompact(nil, m, 1000, 4, from[4], ChannelWG, p)
	refused := func(what string, b []byte, last uint64, from [][KeyLen]byte, m *MACer) {
		t.Helper()
		if _, src, _, q, err := m.ParseCompact(b, last, from, nil); err == nil {
			t.Fatalf("%s: accepted, from %x: %x", what, src[:4], q)
		}
	}
	for i := range f {
		for _, bit := range []byte{1, 0x80} {
			b := bytes.Clone(f)
			b[i] ^= bit
			refused(fmt.Sprintf("byte %d changed", i), b, 999, from, m)
		}
		refused(fmt.Sprintf("cut to %d", i), f[:i], 999, from, m)
	}
	refused("longer", append(bytes.Clone(f), 0), 999, from, m)
	refused("another key", f, 999, from, NewMACer(other))
	moved := bytes.Clone(f)
	refused("another list of senders", moved, 999, senders(20), m)
	refused("sender beyond the list", f, 999, from[:4], m)
	gone := append([][KeyLen]byte{}, from...)
	gone[4] = [KeyLen]byte{}
	refused("a place without a key", f, 999, gone, m)
	// The counter's high bytes aren't sent but are covered: a copy that
	// comes 2^24 frames later is not taken for a new one.
	refused("the same low bits later on", f, 999+1<<24, from, m)

	// Under one key, neither form passes for the other.
	full := AppendDeliver(nil, m, 1000, from[4], ChannelWG, p)
	refused("a full Deliver", full, 999, from, m)
	if _, _, _, _, err := m.ParseDeliver(f); err == nil {
		t.Fatal("a compact Deliver parsed as a full one")
	}
}

func TestCompactMalformed(t *testing.T) {
	key := make([]byte, 32)
	m := NewMACer(key)
	from := senders(3)
	sign := func(ctr uint64, src [KeyLen]byte, b ...byte) []byte { return append(b, m.compactMAC(b, ctr, src)...) }
	for name, b := range map[string][]byte{
		"empty": {}, "lead only": {0x80}, "wide, one byte of it": {0x88, 0}, "no counter": {0x80, 0}, "no MAC": {0x80, 0, 0, 0, 1},
		"kind 6": sign(1, from[0], 0x86, 0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7), "transport without its counter": sign(1, from[0], 0x82, 0, 0, 0, 1, 1, 2, 3, 4),
		"too long":          sign(1, from[0], append([]byte{0x80, 0, 0, 0, 1}, make([]byte, MaxPayload+1)...)...),
		"too long expanded": sign(1, from[0], append([]byte{0x82, 0, 0, 0, 1}, make([]byte, MaxPayload-10)...)...),
	} {
		if _, _, _, p, err := m.ParseCompact(b, 0, from, nil); err == nil {
			t.Errorf("%s: parsed, %d bytes", name, len(p))
		}
	}
	for name, b := range map[string][]byte{"empty": {}, "lead only": {0x80}, "kind 7": {0x87, 0, 1, 2, 3, 4, 5, 6, 7}, "transport cut": {0x83, 0, 1, 2, 3, 4, 5}, "beyond the list": {0x80, 3}} {
		if _, _, p, err := ParseCompactStream(b, from, nil); err == nil {
			t.Errorf("%s on the stream: parsed, %d bytes", name, len(p))
		}
	}
	// Longest that fits.
	if _, _, _, p, err := m.ParseCompact(sign(1, from[0], append([]byte{0x82, 0, 0, 0, 1}, make([]byte, MaxPayload-11)...)...), 0, from, nil); err != nil || len(p) != MaxPayload {
		t.Errorf("longest payload: %d bytes, %v", len(p), err)
	}
}

// The first byte tells a compact Deliver from everything else that arrives
// on a node's sockets.
func TestCompactDistinct(t *testing.T) {
	for b := range 256 {
		if got, want := IsCompact([]byte{byte(b), 0, 0, 0, 0}), b >= 0x80 && b <= 0x8f; got != want {
			t.Fatalf("first byte %#x: compact %v", b, got)
		}
	}
	if IsCompact(nil) || IsCompact(Magic[:]) || IsCompact([]byte("SQ")) || IsCompact([]byte{4, 0, 0, 0}) {
		t.Fatal("taken for a compact Deliver")
	}
}

func TestNearestCounter(t *testing.T) {
	// The last ones are where counters end: they don't start over.
	const top = math.MaxUint64
	for _, last := range []uint64{0, 1, 1000, 1<<23 - 1, 1 << 23, 1<<24 - 1, 1 << 24, 1<<24 + 5, 3<<24 - 2, 1<<40 + 12345,
		top - 3<<23, top - 1<<24, top - 1<<23 - 1, top - 1<<23, top - 1<<23 + 1, top - 118, top - 1} {
		next := last + 1
		// Ahead by up to half the span, and behind by more than the replay
		// window reaches.
		for _, d := range []uint64{0, 1, 2, 255, 1024, 1 << 16, 1<<23 - 1, 1 << 23} {
			if got := nearestCounter(last, uint32(next+d)&0xffffff); got != next+d && d <= top-next {
				t.Fatalf("last %d: %d ahead came out as %d", last, d, got)
			}
			if d <= 1<<16 && next > d {
				if got := nearestCounter(last, uint32(next-d)&0xffffff); got != next-d {
					t.Fatalf("last %d: %d behind came out as %d", last, d, got)
				}
			}
		}
	}
	// After the last counter there is none: what comes late is still found.
	if got := nearestCounter(top, 0xfffff0); got != top-15 {
		t.Fatalf("15 before the last counter came out as %d", got)
	}
}

// Compact and full frames share one counter: a lost stretch between them, a
// late frame and a replay come out as they do with full frames alone.
func TestCompactCounters(t *testing.T) {
	m := NewMACer(make([]byte, 32))
	from := senders(1)
	var w Replay
	take := func(ctr uint64) bool {
		f := AppendCompact(nil, m, ctr, 0, from[0], ChannelWG, []byte("x"))
		got, _, _, _, err := m.ParseCompact(f, w.Last(), from, nil)
		return err == nil && got == ctr && w.Accept(got)
	}
	for _, s := range []struct {
		ctr uint64
		ok  bool
	}{{1, true}, {3, true}, {2, true}, {2, false}, {5_000_000, true}, {5_000_000 - 1000, true}, {5_000_000 - 1024, false}, {5_000_000, false}, {1<<24 + 1, false}} {
		if got := take(s.ctr); got != s.ok {
			t.Fatalf("counter %d: accepted %v", s.ctr, got)
		}
	}
	// (The last one is more than 2^23 ahead: lost, until a frame with its
	// counter in full, like the BindAck of the next beat, is taken.)
	if !w.Accept(1<<24 + 2) {
		t.Fatal("a full counter refused")
	}
	if !take(1<<24 + 3) {
		t.Fatal("not taken again after a full counter")
	}
}

func TestSenderPlaces(t *testing.T) {
	k := senders(3)
	dsts := [][]byte{k[0][:], []byte("no key"), k[1][:], make([]byte, KeyLen), k[2][:]}
	places, keys := SenderPlaces(dsts), SenderKeys(dsts)
	if len(places) != 3 || len(keys) != len(dsts) {
		t.Fatalf("%d places, %d keys", len(places), len(keys))
	}
	for key, i := range places {
		if keys[i] != key || !bytes.Equal(dsts[i], key[:]) {
			t.Fatalf("place %d", i)
		}
	}
	if n := len(SenderKeys(make([][]byte, 1<<16+5))); n != 1<<16 {
		t.Fatalf("%d places, more than two bytes can say", n)
	}
}

// FuzzCompact parses any bytes without a panic or an over-long payload, and
// takes any payload there and back.
func FuzzCompact(f *testing.F) {
	key := make([]byte, 32)
	from := make([][KeyLen]byte, 300)
	for i := range from {
		binary.BigEndian.PutUint16(from[i][:], uint16(i+1))
	}
	f.Add([]byte{0x80, 0, 0, 0, 1}, uint64(1), uint16(0), true)
	f.Add([]byte{4, 0, 0, 0, 1, 2, 3, 4, 9, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3}, uint64(1<<24), uint16(299), false)
	f.Add([]byte{0x8d, 1, 3, 1, 2, 3, 4, 5, 6, 7, 8, 9}, uint64(1<<40), uint16(256), true)
	f.Fuzz(func(t *testing.T, b []byte, ctr uint64, place uint16, wg bool) {
		m := NewMACer(key)
		buf := make([]byte, MaxPayload)
		if _, _, p, err := ParseCompactStream(b, from, buf); err == nil && len(p) > MaxPayload {
			t.Fatalf("payload of %d bytes", len(p))
		}
		m.ParseCompact(b, ctr, from, buf)
		// The same bytes as an authentic frame, so that what follows the
		// MAC check is reached.
		if kind, src, rest, err := compactHead(b, from); err == nil && len(rest) >= compactCounter {
			c := nearestCounter(ctr, uint32(rest[0])<<16|uint32(rest[1])<<8|uint32(rest[2]))
			got, s, _, p, err := m.ParseCompact(append(bytes.Clone(b), m.compactMAC(b, c, src)...), ctr, from, buf)
			if err == nil && (got != c || s != src || len(p) > MaxPayload) {
				t.Fatalf("kind %d: counter %d, %d bytes", kind, got, len(p))
			}
		}
		if len(b) > MaxPayload || ctr == 0 || ctr > 1<<62 {
			return
		}
		ch, place := ChannelPQ, place%300
		if wg {
			ch = ChannelWG
		}
		fr := AppendCompact(nil, m, ctr, place, from[place], ch, b)
		if len(fr) != CompactLen(place, ch, b, true) {
			t.Fatalf("%d bytes, CompactLen %d", len(fr), CompactLen(place, ch, b, true))
		}
		got, src, c, p, err := m.ParseCompact(fr, ctr-1, from, buf)
		if err != nil || got != ctr || src != from[place] || c != ch || !bytes.Equal(p, b) {
			t.Fatalf("counter %d, channel %d, %x, %v", got, c, p, err)
		}
	})
}

func BenchmarkCompact(b *testing.B) {
	m := NewMACer(make([]byte, 32))
	from := senders(8)
	for _, n := range []int{1296, 80} {
		p := transport(1, 70000, n)
		frame, buf := make([]byte, 0, 2048), make([]byte, MaxPayload)
		b.Run(fmt.Sprintf("append/compact/wg%d", len(p)), func(b *testing.B) {
			b.ReportAllocs()
			for i := range b.N {
				AppendCompact(frame, m, uint64(i+1), 3, from[3], ChannelWG, p)
			}
		})
		b.Run(fmt.Sprintf("append/full/wg%d", len(p)), func(b *testing.B) {
			b.ReportAllocs()
			for i := range b.N {
				AppendDeliver(frame, m, uint64(i+1), from[3], ChannelWG, p)
			}
		})
		b.Run(fmt.Sprintf("parse/compact/wg%d", len(p)), func(b *testing.B) {
			b.ReportAllocs()
			f := AppendCompact(nil, m, 5, 3, from[3], ChannelWG, p)
			for range b.N {
				if _, _, _, _, err := m.ParseCompact(f, 4, from, buf); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("parse/full/wg%d", len(p)), func(b *testing.B) {
			b.ReportAllocs()
			f := AppendDeliver(nil, m, 5, from[3], ChannelWG, p)
			for range b.N {
				if _, _, _, _, err := m.ParseDeliver(f); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
