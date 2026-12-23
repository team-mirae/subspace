// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// frd reads a fuzz input as numbers and byte strings; past its end
// everything is zero.
type frd struct{ b []byte }

func (r *frd) byte() byte {
	if len(r.b) == 0 {
		return 0
	}
	x := r.b[0]
	r.b = r.b[1:]
	return x
}
func (r *frd) u16() uint16 { return uint16(r.byte()) | uint16(r.byte())<<8 }
func (r *frd) u64() (v uint64) {
	for i := range 8 {
		v |= uint64(r.byte()) << (8 * i)
	}
	return v
}
func (r *frd) bytes() []byte {
	n := min(int(r.u16()), len(r.b))
	x := r.b[:n]
	r.b = r.b[n:]
	return x
}

// The operations of an input (FuzzRelayFrames).
const (
	fopRaw        = iota // a datagram of any bytes from the relay's address
	fopRawOther          // the same from another address
	fopCompact           // a compact Deliver as the relay builds it
	fopDeliver           // a full Deliver as the relay builds it
	fopCompactRaw        // any bytes as a compact Deliver, with the MAC the session's key gives them
	fopStream            // any bytes as a frame of the TLS stream
	fopStatus            // a Status as the relay builds it
	fopBindAck           // a BindAck as the relay builds it
	fopFlip              // the last built frame again with one bit turned
	fopSentTo            // the node sends a frame for a key through the relay
	fops
)

// maxCounter bounds the counters an input can choose. No session gets near it:
// at a million frames a second that takes 146,000 years.
const maxCounter = 1 << 62

// fplaces is how many destinations the session's bundle has: more than one
// byte can name.
const fplaces = 300

// bundleKey is the key at a place of the bundle. Place 1 holds none.
func bundleKey(i int) (k Key) {
	if i != 1 {
		k[0], k[1], k[31] = byte(i), byte(i>>8), 0x55
	}
	return k
}

// frameWorld is a node with one relay session, a relay that may say anything
// (it has the session's key), and what the node should make of it.
type frameWorld struct {
	t       *testing.T
	m       *Manager
	r       *relay
	key     []byte
	addr    netip.AddrPort
	senders []Key // the bundle (nil: the session has no compact Delivers)
	peers   map[Key]bool
	outside Key // a peer the bundle doesn't name
	got     []delivered
	sends   int // datagrams the node sent to the relay
	total   int // payloads delivered
	// The counters taken so far, as the window should have it.
	last uint64
	seen map[uint64]bool
	// The last frame the relay built, and where it came from.
	built []byte
}

func newFrameWorld(t *testing.T, compact, bindCheck bool) *frameWorld {
	w := &frameWorld{t: t, key: bytes.Repeat([]byte{7}, 32), addr: netip.MustParseAddrPort("192.0.2.1:41900"),
		peers: map[Key]bool{}, seen: map[uint64]bool{}}
	w.outside[0], w.outside[31] = 0xee, 0x77
	w.peers[w.outside] = true
	for _, i := range []int{0, 3, 7, 255, 256, 299} {
		w.peers[bundleKey(i)] = true
	}
	w.m = &Manager{relays: map[string]*relay{}, echoes: map[[relayproto.TxIDLen]byte]echoWait{}}
	w.m.cfg.Log = slog.New(slog.DiscardHandler)
	w.m.cfg.Deliver = func(src Key, ch byte, p []byte) { w.got = append(w.got, delivered{src, ch, bytes.Clone(p)}) }
	w.m.cfg.IsPeer = func(k Key) bool { return w.peers[k] }
	w.m.cfg.SendUDP = func([]byte, netip.AddrPort) error { w.sends++; return nil }
	w.r = &relay{m: w.m, name: "r", unreachable: map[Key]time.Time{}, sentTo: map[Key]time.Time{}, heard: map[Key]time.Time{}, registered: time.Now()}
	w.m.relays["r"] = w.r
	w.r.udpAddr, w.r.key, w.r.macs, w.r.bindCheck = w.addr, w.key, newMACers(w.key), bindCheck
	if compact {
		w.senders = make([]Key, fplaces)
		for i := range w.senders {
			w.senders[i] = bundleKey(i)
		}
		w.r.senders = w.senders
	}
	return w
}

// fresh is whether the session's window takes ctr, which it then has seen.
func (w *frameWorld) fresh(ctr uint64) bool {
	if ctr == 0 || w.seen[ctr] || ctr <= w.last && w.last-ctr >= 1024 {
		return false
	}
	w.seen[ctr] = true
	w.last = max(w.last, ctr)
	return true
}

// nearest is the counter a compact Deliver's three bytes stand for: the one
// nearest to the one after last, the later of two (core/relayproto,
// "compact Deliver").
func nearest(last uint64, low uint32) uint64 {
	next := max(last, last+1) // counters end at 2^64-1
	best, dist := uint64(0), uint64(1<<63)
	for _, hi := range []uint64{next>>24 - 1, next >> 24, next>>24 + 1} {
		if next>>24 == 0 && hi != 0 && hi != 1 {
			continue // (no counter below zero)
		}
		c := hi<<24 | uint64(low)
		d := max(c, next) - min(c, next)
		if d < dist || d == dist && c > best {
			best, dist = c, d
		}
	}
	return best
}

// compactMAC is the MAC of a compact Deliver (core/relayproto, "compact
// Deliver"): over the frame before it, the whole counter and the sender's key.
func compactMAC(key, frame []byte, ctr uint64, src Key) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(frame)
	h.Write(binary.BigEndian.AppendUint64(nil, ctr))
	h.Write(src[:])
	return h.Sum(nil)[:relayproto.MACLen]
}

// readCompact reads a compact Deliver by the format's description: f without
// MAC, with its three counter bytes if udp. ok is false for what no receiver
// may take.
func (w *frameWorld) readCompact(f []byte, udp bool) (place int, low uint32, ch byte, payload []byte, ok bool) {
	if len(f) < 2 || f[0]&0xf0 != 0x80 || f[0]&7 > 5 {
		return 0, 0, 0, nil, false
	}
	kind, rest := int(f[0]&7), f[2:]
	place = int(f[1])
	if f[0]&8 != 0 {
		if len(f) < 3 {
			return 0, 0, 0, nil, false
		}
		place, rest = int(f[1])<<8|int(f[2]), f[3:]
	}
	if place >= len(w.senders) || w.senders[place] == (Key{}) {
		return 0, 0, 0, nil, false
	}
	if udp {
		if len(rest) < 3 {
			return 0, 0, 0, nil, false
		}
		low, rest = uint32(rest[0])<<16|uint32(rest[1])<<8|uint32(rest[2]), rest[3:]
	}
	switch kind {
	case 0:
		ch, payload = relayproto.ChannelWG, rest
	case 1:
		ch, payload = relayproto.ChannelPQ, rest
	default: // a WireGuard transport message less what says nothing
		keep := kind - 1
		if len(rest) < 4+keep {
			return 0, 0, 0, nil, false
		}
		p := make([]byte, 16, 16+len(rest))
		p[0] = 4
		copy(p[4:], rest[:4+keep])
		ch, payload = relayproto.ChannelWG, append(p, rest[4+keep:]...)
	}
	if len(payload) > relayproto.MaxPayload {
		return 0, 0, 0, nil, false
	}
	return place, low, ch, payload, true
}

// state is what of a session a datagram from nobody must leave as it is.
type fstate struct {
	last                      uint64
	exhausted, udpOK, reg     time.Time
	mapped                    netip.AddrPort
	nonce                     [relayproto.NonceLen]byte
	unreachable, heard, sends int
}

func (w *frameWorld) state() fstate {
	r := w.r
	r.mu.Lock()
	defer r.mu.Unlock()
	return fstate{r.rx.Last(), r.exhaustedUntil, r.udpOK, r.registered, r.mapped, r.nonce, len(r.unreachable), len(r.heard), w.sends}
}

// expect checks what the last datagram or frame had delivered: want, or
// nothing if want is nil.
func (w *frameWorld) expect(what string, want *delivered) {
	w.t.Helper()
	got := w.got
	w.got = nil
	w.total += len(got)
	for _, d := range got {
		if !w.peers[d.src] {
			w.t.Fatalf("%s: delivered as from %x, which is no peer", what, d.src)
		}
		if len(d.p) > relayproto.MaxPayload {
			w.t.Fatalf("%s: delivered a payload of %d bytes", what, len(d.p))
		}
	}
	switch {
	case want == nil && len(got) != 0:
		w.t.Fatalf("%s: delivered %d payloads (from %x, channel %d, %d bytes), want none", what, len(got), got[0].src, got[0].ch, len(got[0].p))
	case want != nil && (len(got) != 1 || got[0].src != want.src || got[0].ch != want.ch || !bytes.Equal(got[0].p, want.p)):
		w.t.Fatalf("%s: delivered %d payloads %+v, want one from %x on channel %d: %x", what, len(got), got, want.src, want.ch, want.p)
	}
	if last := w.r.rx.Last(); last != w.last {
		w.t.Fatalf("%s: the session's counter is at %d, want %d", what, last, w.last)
	}
}

// payload reads a payload: any bytes, or a WireGuard transport message of a
// length and with a counter of the input's choosing.
func (rd *frd) payload() []byte {
	if rd.byte()&1 == 0 {
		return rd.bytes()
	}
	p := []byte{4, 0, 0, 0, 0xa, 0xb, 0xc, 0xd}
	p = binary.LittleEndian.AppendUint64(p, rd.u64()>>(8*(rd.byte()%8)))
	return append(p, bytes.Repeat([]byte{0x5a}, int(rd.u16())%1600)...)
}

// FuzzRelayFrames plays a relay session's receive side (Manager.HandleUDP and
// what the TLS stream's reader calls) against a relay that says anything: it
// has the session's key, so its frames carry good MACs. An input is a list of
// operations (the fop constants). The node's answer to each is held against
// what the formats say (core/relayproto: relay → node frames, compact
// Deliver):
//
//   - nothing is ever delivered as from a key that is no current peer, and no
//     payload longer than relayproto.MaxPayload;
//   - a compact Deliver is delivered as from the key at its place in the
//     session's bundle and no other, with the payload put together byte for
//     byte, once per counter, and only in a session that agreed on the form;
//   - a datagram without the session's MAC, from the relay's address or
//     another, delivers nothing and changes nothing; neither does a built
//     frame with one bit turned;
//   - the counter window moves exactly as the frames taken say;
//   - a Status can't hold the relay unused for longer than maxExhausted, nor
//     mark anyone unreachable who is no peer or whom nothing was sent to;
//   - BindAcks make the node send at most maxRebinds BindChecks.
func FuzzRelayFrames(f *testing.F) {
	enc := func(ops ...[]byte) []byte { return bytes.Join(ops, nil) }
	str := func(b []byte) []byte { return append(binary.LittleEndian.AppendUint16(nil, uint16(len(b))), b...) }
	wg := []byte{4, 0, 0, 0, 1, 2, 3, 4, 9, 1, 0, 0, 0, 0, 0, 0, 'x', 'y', 'z'}
	// A compact Deliver from place 3, counter 1, a PQ payload; then the same
	// again (a replay), and one from the key at place 4, which is no peer.
	f.Add(uint8(3), enc(
		[]byte{fopCompact, 0, 3, 0, 0, 1, 0}, str([]byte("pq payload")),
		[]byte{fopCompact, 0xff, 3, 0, 0, 1, 0}, str([]byte("pq payload")),
		[]byte{fopCompact, 0, 4, 0, 0, 0, 0}, str(wg),
		[]byte{fopFlip, 9, 0}))
	// A transport message with a two-byte counter from a wide place, then a
	// full Deliver from the peer outside the bundle.
	f.Add(uint8(1), enc(
		[]byte{fopCompact, 0, 0, 1, 0, 0, 1, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 6, 80, 0},
		[]byte{fopDeliver, 0, 1, 0, 0, 0}, str(wg)))
	// Bytes as a compact Deliver: lead with kind 3, place 7, counter 1.
	f.Add(uint8(1), enc(
		[]byte{fopCompactRaw}, str([]byte{0x83, 7, 0, 0, 1, 1, 2, 3, 4, 9, 9, 'p'}),
		[]byte{fopCompactRaw}, str([]byte{0x88, 1, 0, 0, 0, 2, 'q'}),
		[]byte{fopStream}, str([]byte{0x81, 3, 'p', 'q'}),
		[]byte{fopStream}, str(relayproto.Deliver(nil, 0, bundleKey(7), relayproto.ChannelWG, wg))))
	f.Add(uint8(3), enc(
		[]byte{fopSentTo, 0, 3, 0},
		[]byte{fopStatus, 0, relayproto.StatusNotRegistered, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		[]byte{fopStatus, 0, relayproto.StatusLimitReached, 0, 3, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0},
		[]byte{fopBindAck, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 192, 0, 2, 9, 0x10, 0x20},
		[]byte{fopBindAck, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 192, 0, 2, 9, 0x10, 0x20},
		[]byte{fopRaw}, str(relayproto.Deliver(bytes.Repeat([]byte{8}, 32), 1, bundleKey(3), relayproto.ChannelWG, wg)),
		[]byte{fopRawOther}, str([]byte{0x80, 3, 0, 0, 1})))
	f.Add(uint8(0), []byte{})
	f.Fuzz(func(t *testing.T, session uint8, input []byte) { playFrames(t, session, input) })
}

// playFrames is one input of FuzzRelayFrames. It returns how many payloads
// were delivered.
func playFrames(t *testing.T, session uint8, input []byte) int {
	if len(input) > 600 {
		return 0 // long inputs say nothing more, and take longer
	}
	{
		w := newFrameWorld(t, session&1 != 0, session&2 != 0)
		rd := &frd{b: input}
		other := netip.MustParseAddrPort("192.0.2.9:41900")
		now := time.Now()
		// key reads a key: one of the bundle's (also the place that holds
		// none), the peer outside it, or any.
		key := func() Key {
			switch sel := rd.byte(); sel % 4 {
			case 0, 1:
				return bundleKey(int(rd.u16()) % fplaces)
			case 2:
				rd.u16()
				return w.outside
			}
			var k Key
			k[0], k[5], k[31] = rd.byte(), rd.byte(), 1
			return k
		}
		// counter reads a counter near the one the session expects next, and
		// below maxCounter.
		counter := func() uint64 {
			b := rd.byte()
			if c := w.last + 1 + uint64(int64(int8(b))); c < maxCounter {
				return c
			}
			return uint64(b)
		}
		for n := 0; len(rd.b) > 0 && n < 64; n++ {
			switch op := rd.byte() % fops; op {
			case fopRaw, fopRawOther:
				b, from := rd.bytes(), w.addr
				if op == fopRawOther {
					from = other
				}
				before := w.state()
				w.m.HandleUDP(b, from)
				if after := w.state(); after != before {
					t.Fatalf("a datagram without the session's MAC changed the session: %+v, before it %+v", after, before)
				}
				w.expect("a datagram without the session's MAC", nil)
			case fopCompact:
				ctr, place, lies, pq := counter(), int(rd.u16())%fplaces, rd.byte()&1 != 0, rd.byte()&1 != 0
				ch, src := byte(relayproto.ChannelWG), bundleKey(place)
				if pq {
					ch = relayproto.ChannelPQ
				}
				p := rd.payload()
				macKey := src
				if lies { // the MAC is over another key than the place says
					macKey = w.outside
				}
				w.built = relayproto.AppendCompact(nil, relayproto.NewMACer(w.key), ctr, uint16(place), macKey, ch, p)
				w.m.HandleUDP(w.built, w.addr)
				var want *delivered
				if w.senders != nil && src != (Key{}) && !lies && len(p) <= relayproto.MaxPayload && nearest(w.last, uint32(ctr)&0xffffff) == ctr && w.fresh(ctr) && w.peers[src] {
					want = &delivered{src, ch, p}
				}
				w.expect("a compact Deliver", want)
			case fopDeliver:
				ctr, src, ch := counter(), key(), rd.byte()
				p := rd.payload()
				w.built = relayproto.Deliver(w.key, ctr, src, ch, p)
				w.m.HandleUDP(w.built, w.addr)
				var want *delivered
				if len(p) <= relayproto.MaxPayload && w.fresh(ctr) && w.peers[src] {
					want = &delivered{src, ch, p}
				}
				w.expect("a full Deliver", want)
			case fopCompactRaw:
				b := bytes.Clone(rd.bytes())
				if len(b) == 0 {
					continue
				}
				b[0] = 0x80 | b[0]&0x0f
				place, low, ch, p, ok := w.readCompact(b, true)
				var want *delivered
				var src Key
				var ctr uint64
				if ok {
					src, ctr = w.senders[place], nearest(w.last, low)
				}
				w.built = append(b, compactMAC(w.key, b, ctr, src)...)
				w.m.HandleUDP(w.built, w.addr)
				if ok && w.fresh(ctr) && w.peers[src] {
					want = &delivered{src, ch, p}
				}
				w.expect("bytes as a compact Deliver", want)
			case fopStream:
				b := rd.bytes()
				var want *delivered
				if relayproto.IsCompact(b) {
					if place, _, ch, p, ok := w.readCompact(b, false); ok && w.peers[w.senders[place]] {
						want = &delivered{w.senders[place], ch, p}
					}
					w.m.handleStreamCompact(w.r, b, w.senders)
				} else {
					const head = 4 + relayproto.KeyLen + 1
					if relayproto.IsFrame(b) && relayproto.Type(b) == relayproto.TypeDeliver && len(b) >= head && len(b)-head <= relayproto.MaxPayload && w.peers[Key(b[4:])] {
						want = &delivered{Key(b[4:]), b[head-1], b[head:]}
					}
					w.m.handleFrame(w.r, b, false)
				}
				w.expect("a frame of the stream", want)
			case fopStatus:
				ctr, code, dst, resume := counter(), rd.byte(), key(), rd.u64()
				var at time.Time
				if resume != 0 {
					at = time.Unix(int64(resume&(1<<40-1)), 0)
				}
				w.built = relayproto.Status(w.key, ctr, code, dst, at)
				w.m.HandleUDP(w.built, w.addr)
				w.fresh(ctr)
				w.expect("a Status", nil)
			case fopBindAck:
				ctr, flags := counter(), rd.byte()
				var nonce [relayproto.NonceLen]byte
				for i := range nonce {
					nonce[i] = rd.byte()
				}
				seen := netip.AddrPortFrom(netip.AddrFrom4([4]byte{rd.byte(), rd.byte(), rd.byte(), rd.byte()}), rd.u16())
				w.built = relayproto.BindAck(w.key, ctr, flags, nonce, seen)
				w.m.HandleUDP(w.built, w.addr)
				w.fresh(ctr)
				w.expect("a BindAck", nil)
			case fopFlip:
				bit := int(rd.u16())
				if len(w.built) == 0 {
					continue
				}
				b := bytes.Clone(w.built)
				b[bit/8%len(b)] ^= 1 << (bit % 8)
				before := w.state()
				w.m.HandleUDP(b, w.addr)
				if after := w.state(); after != before {
					t.Fatalf("a frame with one bit turned changed the session: %+v, before it %+v", after, before)
				}
				w.expect("a frame with one bit turned", nil)
			case fopSentTo:
				dst := key()
				w.r.mu.Lock()
				w.r.sent(dst, now)
				w.r.mu.Unlock()
			}
			// What holds after whatever the relay said.
			w.r.mu.Lock()
			if until := w.r.exhaustedUntil; until.After(time.Now().Add(maxExhausted + time.Second)) {
				t.Fatalf("the relay is unused until %v", until)
			}
			for k := range w.r.unreachable {
				if _, sent := w.r.sentTo[k]; !w.peers[k] || !sent {
					t.Fatalf("%x is marked unreachable: a peer: %v, sent to: %v", k, w.peers[k], sent)
				}
			}
			for k := range w.r.heard {
				if !w.peers[k] {
					t.Fatalf("%x, no peer, was heard through the relay", k)
				}
			}
			w.r.mu.Unlock()
			if w.sends > maxRebinds {
				t.Fatalf("the relay had the node send %d datagrams", w.sends)
			}
		}
		return w.total
	}
}

// The harness itself: its seeds deliver what they are meant to.
func TestRelayFramesHarness(t *testing.T) {
	str := func(b []byte) []byte { return append(binary.LittleEndian.AppendUint16(nil, uint16(len(b))), b...) }
	wg := []byte{4, 0, 0, 0, 1, 2, 3, 4, 9, 1, 0, 0, 0, 0, 0, 0, 'x', 'y', 'z'}
	for _, c := range []struct {
		what    string
		session uint8
		input   []byte
		want    int
	}{
		{"a compact Deliver, replayed, and one from no peer", 1, bytes.Join([][]byte{
			{fopCompact, 0, 3, 0, 0, 1, 0}, str([]byte("pq payload")),
			{fopCompact, 0xff, 3, 0, 0, 1, 0}, str([]byte("pq payload")),
			{fopCompact, 0, 4, 0, 0, 0, 0}, str(wg),
			{fopFlip, 9, 0}}, nil), 1},
		{"the same in a session without the form", 0, bytes.Join([][]byte{{fopCompact, 0, 3, 0, 0, 1, 0}, str([]byte("pq payload"))}, nil), 0},
		{"a transport message from a wide place, a full Deliver from outside the bundle", 1, bytes.Join([][]byte{
			{fopCompact, 0, 0, 1, 0, 0, 1, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 6, 80, 0},
			{fopDeliver, 0, 2, 0, 0, relayproto.ChannelWG, 0}, str(wg)}, nil), 2},
		{"bytes as compact Delivers, and the stream's", 1, bytes.Join([][]byte{
			{fopCompactRaw}, str([]byte{0x83, 7, 0, 0, 1, 1, 2, 3, 4, 9, 9, 'p'}),
			{fopCompactRaw}, str([]byte{0x88, 1, 0, 0, 0, 2, 'q'}),
			{fopCompactRaw}, str([]byte{0x89, 1, 0, 0, 0, 3, 'q'}),
			{fopStream}, str([]byte{0x81, 3, 'p', 'q'}),
			{fopStream}, str(relayproto.Deliver(nil, 0, bundleKey(7), relayproto.ChannelWG, wg))}, nil), 5},
	} {
		if got := playFrames(t, c.session, c.input); got != c.want {
			t.Errorf("%s: %d payloads delivered, want %d", c.what, got, c.want)
		}
	}
}
