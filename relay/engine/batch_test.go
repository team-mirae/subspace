// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/udpio"
)

// A run of frames that arrives together (more than the relay sends at a
// time) is forwarded whole: every frame is checked and answered on its own,
// each destination gets its deliveries in order, and the frames among them
// that are to be dropped or refused are. On Linux the frames are read and
// the deliveries written in batches; elsewhere this is the same one by one.
// One of the destinations takes compact deliveries, the other doesn't.
func TestBurst(t *testing.T) {
	h := newHarness(t, hopt{cap: 1 << 40, rate: 1e12})
	src, b, c := h.node("node-a"), h.node("node-b"), h.node("node-c")
	h.register(src, b.key, c.key)
	h.registerCaps(b, compactCaps, src.key)
	h.register(c, src.key)
	h.bindConfirmed(b)
	h.bind(src)
	h.bind(c)
	for _, n := range []*node{src, b, c} {
		n.udp.SetReadBuffer(1 << 20)
	}
	dsts := []*node{b, c}
	deliveryTo := func(n *node, f []byte) ([32]byte, byte, []byte, bool) {
		if n == b {
			return b.parseCompact(f, src.key)
		}
		from, ch, p, err := n.parseDeliver(f)
		return from, ch, p, err == nil
	}
	payload := func(i int) []byte { return bytes.Repeat([]byte{4, byte(i)}, 100+300*(i%7/6)) }
	const rounds = 5
	for round := range rounds {
		var want [2][][]byte
		var replay []byte
		for i := range 2*outboxSize - 20 {
			f := src.data(dsts[i%2].key, relayproto.ChannelWG, payload(i))
			h.sendUDP(src, f)
			want[i%2] = append(want[i%2], payload(i))
			switch i % 10 {
			case 3: // changed on the way
				bad := src.data(b.key, relayproto.ChannelWG, payload(i))
				bad[len(bad)-1] ^= 1
				h.sendUDP(src, bad)
			case 5: // again
				h.sendUDP(src, replay)
			}
			replay = f
		}
		// Nobody the ticket names, and another nobody each round: one that was
		// refused a moment ago draws no second answer (answersLocked).
		stranger := src.data([32]byte{9, byte(round)}, relayproto.ChannelWG, payload(0))
		h.sendUDP(src, stranger)
		for k, n := range dsts {
			for i, w := range want[k] {
				from, ch, p, ok := deliveryTo(n, readUDP(t, n.udp))
				if !ok || from != src.key || ch != relayproto.ChannelWG || !bytes.Equal(p, w) {
					t.Fatalf("round %d: delivery %d to %s: %d bytes on channel %d, taken: %v; want %d", round, i, n.id, len(p), ch, ok, len(w))
				}
			}
		}
		_, code, _, _, err := relayproto.ParseStatus(readUDP(t, src.udp), src.mac)
		if err != nil || code != relayproto.StatusDenied {
			t.Fatalf("round %d: status %d, %v; want denied", round, code, err)
		}
	}
	for _, n := range []*node{src, b, c} {
		noUDP(t, n.udp)
	}
	frames := 0
	for i := range 2*outboxSize - 20 {
		if i%2 == 0 {
			frames += relayproto.CompactLen(0, relayproto.ChannelWG, payload(i), true)
		} else {
			frames += relayproto.DeliverLen(len(payload(i)), true)
		}
	}
	if got := h.egress(); got != uint64(rounds*frames) {
		t.Fatalf("%d bytes of egress counted, want %d", got, rounds*frames)
	}
}

// Deliveries that leave together each have the form their destination agreed
// on, and the cap is charged what is sent. (With an outbox made here, for the
// systems whose relay has none.)
func TestOutboxDeliveriesInTheirForm(t *testing.T) {
	h := newHarness(t, hopt{cap: 1 << 40, rate: 1e12})
	src, b, c := h.node("node-a"), h.node("node-b"), h.node("node-c")
	h.register(src, b.key, c.key)
	h.registerCaps(b, compactCaps, c.key, src.key)
	h.register(c, src.key)
	h.bindConfirmed(b)
	h.bind(src)
	h.bind(c)
	h.r.udpMu.Lock()
	out := &outbox{w: udpio.NewWriter(h.r.udp)}
	h.r.udpMu.Unlock()
	was, sent := h.egress(), 0
	from := src.udp.LocalAddr().(*net.UDPAddr).AddrPort()
	const each = 5
	var want [each][]byte
	for i := range want {
		want[i] = wgData(uint64(i), 1312)
		h.r.handleUDP(src.data(b.key, relayproto.ChannelWG, want[i]), from, out)
		h.r.handleUDP(src.data(c.key, relayproto.ChannelWG, want[i]), from, out)
	}
	noUDP(t, b.udp) // nothing left yet
	out.flush()
	for _, w := range want {
		f := readUDP(t, b.udp)
		if from, ch, p, ok := b.parseCompact(f, c.key, src.key); !ok || from != src.key || ch != relayproto.ChannelWG || !bytes.Equal(p, w) {
			t.Fatalf("to a node that takes compact deliveries: %d bytes, %x...", len(f), f[:8])
		}
		sent += len(f)
		f = readUDP(t, c.udp)
		if from, ch, p, err := c.parseDeliver(f); err != nil || from != src.key || ch != relayproto.ChannelWG || !bytes.Equal(p, w) {
			t.Fatalf("to a node that doesn't: %d bytes, %v", len(f), err)
		}
		sent += len(f)
	}
	if n := h.egress() - was; n != uint64(sent) {
		t.Fatalf("%d bytes counted, %d sent", n, sent)
	}
}

// The deliveries over UDP that frames of one TLS record cause leave together,
// in order, through one of the relay's outboxes. The outbox is given back as
// soon as no whole frame waits, also when the stream ends in the middle of
// a record; with none to be had, frames are delivered one by one. (With
// outboxes made here, on a socket of their own: where a delivery comes from
// tells how it was sent, also on the systems whose relay has none.)
func TestStreamFramesLeaveTogether(t *testing.T) {
	h := newHarness(t, hopt{cap: 1 << 40, rate: 1e12})
	src, b, c := h.node("node-a"), h.node("node-b"), h.node("node-c")
	h.register(src, b.key, c.key)
	h.register(b, src.key)
	h.register(c, src.key)
	h.bind(b)
	h.bind(c)
	for len(h.r.outs) > 0 {
		<-h.r.outs
	}
	other, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	together := other.LocalAddr().(*net.UDPAddr).AddrPort()

	payload := func(i int) []byte { return bytes.Repeat([]byte{4, byte(i)}, 20+i) }
	// record writes n frames for b and c in turns, and tail, at once.
	record := func(n int, tail ...byte) {
		t.Helper()
		var rec []byte
		for i := range n {
			f, err := relayproto.StreamData([]*node{b, c}[i%2].key, relayproto.ChannelWG, payload(i))
			if err != nil {
				t.Fatal(err)
			}
			rec = append(rec, f...)
		}
		if _, err := src.conn.Write(append(rec, tail...)); err != nil {
			t.Fatal(err)
		}
	}
	arrives := func(what string, n int, from netip.AddrPort) {
		t.Helper()
		for i := range n {
			to := []*node{b, c}[i%2]
			buf := make([]byte, 2048)
			to.udp.SetReadDeadline(time.Now().Add(3 * time.Second))
			l, at, err := to.udp.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Fatalf("%s: delivery %d: %v", what, i, err)
			}
			if k, ch, p, err := to.parseDeliver(buf[:l]); err != nil || k != src.key || ch != relayproto.ChannelWG || !bytes.Equal(p, payload(i)) {
				t.Fatalf("%s: delivery %d: %d bytes on channel %d, %v", what, i, len(p), ch, err)
			}
			if at != from {
				t.Fatalf("%s: delivery %d came from %v, want %v", what, i, at, from)
			}
		}
	}
	lent := func(what string, want int) {
		t.Helper()
		for end := time.Now().Add(3 * time.Second); len(h.r.outs) != want; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: %d outboxes there, want %d", what, len(h.r.outs), want)
			}
		}
	}

	record(1) // from here on the relay takes what has come at once
	arrives("the first frame", 1, h.udpAddr)
	record(8)
	arrives("no outbox to be had", 8, h.udpAddr)
	h.r.outs <- &outbox{w: udpio.NewWriter(other)}
	record(1)
	arrives("a frame alone", 1, h.udpAddr)
	record(8)
	arrives("frames of one record", 8, together)
	lent("after them", 1)
	// The beginning of a frame is nothing to wait for with the outbox in hand.
	f, err := relayproto.StreamData(b.key, relayproto.ChannelWG, payload(0))
	if err != nil {
		t.Fatal(err)
	}
	record(6, f[:len(f)/2]...)
	arrives("frames before a part of one", 6, together)
	lent("while the rest of a frame is awaited", 1)
	if _, err := src.conn.Write(f[len(f)/2:]); err != nil {
		t.Fatal(err)
	}
	arrives("the frame that came in two parts", 1, h.udpAddr)
	// More frames than an outbox holds. (TLS records are short on a new
	// connection, and grow with each.)
	for range 16 {
		record(1)
		arrives("frames alone", 1, h.udpAddr)
	}
	record(outboxSize + 40)
	arrives("frames beyond a full outbox", outboxSize+40, together)
	lent("after those", 1)
	record(6, 0, 0) // a frame of no bytes ends the stream
	arrives("frames before a malformed one", 6, together)
	lent("after the stream's end", 1)
}
