// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
)

// wgData is a WireGuard transport message of n bytes.
func wgData(ctr uint64, n int) []byte {
	b := append([]byte{4, 0, 0, 0}, 1, 2, 3, 4)
	b = binary.LittleEndian.AppendUint64(b, ctr)
	rest := make([]byte, n-len(b))
	rand.Read(rest)
	return append(b, rest...)
}

func keysOf(keys ...[32]byte) (dsts [][]byte) {
	for _, k := range keys {
		dsts = append(dsts, bytes.Clone(k[:]))
	}
	return dsts
}

// compactCaps are what a node that takes compact deliveries lists.
var compactCaps = []string{api.RelayCapBindCheck, api.RelayCapCompactDeliver}

// bindConfirmed binds n's socket in a session with bind-check.
func (h *harness) bindConfirmed(n *node) {
	h.t.Helper()
	_, nonce := h.bindCheck(n, n.udp, [relayproto.NonceLen]byte{})
	if ok, _ := h.bindCheck(n, n.udp, nonce); !ok {
		h.t.Fatalf("%s: binding not confirmed", n.id)
	}
}

// parseCompact parses a compact Deliver to n over UDP, n having registered
// with dsts.
func (n *node) parseCompact(b []byte, dsts ...[32]byte) ([32]byte, byte, []byte, bool) {
	ctr, src, ch, p, err := relayproto.NewMACer(n.mac).ParseCompact(b, n.rx.Last(), relayproto.SenderKeys(keysOf(dsts...)), nil)
	return src, ch, p, err == nil && n.rx.Accept(ctr)
}

// A node that takes compact deliveries gets them, over UDP and on its
// stream, and the cap is charged what was sent. The next node, which
// doesn't, gets what it always did.
func TestCompactDeliveries(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	other := h.node("node-c")
	if caps := h.registerCaps(a, compactCaps, other.key, b.key); !slices.Equal(caps, compactCaps) {
		t.Fatalf("relay took %v", caps)
	}
	h.register(b, a.key)

	// Not bound yet: on the stream.
	p := wgData(300, 96)
	h.bind(b)
	was := h.egress()
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, p))
	f := readStream(t, a.conn)
	src, ch, q, err := relayproto.ParseCompactStream(f, relayproto.SenderKeys(keysOf(other.key, b.key)), nil)
	if err != nil || src != b.key || ch != relayproto.ChannelWG || !bytes.Equal(q, p) {
		t.Fatalf("on the stream: %x, %v", f, err)
	}
	if n := h.egress() - was; n != uint64(len(f)+2) || len(f) >= len(p) {
		t.Fatalf("%d bytes counted for a frame of %d and its length, payload %d", n, len(f), len(p))
	}

	// Over UDP, both channels.
	h.bindConfirmed(a)
	for _, c := range []struct {
		ch byte
		p  []byte
	}{{relayproto.ChannelWG, wgData(1, 32)}, {relayproto.ChannelWG, wgData(70000, 1312)}, {relayproto.ChannelPQ, []byte("SQ fragment")}} {
		was = h.egress()
		h.sendUDP(b, b.data(a.key, c.ch, c.p))
		f = readUDP(t, a.udp)
		src, ch, q, ok := a.parseCompact(f, other.key, b.key)
		if !ok || src != b.key || ch != c.ch || !bytes.Equal(q, c.p) {
			t.Fatalf("%d bytes on channel %d: got %x", len(c.p), c.ch, f)
		}
		if n := h.egress() - was; n != uint64(len(f)) || len(f) > relayproto.DeliverLen(len(c.p), true)-40 {
			t.Fatalf("%d bytes counted, %d sent, the full form is %d", n, len(f), relayproto.DeliverLen(len(c.p), true))
		}
	}

	// The answers go to a node that listed nothing.
	h.sendUDP(a, a.data(b.key, relayproto.ChannelWG, p))
	if src, _, q, err := b.parseDeliver(readUDP(t, b.udp)); err != nil || src != a.key || !bytes.Equal(q, p) {
		t.Fatalf("to a node without the capability: %v", err)
	}
}

// A sender that the destination's bundle doesn't name yet is delivered in
// the full form; after the destination registered the bundle that does, by
// its place there.
func TestCompactNeedsAPlace(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.registerCaps(a, compactCaps)
	h.register(b, a.key)
	h.bindConfirmed(a)
	h.bind(b)
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, []byte("x")))
	if src, _, p, err := a.parseDeliver(readUDP(t, a.udp)); err != nil || src != b.key || string(p) != "x" {
		t.Fatalf("a sender without a place: %v", err)
	}

	// 300 peers before it: the place takes two bytes.
	dsts := make([][32]byte, 301)
	for i := range dsts {
		rand.Read(dsts[i][:])
	}
	dsts[300] = b.key
	h.registerCaps(a, compactCaps, dsts...)
	h.bindConfirmed(a)
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, []byte("y")))
	f := readUDP(t, a.udp)
	if src, _, p, ok := a.parseCompact(f, dsts...); !ok || src != b.key || string(p) != "y" || len(f) != 3+3+1+relayproto.MACLen {
		t.Fatalf("at place 300: %x", f)
	}
}

// Status and BindAck keep their form and share the counter with compact
// deliveries: a node's window takes them in the order they were sent.
func TestCompactSharesCounter(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b, gone := h.node("node-a"), h.node("node-b"), h.node("node-c")
	h.registerCaps(a, compactCaps, b.key, gone.key)
	h.register(b, a.key)
	h.bindConfirmed(a)
	h.bind(b)
	for i := range 3 {
		h.clk.Add(time.Second)
		h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, wgData(uint64(i), 40)))
		if _, _, _, ok := a.parseCompact(readUDP(t, a.udp), b.key, gone.key); !ok {
			t.Fatalf("delivery %d", i)
		}
		h.sendUDP(a, a.data(gone.key, relayproto.ChannelWG, []byte("anyone")))
		ctr, code, dst, _, err := relayproto.ParseStatus(readUDP(t, a.udp), a.mac)
		if err != nil || code != relayproto.StatusNotRegistered || dst != gone.key || !a.rx.Accept(ctr) {
			t.Fatalf("status %d: code %d, counter %d, %v", i, code, ctr, err)
		}
	}
	if a.rx.Last() != 8 {
		t.Fatalf("counter %d after two BindAcks and six frames", a.rx.Last())
	}
}

// Without bind-check a session has no BindAcks, whose counter is whole: the
// capability is not taken.
func TestCompactNeedsBindCheck(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	if caps := h.registerCaps(a, []string{api.RelayCapCompactDeliver}, b.key); len(caps) != 0 {
		t.Fatalf("relay took %v", caps)
	}
	h.register(b, a.key)
	h.bind(a)
	h.bind(b)
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, wgData(1, 40)))
	if _, _, p, err := a.parseDeliver(readUDP(t, a.udp)); err != nil || len(p) != 40 {
		t.Fatalf("full form: %d bytes, %v", len(p), err)
	}
}

// A compact delivery allocates as little as a full one: nothing.
func TestCompactForwardAllocations(t *testing.T) {
	_, one := forwardBench(t, 1312, false, compactCaps...)
	for range benchBatch + 8 {
		one()
	}
	if n := testing.AllocsPerRun(1000, one); n > 0.1 {
		t.Fatalf("%.2f allocations per forwarded packet, want none", n)
	}
}

// The cap covers more payload when each delivery is smaller, and still
// holds to the byte.
func TestCompactCap(t *testing.T) {
	h := newHarness(t, hopt{cap: 1000})
	a, b := h.node("node-a"), h.node("node-b")
	h.registerCaps(a, compactCaps, b.key)
	h.register(b, a.key)
	h.bindConfirmed(a)
	h.bind(b)
	size := relayproto.CompactLen(0, relayproto.ChannelWG, wgData(1, 96), true)
	for i := range 1000 / size {
		h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, wgData(1, 96)))
		if f := readUDP(t, a.udp); len(f) != size {
			t.Fatalf("delivery %d of %d bytes, want %d", i, len(f), size)
		}
	}
	h.sendUDP(b, b.data(a.key, relayproto.ChannelWG, wgData(1, 96)))
	if _, code, _, resume, err := relayproto.ParseStatus(readUDP(t, b.udp), b.mac); err != nil || code != relayproto.StatusLimitReached || !resume.After(t0.Add(time.Minute)) {
		t.Fatalf("over the cap: code %d, %v", code, err)
	}
	if e := h.egress(); e > 1000 || e != uint64(1000/size*size) {
		t.Fatalf("%d bytes counted under a cap of 1000", e)
	}
}

// BenchmarkForward (bench_test.go) for a node that takes compact
// deliveries.
func BenchmarkForwardCompact(b *testing.B) {
	for _, n := range []int{1312, 92} {
		for _, sendto := range []bool{false, true} {
			b.Run(fmt.Sprintf("sendto=%v/wg%d", sendto, n), func(b *testing.B) {
				_, one := forwardBench(b, n, sendto, compactCaps...)
				b.ReportAllocs()
				b.SetBytes(int64(n))
				b.ResetTimer()
				for range b.N {
					one()
				}
			})
		}
	}
}
