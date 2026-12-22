// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// benchBatch is how many frames forwardBench signs at a time.
const benchBatch = 2048

// forwardBench sets up two registered, bound nodes and returns a function
// that sends one Data frame of the payload size from one to the other
// through handleUDP. Without sendto the relay's socket is taken away, so
// what is measured is the relay's own work on a packet: the source's
// budget, the session lookup, the MAC check, the replay window, ticket and
// denylist, cap and rate, and building and MACing the Deliver.
// caps are the capabilities the receiving node lists.
func forwardBench(b testing.TB, payload int, sendto bool, caps ...string) (h *harness, one func()) {
	h = newHarness(b, hopt{cap: 1 << 60, rate: 1e15})
	src, dst := h.node("node-a"), h.node("node-b")
	h.register(src, dst.key)
	h.registerCaps(dst, caps, src.key)
	if len(caps) > 0 {
		h.bindConfirmed(dst)
	} else {
		h.bind(dst)
	}
	h.bind(src)
	if !sendto {
		h.r.udpMu.Lock()
		h.r.udp = nil
		h.r.udpMu.Unlock()
	} else {
		// Deliveries go to a socket nobody reads.
		sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { sink.Close() })
		h.r.mu.Lock()
		h.r.bindLocked(h.r.byKey[dst.key], addrOf(sink), h.clk.Now())
		h.r.mu.Unlock()
	}
	from := addrOf(src.udp)
	p := wgData(70000, payload)
	frames := make([][]byte, benchBatch)
	i := 0
	return h, func() {
		j := i % benchBatch
		i++
		if j == 0 {
			if bb, ok := b.(*testing.B); ok {
				bb.StopTimer()
				defer bb.StartTimer()
			}
			for k := range frames {
				frames[k] = src.data(dst.key, relayproto.ChannelWG, p)
			}
			h.clk.Add(time.Second) // the source's budget is 20,000 datagrams a second
			h.r.mu.Lock()
			h.r.byKey[dst.key].lastSeen = h.clk.Now() // the destination keeps its binding fresh
			h.r.mu.Unlock()
		}
		h.r.handleUDP(frames[j], from, nil)
	}
}

// 1312 bytes is a full WireGuard datagram at the 1280-byte tunnel MTU, 92 a
// handshake response.
func BenchmarkForward(b *testing.B) {
	for _, n := range []int{1312, 92} {
		for _, sendto := range []bool{false, true} {
			name := fmt.Sprintf("relay-only/wg%d", n)
			if sendto {
				name = fmt.Sprintf("with-sendto/wg%d", n)
			}
			b.Run(name, func(b *testing.B) {
				h, one := forwardBench(b, n, sendto)
				b.ReportAllocs()
				b.SetBytes(int64(n))
				b.ResetTimer()
				for range b.N {
					one()
				}
				b.StopTimer()
				if e := h.egress(); e < uint64(b.N)*uint64(n) {
					b.Fatalf("forwarded %d bytes for %d packets of %d", e, b.N, n)
				}
			})
		}
	}
}

// A datagram with the relay magic and no session behind it: what a flood
// of them costs each.
func BenchmarkJunk(b *testing.B) {
	h := newHarness(b, hopt{cap: 1 << 60})
	f := relayproto.Data([16]byte{}, make([]byte, 32), 1, [32]byte{}, relayproto.ChannelWG, make([]byte, 1280))
	from := netip.MustParseAddrPort("127.0.0.1:9")
	b.ReportAllocs()
	for i := range b.N {
		if i%4096 == 0 {
			h.clk.Add(time.Second)
		}
		h.r.handleUDP(f, from, nil)
	}
}

// Forwarding a packet from one node's UDP binding to another's allocates
// nothing: the keyed hashes are kept per session and the outgoing frame is
// built in a reused buffer (P10).
func TestForwardAllocations(t *testing.T) {
	_, one := forwardBench(t, 1312, false)
	for range benchBatch + 8 { // into the second batch of frames: the next thousand calls sign none
		one()
	}
	if n := testing.AllocsPerRun(1000, one); n > 0.1 {
		t.Fatalf("%.2f allocations per forwarded packet, want none", n)
	}
}
