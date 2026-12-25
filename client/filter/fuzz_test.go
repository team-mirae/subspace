// SPDX-License-Identifier: BSD-2-Clause

package filter

import (
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// FuzzInbound plays a sequence of packets in both directions, with the
// clock and the rules changing in between, and holds what gets in against a
// second, much simpler account of what may: a packet for this node passes
// only if the rules allow it as a new connection now, or if it belongs to
// something this node opened, or to a connection the rules let in and still
// allow. edge has no rule: whatever it sends, only answers pass.
//
// Six bytes make a step: what happens, who the peer is, the protocol, both
// ports and the TCP flags or ICMP type. Raw bytes go through as well.
func FuzzInbound(f *testing.F) {
	const in, out, quote, wait, toggle, raw = 0, 1, 2, 3, 4, 5
	f.Add([]byte{in, 0, 0, 1, 0, syn, out, 0, 0, 1, 0, synack, in, 0, 0, 1, 0, ack, toggle, 0, 0, 0, 0, 0, in, 0, 0, 1, 0, ack})
	f.Add([]byte{out, 1, 0, 1, 0, syn, in, 1, 0, 1, 0, synack, quote, 1, 0, 1, 0, 0x10, wait, 0, 0, 0, 0, 200, in, 1, 0, 1, 0, ack})
	f.Add([]byte{out, 1, 1, 2, 1, 0, in, 1, 1, 2, 1, 0, in, 1, 1, 1, 1, 0, in, 0, 1, 1, 1, 0})
	f.Add([]byte{out, 1, 2, 1, 1, 8, in, 1, 2, 1, 1, 0, in, 1, 2, 1, 1, 8, in, 0, 2, 1, 1, 8, raw, 0x45, 0, 0, 20, 0})
	f.Add([]byte{in, 0, 2, 0, 0, 9, in, 0, 2, 0, 0, 1})
	for i := range 100 {
		seed := make([]byte, 240)
		x := uint32(i)*2654435761 + 1
		for j := range seed {
			x ^= x << 13
			x ^= x >> 17
			x ^= x << 5
			seed[j] = byte(x >> 8)
		}
		f.Add(seed)
	}
	ports := []uint16{22, 53, 80, 40000}
	remotes := []netip.Addr{core, edge, netip.MustParseAddr("203.0.113.9")}
	f.Fuzz(func(t *testing.T, steps []byte) {
		flt := newFilter()
		flt.SetLocal(self)
		now := time.Unix(1_800_000_000, 0)
		flt.now = func() time.Time { return now }
		ruled := rules
		flt.SetRules(ruled)
		// What this node opened, and what the rules let in, each named by
		// protocol, the peer's side and this node's.
		type tuple struct {
			proto       uint8
			remote, own netip.AddrPort
		}
		opened, let := map[tuple]bool{}, map[tuple]bool{}
		for ; len(steps) >= 6; steps = steps[6:] {
			who := remotes[int(steps[1])%len(remotes)]
			rp, op, x := ports[steps[3]%4], ports[steps[4]%4], steps[5]
			proto := []uint8{protoTCP, protoUDP, protoICMP}[steps[2]%3]
			if proto == protoICMP && x&1 != 0 {
				rp = 0 // an identifier like any other, and no port's
			}
			build := func(src, dst netip.Addr, sp, dp uint16) []byte {
				switch proto {
				case protoTCP:
					return tcp(src, dst, sp, dp, x)
				case protoUDP:
					return udp(src, dst, sp, dp)
				}
				return icmpEcho(src, dst, x&8, rp) // 8 a request, 0 a reply
			}
			tu := tuple{proto, netip.AddrPortFrom(who, rp), netip.AddrPortFrom(self, op)}
			if proto == protoICMP {
				// The identifier stands with whoever asked: here this node.
				tu.remote, tu.own = netip.AddrPortFrom(who, 0), netip.AddrPortFrom(self, rp)
			}
			pinged := tuple{protoICMP, netip.AddrPortFrom(who, rp), netip.AddrPortFrom(self, 0)} // and here the peer
			switch steps[0] % 6 {
			case out:
				flt.Outbound(build(self, who, op, rp))
				if proto == protoTCP && x&(syn|ack) == syn || proto == protoUDP || proto == protoICMP && x&8 != 0 {
					opened[tu] = true
				}
			case in:
				pkt := build(who, self, rp, op)
				if !flt.Inbound(pkt) {
					break
				}
				asNew := proto == protoICMP && x&8 != 0 && Allows(ruled, proto, who, 0) ||
					proto == protoUDP && Allows(ruled, proto, who, op) ||
					proto == protoTCP && x&0x17 == syn && Allows(ruled, proto, who, op)
				if proto == protoICMP && x&8 != 0 {
					if !asNew {
						t.Fatalf("an echo request from %v got in without a rule", who)
					}
					let[pinged] = true
					break
				}
				if asNew {
					let[tu] = true
				}
				if !asNew && !opened[tu] && !(let[tu] && Allows(ruled, proto, who, op)) {
					t.Fatalf("%x from %v:%d to port %d got in: no rule, and nothing here opened it", pkt, who, rp, op)
				}
			case quote:
				// An ICMP error that quotes a packet of this node.
				by := remotes[int(x>>4)%len(remotes)]
				if proto == protoICMP && x&8 == 0 {
					tu = pinged // the reply to a peer's echo request
				}
				if flt.Inbound(icmpError(by, self, build(self, who, op, rp))) && (by != who || !opened[tu] && !let[tu]) {
					t.Fatalf("an error from %v about a packet to %v:%d got in", by, who, rp)
				}
			case wait:
				now = now.Add(time.Duration(x) * time.Second)
			case toggle:
				if ruled == nil {
					ruled = rules
				} else {
					ruled = []api.InboundRule(nil)
				}
				flt.SetRules(ruled)
			case raw:
				flt.Outbound(steps[1:])
				if p := parse(steps[1:]); flt.Inbound(steps[1:]) && p.dst.Addr() != self {
					t.Fatalf("a packet for %v got in", p.dst)
				}
			}
			if flt.Inbound(tcp(edge, core, 1, 22, syn)) {
				t.Fatal("a packet for another node got in")
			}
			consistent(t, flt)
		}
	})
}
