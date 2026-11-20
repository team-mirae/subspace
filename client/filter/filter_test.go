// SPDX-License-Identifier: BSD-2-Clause

package filter

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
)

var (
	self  = netip.MustParseAddr("10.97.0.2")
	core  = netip.MustParseAddr("10.96.0.2") // allowed to open tcp/22 and udp/53
	edge  = netip.MustParseAddr("10.98.0.2") // no inbound rule
	rules = []api.InboundRule{{Peer: "core", Sources: []netip.Prefix{netip.PrefixFrom(core, 32)},
		Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}, {Proto: "udp", From: 53, To: 53}}}}
)

func ip4(src, dst netip.Addr, proto byte, l4 []byte) []byte {
	p := make([]byte, 20+len(l4))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[9] = proto
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	copy(p[20:], l4)
	return p
}

func tcp(src, dst netip.Addr, sport, dport uint16, flags byte) []byte {
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:], sport)
	binary.BigEndian.PutUint16(l4[2:], dport)
	l4[12] = 5 << 4
	l4[13] = flags
	return ip4(src, dst, protoTCP, l4)
}

func udp(src, dst netip.Addr, sport, dport uint16) []byte {
	l4 := make([]byte, 8)
	binary.BigEndian.PutUint16(l4[0:], sport)
	binary.BigEndian.PutUint16(l4[2:], dport)
	return ip4(src, dst, protoUDP, l4)
}

func icmpEcho(src, dst netip.Addr, typ byte, id uint16) []byte {
	l4 := make([]byte, 8)
	l4[0] = typ
	binary.BigEndian.PutUint16(l4[4:], id)
	return ip4(src, dst, protoICMP, l4)
}

const (
	syn    = 0x02
	synack = 0x12
	ack    = 0x10
)

func TestNewConnections(t *testing.T) {
	f := New()
	f.SetRules(rules)
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"core ssh syn", tcp(core, self, 40000, 22, syn), true},
		{"core ssh continues", tcp(core, self, 40000, 22, ack), true},
		{"core other port", tcp(core, self, 40001, 80, syn), false},
		{"core dns", udp(core, self, 5353, 53), true},
		{"edge ssh syn", tcp(edge, self, 40000, 22, syn), false},
		{"edge bare ack (no flow)", tcp(edge, self, 40000, 22, ack), false},
		{"core ping", icmpEcho(core, self, 8, 7), true},
		{"edge ping", icmpEcho(edge, self, 8, 7), false},
		{"edge unsolicited echo reply", icmpEcho(edge, self, 0, 9), false},
		{"garbage", []byte{0x45, 0, 0}, false},
	}
	for _, c := range cases {
		if got := f.Inbound(c.pkt); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	if f.Dropped() == 0 {
		t.Fatal("drops not counted")
	}
}

// Trust flows downhill: this node may open connections to edge, and edge's
// replies come back even though edge can't open anything.
func TestRepliesToOutbound(t *testing.T) {
	f := New()
	f.SetRules(rules)
	f.Outbound(tcp(self, edge, 50000, 443, syn))
	if !f.Inbound(tcp(edge, self, 443, 50000, synack)) {
		t.Fatal("reply to our connection dropped")
	}
	if f.Inbound(tcp(edge, self, 443, 50001, synack)) {
		t.Fatal("reply to a connection we never opened accepted")
	}
	f.Outbound(icmpEcho(self, edge, 8, 42))
	if !f.Inbound(icmpEcho(edge, self, 0, 42)) || f.Inbound(icmpEcho(edge, self, 0, 43)) {
		t.Fatal("echo reply tracking wrong")
	}
	f.Outbound(udp(self, edge, 6000, 53))
	if !f.Inbound(udp(edge, self, 53, 6000)) {
		t.Fatal("udp reply dropped")
	}
}

func TestFlowExpiryAndRuleChange(t *testing.T) {
	f := New()
	now := time.Unix(1000, 0)
	f.now = func() time.Time { return now }
	f.SetRules(rules)
	f.Outbound(udp(self, edge, 6000, 53))
	now = now.Add(udpTimeout + time.Second)
	if f.Inbound(udp(edge, self, 53, 6000)) {
		t.Fatal("expired flow accepted")
	}
	// Rules removed: new connections stop, existing flows continue.
	if !f.Inbound(tcp(core, self, 41000, 22, syn)) {
		t.Fatal("setup")
	}
	f.SetRules(nil)
	if !f.Inbound(tcp(core, self, 41000, 22, ack)) {
		t.Fatal("established flow cut by rule change")
	}
	if f.Inbound(tcp(core, self, 41001, 22, syn)) {
		t.Fatal("new connection after rules removed")
	}
}

func TestFragmentsDropped(t *testing.T) {
	f := New()
	f.SetRules(rules)
	p := udp(core, self, 5353, 53)
	binary.BigEndian.PutUint16(p[6:], 0x0010) // fragment offset != 0
	if f.Inbound(p) {
		t.Fatal("non-first fragment accepted")
	}
}
