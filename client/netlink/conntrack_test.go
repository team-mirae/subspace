// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// ctMessage builds an IPCTNL_MSG_CT_NEW payload as a dump returns it.
func ctMessage(family uint8, src, dst netip.Addr, proto uint8, sport, dport uint16, icmpType uint8) []byte {
	e := encoder{b: nfgenHeader(family, 0)}
	o := e.nest(ctaTupleOrig)
	ip := e.nest(ctaTupleIP)
	if src.Is4() {
		e.attr(ctaIPv4Src, src.AsSlice())
		e.attr(ctaIPv4Dst, dst.AsSlice())
	} else {
		e.attr(ctaIPv6Src, src.AsSlice())
		e.attr(ctaIPv6Dst, dst.AsSlice())
	}
	e.end(ip)
	p := e.nest(ctaTupleProto)
	e.u8(ctaProtoNum, proto)
	switch proto {
	case ProtoICMP:
		e.be16(ctaProtoICMPID, sport)
		e.u8(ctaProtoICMPType, icmpType)
		e.u8(6, 0)
	default:
		e.be16(ctaProtoSrcPort, sport)
		e.be16(ctaProtoDstPort, dport)
	}
	e.end(p)
	e.end(o)
	r := e.nest(2) // CTA_TUPLE_REPLY, ignored
	e.end(r)
	e.be32(ctaID, 0xdeadbeef)
	return e.b
}

func TestConntrackParse(t *testing.T) {
	peer, self := netip.MustParseAddr("10.96.0.2"), netip.MustParseAddr("10.97.0.2")
	m := ctMessage(familyInet4, peer, self, ProtoTCP, 40000, 22, 0)
	e, ok := parseCtEntry(m)
	if !ok {
		t.Fatal("not parsed")
	}
	want := Flow{Proto: ProtoTCP, Src: netip.AddrPortFrom(peer, 40000), Dst: netip.AddrPortFrom(self, 22)}
	if e.flow != want {
		t.Fatalf("flow %+v, want %+v", e.flow, want)
	}
	if binary.BigEndian.Uint32(e.id) != 0xdeadbeef {
		t.Fatalf("id %x", e.id)
	}
	// The delete echoes the original tuple and the id under the entry's family.
	r := ctDeleteRequest(e)
	if r.typ != nfnlSubsysCTNetlink<<8|ipctnlMsgCtDelete || r.data[0] != familyInet4 {
		t.Fatalf("delete header %#x %v", r.typ, r.data[:4])
	}
	am, err := attrMap(r.data[nfgenHdrLen:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(am[ctaTupleOrig], e.orig) || !bytes.Equal(am[ctaID], e.id) {
		t.Fatal("delete does not echo the tuple and id")
	}
	if _, ok := am[2]; ok {
		t.Fatal("delete carries the reply tuple")
	}

	v6a, v6b := netip.MustParseAddr("fd00::2"), netip.MustParseAddr("fd00::1")
	e, ok = parseCtEntry(ctMessage(familyInet6, v6a, v6b, ProtoUDP, 5000, 53, 0))
	if !ok || e.flow.Src != netip.AddrPortFrom(v6a, 5000) || e.flow.Dst != netip.AddrPortFrom(v6b, 53) || e.flow.Proto != ProtoUDP {
		t.Fatalf("v6 udp: %+v", e.flow)
	}
	e, ok = parseCtEntry(ctMessage(familyInet4, peer, self, ProtoICMP, 77, 0, 8))
	if !ok || e.flow.Src.Port() != 77 || e.flow.Dst.Port() != 77 || e.flow.ICMPType != 8 {
		t.Fatalf("icmp: %+v", e.flow)
	}
	// The flags of a TCP connection say whether it was seen from its start.
	for flags, mid := range map[uint8]bool{0x03: false, 0x0a: true} { // window scaling and SACK; SACK and no known windows
		enc := encoder{b: ctMessage(familyInet4, peer, self, ProtoTCP, 40000, 22, 0)}
		pi := enc.nest(ctaProtoInfo)
		ti := enc.nest(ctaProtoInfoTCP)
		enc.u8(1, 3) // the state
		enc.attr(ctaProtoInfoTCPFlags, []byte{flags, 0})
		enc.end(ti)
		enc.end(pi)
		if e, ok := parseCtEntry(enc.b); !ok || e.flow.MidStream != mid {
			t.Fatalf("flags %#x: parsed %v, seen in the middle %v, want %v", flags, ok, e.flow.MidStream, mid)
		}
	}
	// The mark is read, and only the given bits of it are changed.
	enc := encoder{b: ctMessage(familyInet4, peer, self, ProtoTCP, 40000, 22, 0)}
	enc.be32(ctaMark, CutMark|7)
	if e, ok = parseCtEntry(enc.b); !ok || e.mark != CutMark|7 {
		t.Fatalf("mark %#x", e.mark)
	}
	for on, mark := range map[bool]uint32{true: CutMark, false: 0} {
		am, err := attrMap(ctMarkRequest(e, CutMark, on).data[nfgenHdrLen:])
		if err != nil || binary.BigEndian.Uint32(am[ctaMark]) != mark || binary.BigEndian.Uint32(am[ctaMarkMask]) != CutMark || !bytes.Equal(am[ctaTupleOrig], e.orig) {
			t.Fatalf("set %v: mark %x, mask %x, %v", on, am[ctaMark], am[ctaMarkMask], err)
		}
	}
	if _, ok := parseCtEntry([]byte{2, 0}); ok {
		t.Fatal("short message parsed")
	}
	if _, ok := parseCtEntry(nfgenHeader(familyInet4, 0)); ok {
		t.Fatal("entry without a tuple parsed")
	}
}
