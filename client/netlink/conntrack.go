// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
)

// ctnetlink (linux/netfilter/nfnetlink_conntrack.h).
const (
	nfnlSubsysCTNetlink = 1
	ipctnlMsgCtNew      = 0
	ipctnlMsgCtGet      = 1
	ipctnlMsgCtDelete   = 2

	ctaTupleOrig = 1
	ctaProtoInfo = 4
	ctaMark      = 8
	ctaID        = 12
	ctaZone      = 18
	ctaMarkMask  = 21

	ctaTupleIP    = 1
	ctaTupleProto = 2

	ctaIPv4Src = 1
	ctaIPv4Dst = 2
	ctaIPv6Src = 3
	ctaIPv6Dst = 4

	ctaProtoNum        = 1
	ctaProtoSrcPort    = 2
	ctaProtoDstPort    = 3
	ctaProtoICMPID     = 4
	ctaProtoICMPType   = 5
	ctaProtoICMPv6ID   = 7
	ctaProtoICMPv6Type = 8

	ctaProtoInfoTCP      = 1
	ctaProtoInfoTCPFlags = 4 // the original direction's: flags, and a mask

	// ctTCPBeLiberal (IP_CT_TCP_FLAG_BE_LIBERAL) is on a TCP connection whose
	// windows conntrack doesn't know, as it first saw it in the middle.
	ctTCPBeLiberal = 0x08
)

// Flow is a conntrack entry's original-direction tuple: Src opened the
// connection to Dst. For ICMP the echo identifier stands in for both
// ports.
type Flow struct {
	Proto    uint8
	Src, Dst netip.AddrPort
	ICMPType uint8
	// MidStream: a TCP connection that conntrack first saw in the middle, not
	// by its SYN. Src is then only who sent the first packet it saw; either
	// end may have opened the connection.
	MidStream bool
}

// ctEntry is one dumped entry with what a delete needs.
type ctEntry struct {
	family uint8
	flow   Flow
	orig   []byte // CTA_TUPLE_ORIG payload, echoed back on delete
	id     []byte // CTA_ID
	zone   []byte // CTA_ZONE, if any
	mark   uint32 // CTA_MARK
}

// parseCtEntry decodes one IPCTNL_MSG_CT_NEW message from a dump.
func parseCtEntry(data []byte) (ctEntry, bool) {
	var e ctEntry
	if len(data) < nfgenHdrLen {
		return e, false
	}
	e.family = data[0]
	am, err := attrMap(data[nfgenHdrLen:])
	if err != nil {
		return e, false
	}
	e.orig, e.id, e.zone = am[ctaTupleOrig], am[ctaID], am[ctaZone]
	if v := am[ctaMark]; len(v) == 4 {
		e.mark = binary.BigEndian.Uint32(v)
	}
	if e.orig == nil {
		return e, false
	}
	tm, err := attrMap(e.orig)
	if err != nil {
		return e, false
	}
	im, err := attrMap(tm[ctaTupleIP])
	if err != nil {
		return e, false
	}
	pm, err := attrMap(tm[ctaTupleProto])
	if err != nil {
		return e, false
	}
	var src, dst netip.Addr
	switch {
	case len(im[ctaIPv4Src]) == 4 && len(im[ctaIPv4Dst]) == 4:
		src, dst = netip.AddrFrom4([4]byte(im[ctaIPv4Src])), netip.AddrFrom4([4]byte(im[ctaIPv4Dst]))
	case len(im[ctaIPv6Src]) == 16 && len(im[ctaIPv6Dst]) == 16:
		src, dst = netip.AddrFrom16([16]byte(im[ctaIPv6Src])), netip.AddrFrom16([16]byte(im[ctaIPv6Dst]))
	default:
		return e, false
	}
	e.flow.Proto = getU8(pm, ctaProtoNum)
	be16 := func(t uint16) uint16 {
		if v := pm[t]; len(v) >= 2 {
			return binary.BigEndian.Uint16(v)
		}
		return 0
	}
	var sport, dport uint16
	switch e.flow.Proto {
	case ProtoICMP:
		sport, e.flow.ICMPType = be16(ctaProtoICMPID), getU8(pm, ctaProtoICMPType)
		dport = sport
	case ProtoICMPv6:
		sport, e.flow.ICMPType = be16(ctaProtoICMPv6ID), getU8(pm, ctaProtoICMPv6Type)
		dport = sport
	default:
		sport, dport = be16(ctaProtoSrcPort), be16(ctaProtoDstPort)
	}
	e.flow.Src, e.flow.Dst = netip.AddrPortFrom(src, sport), netip.AddrPortFrom(dst, dport)
	if e.flow.Proto == ProtoTCP && am[ctaProtoInfo] != nil {
		// (What can't be read here says nothing about the tuple.)
		if pi, err := attrMap(am[ctaProtoInfo]); err == nil {
			if ti, err := attrMap(pi[ctaProtoInfoTCP]); err == nil {
				e.flow.MidStream = getU8(ti, ctaProtoInfoTCPFlags)&ctTCPBeLiberal != 0
			}
		}
	}
	return e, true
}

// ctDeleteRequest deletes exactly the dumped entry (tuple, zone and id).
func ctDeleteRequest(e ctEntry) request {
	enc := encoder{b: nfgenHeader(e.family, 0)}
	n := enc.nest(ctaTupleOrig)
	enc.raw(e.orig)
	enc.end(n)
	if e.zone != nil {
		enc.attr(ctaZone, e.zone)
	}
	if e.id != nil {
		enc.attr(ctaID, e.id)
	}
	return request{typ: nfnlSubsysCTNetlink<<8 | ipctnlMsgCtDelete, data: enc.b, op: "delete conntrack entry"}
}

// DeleteConntrack deletes the conntrack entries (all families, the
// current network namespace) whose original tuple match selects, and
// returns how many it deleted. Entries that vanish meanwhile are skipped.
func (c *Client) DeleteConntrack(match func(Flow) bool) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.sock(protoNetfilter)
	if err != nil {
		return 0, err
	}
	ms, err := s.dump(request{typ: nfnlSubsysCTNetlink<<8 | ipctnlMsgCtGet, data: nfgenHeader(familyUnspec, 0), op: "dump conntrack"})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, m := range ms {
		e, ok := parseCtEntry(m.data)
		if !ok || !match(e.flow) {
			continue
		}
		if _, err := s.do(ctDeleteRequest(e)); err != nil {
			if errors.Is(err, syscall.ENOENT) {
				continue
			}
			return n, err
		}
		n++
	}
	return n, nil
}

// ctMarkRequest sets mark bits on the dumped entry, or takes them off (an
// update of an existing entry: IPCTNL_MSG_CT_NEW without NLM_F_CREATE). With
// the mask the kernel changes only those bits; kernels that ignore the mask
// set the mark to bits, or to none.
func ctMarkRequest(e ctEntry, bits uint32, on bool) request {
	enc := encoder{b: nfgenHeader(e.family, 0)}
	n := enc.nest(ctaTupleOrig)
	enc.raw(e.orig)
	enc.end(n)
	if e.zone != nil {
		enc.attr(ctaZone, e.zone)
	}
	mark := bits
	if !on {
		mark = 0
	}
	enc.be32(ctaMark, mark)
	enc.be32(ctaMarkMask, bits)
	return request{typ: nfnlSubsysCTNetlink<<8 | ipctnlMsgCtNew, data: enc.b, op: "mark conntrack entry"}
}

// MarkConntrack sets the mark bits on the conntrack entries (all families,
// the current network namespace) whose original tuple match selects and that
// don't have them, and returns how many those were. Entries that vanish
// meanwhile are skipped. With a ruleset that drops the mark (TableSpec,
// CutMark) this cuts a connection until UnmarkConntrack; see TableSpec for
// why not DeleteConntrack.
func (c *Client) MarkConntrack(match func(Flow) bool, bits uint32) (int, error) {
	return c.markConntrack(func(e ctEntry) bool { return e.mark&bits != bits && match(e.flow) }, bits, true)
}

// UnmarkConntrack takes the mark bits off the conntrack entries that match
// selects and that have them, and returns how many those were.
func (c *Client) UnmarkConntrack(match func(Flow) bool, bits uint32) (int, error) {
	return c.markConntrack(func(e ctEntry) bool { return e.mark&bits != 0 && match(e.flow) }, bits, false)
}

func (c *Client) markConntrack(match func(ctEntry) bool, bits uint32, on bool) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.sock(protoNetfilter)
	if err != nil {
		return 0, err
	}
	ms, err := s.dump(request{typ: nfnlSubsysCTNetlink<<8 | ipctnlMsgCtGet, data: nfgenHeader(familyUnspec, 0), op: "dump conntrack"})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, m := range ms {
		e, ok := parseCtEntry(m.data)
		if !ok || !match(e) {
			continue
		}
		if _, err := s.do(ctMarkRequest(e, bits, on)); err != nil {
			if errors.Is(err, syscall.ENOENT) {
				continue
			}
			return n, err
		}
		n++
	}
	return n, nil
}
