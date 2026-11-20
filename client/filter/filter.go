// SPDX-License-Identifier: BSD-2-Clause

// Package filter is the stateful inbound packet filter of the userspace
// datapath (docs/spec.md §4): destination-side enforcement with connection
// tracking. It has the same semantics as the nftables ruleset the kernel
// datapath installs:
//
//   - packets belonging to a connection this node opened (or already
//     accepted) pass;
//   - a new inbound connection passes only if its source address and
//     protocol/port match an inbound rule from the network map;
//   - ICMP echo requests pass from sources that have any inbound rule;
//   - everything else is dropped.
package filter

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
)

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58

	tcpTimeout  = 15 * time.Minute
	udpTimeout  = 2 * time.Minute
	icmpTimeout = 30 * time.Second
	maxFlows    = 65536
)

type flowKey struct {
	proto  uint8
	remote netip.AddrPort
	local  netip.AddrPort
}

// Filter is safe for concurrent use.
type Filter struct {
	mu      sync.Mutex
	rules   []api.InboundRule
	flows   map[flowKey]time.Time // expiry
	now     func() time.Time
	dropped uint64
}

// New returns a filter that admits nothing new until SetRules.
func New() *Filter { return &Filter{flows: map[flowKey]time.Time{}, now: time.Now} }

// SetRules replaces the inbound rules. Established flows are kept, as with
// conntrack; flows from sources no longer allowed die with their timeouts
// (and the peer itself disappears from the datapath if fully revoked).
func (f *Filter) SetRules(rules []api.InboundRule) {
	f.mu.Lock()
	f.rules = rules
	f.mu.Unlock()
}

// Dropped returns the number of packets dropped so far.
func (f *Filter) Dropped() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dropped
}

type parsed struct {
	proto    uint8
	src, dst netip.AddrPort
	syn, ack bool
	icmpType uint8
	icmpID   uint16
	ok       bool
}

func parse(p []byte) parsed {
	var r parsed
	var l4 []byte
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		ihl := int(p[0]&0xf) * 4
		if ihl < 20 || len(p) < ihl {
			return r
		}
		if binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
			return r // non-first fragment: no transport header
		}
		r.proto = p[9]
		r.src = netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[12:16])), 0)
		r.dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[16:20])), 0)
		l4 = p[ihl:]
	case len(p) >= 40 && p[0]>>4 == 6:
		r.proto = p[6] // extension headers are not followed: such packets drop
		r.src = netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[8:24])), 0)
		r.dst = netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[24:40])), 0)
		l4 = p[40:]
	default:
		return r
	}
	switch r.proto {
	case protoTCP:
		if len(l4) < 14 {
			return r
		}
		r.src = netip.AddrPortFrom(r.src.Addr(), binary.BigEndian.Uint16(l4[0:2]))
		r.dst = netip.AddrPortFrom(r.dst.Addr(), binary.BigEndian.Uint16(l4[2:4]))
		r.syn, r.ack = l4[13]&0x02 != 0, l4[13]&0x10 != 0
	case protoUDP:
		if len(l4) < 8 {
			return r
		}
		r.src = netip.AddrPortFrom(r.src.Addr(), binary.BigEndian.Uint16(l4[0:2]))
		r.dst = netip.AddrPortFrom(r.dst.Addr(), binary.BigEndian.Uint16(l4[2:4]))
	case protoICMP, protoICMPv6:
		if len(l4) < 8 {
			return r
		}
		r.icmpType, r.icmpID = l4[0], binary.BigEndian.Uint16(l4[4:6])
		// Track echo flows by identifier in the port slot.
		r.src = netip.AddrPortFrom(r.src.Addr(), r.icmpID)
		r.dst = netip.AddrPortFrom(r.dst.Addr(), r.icmpID)
	default:
		return r
	}
	r.ok = true
	return r
}

func isEchoRequest(p parsed) bool {
	return p.proto == protoICMP && p.icmpType == 8 || p.proto == protoICMPv6 && p.icmpType == 128
}

func timeout(proto uint8) time.Duration {
	switch proto {
	case protoTCP:
		return tcpTimeout
	case protoUDP:
		return udpTimeout
	}
	return icmpTimeout
}

// Outbound records a packet this node sends, so replies are admitted.
func (f *Filter) Outbound(pkt []byte) {
	p := parse(pkt)
	if !p.ok {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.track(flowKey{p.proto, p.dst, p.src})
}

func (f *Filter) track(k flowKey) {
	if len(f.flows) >= maxFlows {
		f.gc()
	}
	f.flows[k] = f.now().Add(timeout(k.proto))
}

func (f *Filter) gc() {
	now := f.now()
	for k, exp := range f.flows {
		if now.After(exp) {
			delete(f.flows, k)
		}
	}
	if len(f.flows) >= maxFlows { // still full: shed arbitrary entries
		for k := range f.flows {
			delete(f.flows, k)
			if len(f.flows) < maxFlows*3/4 {
				break
			}
		}
	}
}

// Inbound decides whether a decrypted packet may reach the OS.
func (f *Filter) Inbound(pkt []byte) bool {
	p := parse(pkt)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !p.ok {
		f.dropped++
		return false
	}
	k := flowKey{p.proto, p.src, p.dst}
	if exp, ok := f.flows[k]; ok && f.now().Before(exp) {
		f.flows[k] = f.now().Add(timeout(p.proto))
		return true
	}
	if f.newAllowed(p) {
		f.track(k)
		return true
	}
	f.dropped++
	return false
}

func (f *Filter) newAllowed(p parsed) bool {
	if p.proto == protoTCP && (!p.syn || p.ack) {
		return false // not a connection opening
	}
	proto := map[uint8]string{protoTCP: "tcp", protoUDP: "udp"}[p.proto]
	for _, r := range f.rules {
		if !containsAddr(r.Sources, p.src.Addr()) {
			continue
		}
		if isEchoRequest(p) {
			return true
		}
		if proto != "" && portAllowed(r.Ports, proto, p.dst.Port()) {
			return true
		}
	}
	return false
}

func containsAddr(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func portAllowed(rs []model.PortRange, proto string, port uint16) bool {
	for _, r := range rs {
		if r.Proto == proto && port >= r.From && port <= r.To {
			return true
		}
	}
	return false
}
