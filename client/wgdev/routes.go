// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"cmp"
	"encoding/binary"
	"net/netip"
	"slices"
)

// route is one allowed IP and the peer it belongs to.
type route struct {
	prefix netip.Prefix
	p      *peer
}

// routeTable is the device's cryptokey routing: which peer an address
// belongs to, by the longest prefix. It is asked for every packet, in both
// directions, so it is made for that: it never changes once it is made
// (SetPeers makes another and puts it in this one's place), a look-up takes
// no lock, and it doesn't walk the prefixes.
type routeTable struct {
	// hosts are the allowed IPs that are one address, which in a mesh is
	// all of them but an exit node's: looking a destination up used to scan
	// every peer (findings P6).
	hosts map[netip.Addr]*peer
	// v4 and v6 are the rest. An exit node's share of IPv4 is some ninety
	// prefixes, and every packet to or from the internet used to be held
	// against each of them in turn, longest first.
	v4, v6 ranges
}

// newRouteTable makes the table for hosts, whose map it keeps, and nets,
// the prefixes of more than one address, in the order they were given. Of
// two that are the same prefix the first one counts.
func newRouteTable(hosts map[netip.Addr]*peer, nets []route) *routeTable {
	t := &routeTable{hosts: hosts}
	var v4, v6 []route
	for _, r := range nets {
		if r.prefix.Addr().Is4() {
			v4 = append(v4, r)
		} else {
			v6 = append(v6, r)
		}
	}
	t.v4, t.v6 = newRanges(v4), newRanges(v6)
	return t
}

// find returns the peer whose allowed IPs hold dst, a packet's address, by
// the longest prefix (nil: none does).
func (t *routeTable) find(dst netip.Addr) *peer {
	if p := t.hosts[dst]; p != nil {
		return p
	}
	switch {
	case dst.Is4():
		return t.v4.find(keyOf(dst))
	case dst.Is6():
		return t.v6.find(keyOf(dst))
	}
	return nil
}

// addrKey is an address of either family as a number.
type addrKey struct{ hi, lo uint64 }

func keyOf(a netip.Addr) addrKey {
	if a.Is4() {
		b := a.As4()
		return addrKey{0, uint64(binary.BigEndian.Uint32(b[:]))}
	}
	b := a.As16()
	return addrKey{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

func (a addrKey) less(b addrKey) bool { return a.hi < b.hi || (a.hi == b.hi && a.lo < b.lo) }

// next is the address after a (the zero address after the last one).
func (a addrKey) next() addrKey {
	if a.lo++; a.lo == 0 {
		a.hi++
	}
	return a
}

// ranges is one address family cut into consecutive ranges with one owner
// each: the i-th begins at from[i], ends where the next one begins, and is
// owner[i]'s (nil: nobody's). The first begins at the zero address, so every
// address is in one. Prefixes either nest or don't touch, so n of them make
// at most 2n+1 ranges, and neighbours with the same owner are one: an exit
// node's ninety prefixes are the public space with the private blocks cut
// out of it, some twenty ranges.
type ranges struct {
	from  []addrKey
	owner []*peer
}

// find is a binary search for the range a is in.
func (r *ranges) find(a addrKey) *peer {
	if len(r.from) == 0 {
		return nil
	}
	i, end := 0, len(r.from) // from[i] <= a, and a < from[end]
	for end-i > 1 {
		if mid := int(uint(i+end) / 2); a.less(r.from[mid]) {
			end = mid
		} else {
			i = mid
		}
	}
	return r.owner[i]
}

// set has the addresses from a on belong to p, up to where the next call
// says otherwise. The calls come in the order of a.
func (r *ranges) set(a addrKey, p *peer) {
	if n := len(r.from); n > 0 && r.from[n-1] == a {
		r.from, r.owner = r.from[:n-1], r.owner[:n-1]
	}
	if n := len(r.from); n > 0 && r.owner[n-1] == p {
		return
	}
	r.from, r.owner = append(r.from, a), append(r.owner, p)
}

// newRanges makes the ranges of one family's prefixes: a walk over the
// prefixes by where they begin, an outer one before those inside it, with
// the ones the walk is inside of on a stack.
func newRanges(nets []route) ranges {
	var r ranges
	if len(nets) == 0 {
		return r
	}
	nets = slices.Clone(nets)
	slices.SortStableFunc(nets, func(a, b route) int {
		return cmp.Or(a.prefix.Addr().Compare(b.prefix.Addr()), a.prefix.Bits()-b.prefix.Bits())
	})
	r.set(addrKey{}, nil)
	type open struct {
		last addrKey // the prefix's last address
		p    *peer
	}
	var stack []open
	// leave ends the innermost prefix: what comes after it is the one
	// around it's, or nobody's.
	leave := func() {
		after := stack[len(stack)-1].last.next()
		stack = stack[:len(stack)-1]
		if after == (addrKey{}) {
			return // it ran to the last address there is
		}
		var p *peer
		if len(stack) > 0 {
			p = stack[len(stack)-1].p
		}
		r.set(after, p)
	}
	for i, n := range nets {
		if i > 0 && n.prefix == nets[i-1].prefix {
			continue // the first one counts
		}
		first, last := bounds(n.prefix)
		for len(stack) > 0 && stack[len(stack)-1].last.less(first) {
			leave()
		}
		r.set(first, n.p)
		stack = append(stack, open{last, n.p})
	}
	for len(stack) > 0 {
		leave()
	}
	return r
}

// bounds are the first and the last address of a masked prefix.
func bounds(p netip.Prefix) (first, last addrKey) {
	first = keyOf(p.Addr())
	last = first
	host := p.Addr().BitLen() - p.Bits() // bits the prefix leaves open
	if host > 64 {
		last.lo = ^uint64(0)
		last.hi |= 1<<(host-64) - 1
	} else {
		last.lo |= 1<<host - 1 // (all of them for 64)
	}
	return first, last
}
