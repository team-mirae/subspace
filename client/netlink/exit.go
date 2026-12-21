// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// nfInetPostRouting is NF_INET_POST_ROUTING.
const nfInetPostRouting = 4

// NFT_CT_STATUS, and the conntrack status bit of a connection whose
// destination was rewritten (IPS_DST_NAT).
const (
	nftCtStatus    = 2
	ctStatusDstNAT = 1 << 5
)

// The exit table's sets.
const (
	setExitClients = "clients"
	setExitBlocked = "blocked"
	setExitOthers  = "others"
)

// nftTypeIfname is nft's ifname data type (an interface name, 16 bytes).
const nftTypeIfname = 41

// ExitSpec is the table of an exit node (ApplyExitTable): what the host
// forwards and NATs for the mesh interface, and for whom.
//
//	set clients { type ipv4_addr; flags interval; elements = { C, ... } }
//	set blocked { type ipv4_addr; flags interval; elements = { B, ... } }
//	chain input {
//		type filter hook input priority filter; policy accept;
//		iifname IF ip daddr != L counter drop
//		iifname IF meta nfproto ipv6 counter drop
//	}
//	chain forward {
//		type filter hook forward priority filter; policy accept;
//		iifname IF oifname IF counter drop
//		iifname IF meta nfproto ipv6 counter drop
//		iifname IF ip daddr @blocked counter drop
//		iifname IF ct status dnat counter drop
//		iifname IF ct state invalid counter drop
//		iifname IF ip saddr @clients accept
//		iifname IF counter drop
//		oifname IF ct state established,related accept
//		oifname IF counter drop
//		iifname @others oifname @others counter drop    (with Others)
//	}
//	chain postrouting {
//		type nat hook postrouting priority 100; policy accept;
//		iifname IF ip saddr @clients masquerade
//	}
//
// From the tunnel, only the clients' IPv4 packets leave by another
// interface, masqueraded, and only to a destination outside Blocked as it
// stands after any rewriting by the host's own rules (a published port
// leads to a private address; a destination rewritten at all is refused),
// and never a packet conntrack calls invalid: having no entry, it would
// leave unmasqueraded, with its mesh source address. Into the tunnel go
// only the replies. What arrives through the tunnel for the host itself
// is for Local, its mesh address, or it is dropped: the host's other
// addresses are no part of what an exit serves. The daemon's own filter
// decides all of this first; the table is the second check, and the one
// that holds for what the host's routing and NAT make of a packet after
// the daemon passed it.
//
// Forwarding is one switch for the whole host: turned on for the exit's
// clients, it would also make the host a router between every other
// network it is on (a second LAN, a management interface), which it was
// not before. Others names those interfaces where the switch was off
// before the exit role, and nothing is forwarded from one of them to one
// of them.
type ExitSpec struct {
	Interface string // the mesh interface, e.g. "subspace0"
	// Local is the node's IPv4 mesh address on the interface.
	Local netip.Addr
	// Clients are the IPv4 mesh addresses forwarded for.
	Clients []netip.Addr
	// Blocked are the IPv4 ranges nothing is forwarded to.
	Blocked []netip.Prefix
	// Others are the host's other interfaces, between which nothing is
	// forwarded (none: the host forwards between them as it did before).
	Others []string
}

func (s *ExitSpec) validate() error {
	if err := validIfname(s.Interface); err != nil {
		return err
	}
	if !s.Local.Is4() {
		return fmt.Errorf("netlink: invalid local address %v for an exit table", s.Local)
	}
	if len(s.Clients) == 0 {
		return errors.New("netlink: an exit table needs a client")
	}
	for _, c := range s.Clients {
		if !c.Is4() {
			return fmt.Errorf("netlink: invalid exit client %v", c)
		}
	}
	if len(s.Blocked) == 0 {
		return errors.New("netlink: an exit table needs the ranges it never forwards to")
	}
	if err := checkPrefixes(IPv4, s.Blocked); err != nil {
		return fmt.Errorf("netlink: %w", err)
	}
	for _, o := range s.Others {
		if err := validIfname(o); err != nil {
			return err
		}
		if o == s.Interface {
			return fmt.Errorf("netlink: the mesh interface %s among the others", o)
		}
	}
	return nil
}

// natChain adds a base chain of type nat.
func (b *nftBuilder) natChain(name string, hook uint32, prio int32) {
	b.msg(nftMsgNewChain, flagCreate, "add chain "+name+" (nat)", func(e *encoder) {
		e.str(nftaChainTable, b.table)
		e.str(nftaChainName, name)
		h := e.nest(nftaChainHook)
		e.be32(nftaHookHooknum, hook)
		e.be32(nftaHookPrio, uint32(prio))
		e.end(h)
		e.be32(nftaChainPolicy, nfAccept)
		e.str(nftaChainType, "nat")
	})
}

// ctStatus matches when any of the given conntrack status bits is set.
func (x *exprList) ctStatus(bits uint32) {
	x.expr("ct", func(e *encoder) {
		e.be32(nftaCtDreg, nftReg1)
		e.be32(nftaCtKey, nftCtStatus)
	})
	x.expr("bitwise", func(e *encoder) {
		e.be32(nftaBitwiseSreg, nftReg1)
		e.be32(nftaBitwiseDreg, nftReg1)
		e.be32(nftaBitwiseLen, 4)
		m := e.nest(nftaBitwiseMask)
		e.attr(nftaDataValue, ne.AppendUint32(nil, bits)) // ct status is host order
		e.end(m)
		z := e.nest(nftaBitwiseXor)
		e.attr(nftaDataValue, make([]byte, 4))
		e.end(z)
	})
	x.cmp(nftCmpNeq, make([]byte, 4))
}

// exitTableRequests builds the table of an exit node (ApplyExitTable).
func exitTableRequests(name string, spec *ExitSpec) []request {
	ifname := spec.Interface
	b := &nftBuilder{table: name}
	b.addTable()
	b.delTable()
	b.addTable()
	set := func(name string, prefixes []netip.Prefix) uint32 {
		id := b.newSet(name, nftSetInterval, nftTypeIPAddr, 4)
		var iv []interval
		for _, p := range prefixes {
			iv = append(iv, prefixInterval(p))
		}
		b.setElems(nftMsgNewSetElem, name, id, intervalElems(mergeIntervals(iv)))
		return id
	}
	var hosts []netip.Prefix
	for _, c := range spec.Clients {
		hosts = append(hosts, netip.PrefixFrom(c, 32))
	}
	clients := set(setExitClients, hosts)
	blocked := set(setExitBlocked, spec.Blocked)
	var others uint32
	if len(spec.Others) > 0 {
		others = b.newSet(setExitOthers, 0, nftTypeIfname, ifnamsiz)
		var elems []setElem
		for _, o := range slices.Sorted(slices.Values(spec.Others)) {
			elems = append(elems, setElem{key: ifnameBytes(o)})
		}
		b.setElems(nftMsgNewSetElem, setExitOthers, others, slices.CompactFunc(elems, func(a, b setElem) bool { return bytes.Equal(a.key, b.key) }))
	}
	b.baseChain(chainInput, nfInetLocalIn, 0)
	b.baseChain(chainForward, nfInetForward, 0)
	b.natChain("postrouting", nfInetPostRouting, 100)
	in := func(x *exprList) {
		x.meta(nftMetaIifname)
		x.cmp(nftCmpEq, ifnameBytes(ifname))
	}
	out := func(x *exprList) {
		x.meta(nftMetaOifname)
		x.cmp(nftCmpEq, ifnameBytes(ifname))
	}
	drop := func(x *exprList) {
		x.counter()
		x.verdict(nfDrop, "")
	}
	// For the host itself, through the tunnel: its mesh address, and
	// nothing else of it.
	b.rule(chainInput, "add rule: iifname "+ifname+" ip daddr != "+spec.Local.String()+" counter drop", func(x *exprList) {
		in(x)
		x.nfproto(true)
		x.daddr(true)
		x.cmp(nftCmpNeq, spec.Local.AsSlice())
		drop(x)
	})
	b.rule(chainInput, "add rule: iifname "+ifname+" meta nfproto ipv6 counter drop", func(x *exprList) {
		in(x)
		x.nfproto(false)
		drop(x)
	})
	// From the tunnel: the clients' IPv4, out by another interface, to
	// where an exit forwards.
	b.rule(chainForward, "add rule: iifname "+ifname+" oifname "+ifname+" counter drop", func(x *exprList) {
		in(x)
		out(x)
		drop(x)
	})
	b.rule(chainForward, "add rule: iifname "+ifname+" meta nfproto ipv6 counter drop", func(x *exprList) {
		in(x)
		x.nfproto(false)
		drop(x)
	})
	b.rule(chainForward, "add rule: iifname "+ifname+" ip daddr @"+setExitBlocked+" counter drop", func(x *exprList) {
		in(x)
		x.nfproto(true)
		x.daddr(true)
		x.lookup(setExitBlocked, blocked)
		drop(x)
	})
	b.rule(chainForward, "add rule: iifname "+ifname+" ct status dnat counter drop", func(x *exprList) {
		in(x)
		x.ctStatus(ctStatusDstNAT)
		drop(x)
	})
	b.rule(chainForward, "add rule: iifname "+ifname+" ct state invalid counter drop", func(x *exprList) {
		in(x)
		x.ctState(ctStateInvalid)
		drop(x)
	})
	b.rule(chainForward, "add rule: iifname "+ifname+" ip saddr @"+setExitClients+" accept", func(x *exprList) {
		in(x)
		x.nfproto(true)
		x.saddr(true)
		x.lookup(setExitClients, clients)
		x.verdict(nfAccept, "")
	})
	b.rule(chainForward, "add rule: iifname "+ifname+" counter drop", func(x *exprList) {
		in(x)
		drop(x)
	})
	// Into the tunnel: only what answers the connections its nodes opened.
	b.rule(chainForward, "add rule: oifname "+ifname+" ct state established,related accept", func(x *exprList) {
		out(x)
		x.ctState(ctStateEstablished | ctStateRelated)
		x.verdict(nfAccept, "")
	})
	b.rule(chainForward, "add rule: oifname "+ifname+" counter drop", func(x *exprList) {
		out(x)
		drop(x)
	})
	if len(spec.Others) > 0 {
		b.rule(chainForward, "add rule: iifname @"+setExitOthers+" oifname @"+setExitOthers+" counter drop", func(x *exprList) {
			x.meta(nftMetaIifname)
			x.lookup(setExitOthers, others)
			x.meta(nftMetaOifname)
			x.lookup(setExitOthers, others)
			drop(x)
		})
	}
	b.rule("postrouting", "add rule: iifname "+ifname+" ip saddr @"+setExitClients+" masquerade", func(x *exprList) {
		in(x)
		x.nfproto(true)
		x.saddr(true)
		x.lookup(setExitClients, clients)
		x.expr("masq", nil)
	})
	return b.rs
}

// ApplyExitTable atomically replaces the inet table called name with the
// forwarding and NAT of an exit node (ExitSpec). It touches no other
// table.
func (c *Client) ApplyExitTable(name string, spec ExitSpec) error {
	if err := validName("table", name); err != nil {
		return err
	}
	if err := spec.validate(); err != nil {
		return err
	}
	return c.nftBatch(exitTableRequests(name, &spec))
}
