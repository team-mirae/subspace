// SPDX-License-Identifier: BSD-2-Clause

package netlink

// nfInetPostRouting is NF_INET_POST_ROUTING.
const nfInetPostRouting = 4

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

// exitTableRequests builds the table of an exit node (ApplyExitTable).
func exitTableRequests(name, ifname string) []request {
	b := &nftBuilder{table: name}
	b.addTable()
	b.delTable()
	b.addTable()
	b.baseChain("forward", nfInetForward, 0)
	b.natChain("postrouting", nfInetPostRouting, 100)
	in := func(x *exprList) {
		x.meta(nftMetaIifname)
		x.cmp(nftCmpEq, ifnameBytes(ifname))
	}
	out := func(x *exprList) {
		x.meta(nftMetaOifname)
		x.cmp(nftCmpEq, ifnameBytes(ifname))
	}
	// From the tunnel: IPv4 out to another interface only (the daemon has
	// already checked source and destination); nothing back into the
	// tunnel, no IPv6.
	b.rule("forward", "add rule: iifname "+ifname+" oifname "+ifname+" counter drop", func(x *exprList) {
		in(x)
		out(x)
		x.counter()
		x.verdict(nfDrop, "")
	})
	b.rule("forward", "add rule: iifname "+ifname+" meta nfproto ipv6 counter drop", func(x *exprList) {
		in(x)
		x.nfproto(false)
		x.counter()
		x.verdict(nfDrop, "")
	})
	// Into the tunnel: only what answers the connections its nodes opened.
	b.rule("forward", "add rule: oifname "+ifname+" ct state established,related accept", func(x *exprList) {
		out(x)
		x.ctState(ctStateEstablished | ctStateRelated)
		x.verdict(nfAccept, "")
	})
	b.rule("forward", "add rule: oifname "+ifname+" counter drop", func(x *exprList) {
		out(x)
		x.counter()
		x.verdict(nfDrop, "")
	})
	b.rule("postrouting", "add rule: iifname "+ifname+" meta nfproto ipv4 masquerade", func(x *exprList) {
		in(x)
		x.nfproto(true)
		x.expr("masq", nil)
	})
	return b.rs
}

// ApplyExitTable atomically replaces the inet table called name with the
// forwarding and NAT an exit node needs for the mesh interface ifname:
// IPv4 from the tunnel to the other interfaces, masqueraded; into the
// tunnel only replies. It touches no other table.
func (c *Client) ApplyExitTable(name, ifname string) error {
	if err := validName("table", name); err != nil {
		return err
	}
	if err := validName("interface", ifname); err != nil {
		return err
	}
	return c.nftBatch(exitTableRequests(name, ifname))
}
