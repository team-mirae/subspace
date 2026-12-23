// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// nfInetPostRouting is NF_INET_POST_ROUTING.
const nfInetPostRouting = 4

// NFT_CT_STATUS, and the conntrack status bits of a connection whose first
// packet has passed the host (IPS_CONFIRMED) and of one whose destination
// was rewritten (IPS_DST_NAT).
const (
	nftCtStatus       = 2
	ctStatusConfirmed = 1 << 3
	ctStatusDstNAT    = 1 << 5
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
//	set newsrc4 { type ipv4_addr; size 65536; flags dynamic }    (with PerClientLimit)
//	set newrate4 { type ipv4_addr; size 65536; flags dynamic,timeout }    (with PerClientRate)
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
//		iifname IF ct status confirmed ip saddr @clients accept    (with PerClientLimit or PerClientRate)
//		iifname IF ct state new ip saddr @clients add @newsrc4 { ip saddr ct count over N } counter drop    (with PerClientLimit)
//		iifname IF ct state new ip saddr @clients update @newrate4 { ip saddr timeout 5m limit rate over R/second burst B packets } counter drop    (with PerClientRate)
//		iifname IF ip saddr @clients accept
//		iifname IF counter drop
//		oifname IF ct state established,related accept
//		oifname IF counter drop
//		iifname @others oifname @others counter drop    (with Others)
//	}
//	chain postrouting {
//		type nat hook postrouting priority 100; policy accept;
//		iifname IF ip saddr @clients udp sport 1024-(P-1) masquerade to :1024-(P-1)    (with OwnPorts P to Q)
//		iifname IF ip saddr @clients udp sport P-65535 masquerade to :(Q+1)-65535      (with OwnPorts)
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
// What a remote host sends to the address and port a client's packets left
// from goes to that client. A NAT that keeps the client's own source port
// where it is free would hand out the ports the node's own sockets are on
// too, and what a peer of the node sends there would then be the client's.
// So a client's UDP packet never leaves from one of OwnPorts: it gets
// another port, and every other one is kept as before (udpPorts).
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
	// PerClientLimit, if not 0, is how many connections one client may have
	// open through the exit: a new one beyond that is dropped, so that what
	// one client keeps open doesn't fill the kernel's conntrack table, and
	// with it stop the other clients' connections and the host's own.
	//
	// It is a connection's first packet that is counted and held to the
	// limit. Those that follow are let through before the rule: until the
	// connection is answered they are "new" as well, and a client over its
	// limit would lose them.
	PerClientLimit int
	// PerClientRate, if not 0, is how many connections a second one client
	// may open through the exit, beyond PerClientBurst at once: a new one
	// beyond that is dropped. A connection that is closed stays in the
	// conntrack table for up to two minutes (ClosedFor) and doesn't count as
	// open, so without this a client that opens and closes them could fill the
	// table all the same. In it at any time are no more of a client's than
	// PerClientLimit + PerClientBurst + PerClientRate * ClosedFor in seconds:
	// each was open that long ago already, or was opened since.
	PerClientRate, PerClientBurst int
	// OwnPorts are the UDP ports of the node's own sockets (WireGuard, the
	// key exchange), which no client's packet leaves from (zero: none).
	OwnPorts PortRange
}

// ClosedFor is the longest that conntrack keeps a connection that is closed (a
// TCP connection in TIME_WAIT, by the kernel's default).
const ClosedFor = 2 * time.Minute

// rateMemory is how long a client's bucket (PerClientRate) is kept after its
// last new connection. It is full again long before. A bucket made for another
// rate goes on with that one until then.
const rateMemory = 5 * time.Minute

// portMap says which ports packets from the source ports in from leave
// from: the same one if it is in to and free, or another one in to.
type portMap struct{ from, to PortRange }

// udpPorts divides the source ports of the clients' UDP packets so that
// none leaves from one of OwnPorts. The ports below them and those above
// keep to their own side, so that a port is only changed if it is one of
// the node's own, or taken. A side with few ports isn't used: there would
// be too few for many connections to one place. Source ports below 1024 are
// not listed unless OwnPorts are among them: the kernel gives those another
// port below 1024 if it gives them another.
func (s *ExitSpec) udpPorts() []portMap {
	const lowest, highest, enough = 1024, 65535, 4096
	own := s.OwnPorts
	if own == (PortRange{}) {
		return nil
	}
	below, above := PortRange{lowest, own.From - 1}, PortRange{max(own.To, lowest-1) + 1, highest}
	switch {
	case own.From < lowest:
		return []portMap{{PortRange{0, highest}, above}}
	case int(own.From)-lowest < enough:
		return []portMap{{PortRange{lowest, highest}, above}}
	case highest-int(own.To) < enough:
		return []portMap{{PortRange{lowest, highest}, below}}
	}
	return []portMap{{below, below}, {PortRange{own.From, highest}, above}}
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
	if s.PerClientLimit < 0 || s.PerClientLimit > 1<<30 {
		return fmt.Errorf("netlink: invalid per-client limit %d for an exit table", s.PerClientLimit)
	}
	if s.PerClientRate < 0 || s.PerClientRate > 1<<20 || s.PerClientBurst < 0 || s.PerClientBurst > 1<<20 ||
		(s.PerClientRate == 0) != (s.PerClientBurst == 0) {
		return fmt.Errorf("netlink: invalid per-client rate %d with burst %d for an exit table", s.PerClientRate, s.PerClientBurst)
	}
	if len(s.Blocked) == 0 {
		return errors.New("netlink: an exit table needs the ranges it never forwards to")
	}
	if err := checkPrefixes(IPv4, s.Blocked); err != nil {
		return fmt.Errorf("netlink: %w", err)
	}
	if p := s.OwnPorts; p.To < p.From || p.To-p.From >= 1024 {
		return fmt.Errorf("netlink: invalid own ports %d-%d for an exit table", p.From, p.To)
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

// udpSource matches UDP packets with a source port in r.
func (x *exprList) udpSource(r PortRange) {
	x.meta(nftMetaL4Proto)
	x.cmp(nftCmpEq, []byte{17})
	x.payload(nftPayloadTransport, 0, 2)
	x.cmp(nftCmpGte, binary.BigEndian.AppendUint16(nil, r.From))
	x.cmp(nftCmpLte, binary.BigEndian.AppendUint16(nil, r.To))
}

// masqueradeTo is a masquerade that uses the ports in r.
func (x *exprList) masqueradeTo(r PortRange) {
	load := func(reg uint32, port uint16) {
		x.expr("immediate", func(e *encoder) {
			e.be32(nftaImmediateDreg, reg)
			d := e.nest(nftaImmediateData)
			e.attr(nftaDataValue, binary.BigEndian.AppendUint16(nil, port))
			e.end(d)
		})
	}
	load(nftReg1, r.From)
	load(nftReg2, r.To)
	x.expr("masq", func(e *encoder) {
		e.be32(nftaMasqFlags, nfNatProtoSpecified)
		e.be32(nftaMasqRegProtoMin, nftReg1)
		e.be32(nftaMasqRegProtoMax, nftReg2)
	})
}

// delRules removes every rule of the table; its chains and sets stay.
func (b *nftBuilder) delRules() {
	b.msg(nftMsgDelRule, 0, "flush table inet "+b.table, func(e *encoder) {
		e.str(nftaRuleTable, b.table)
	})
}

// delSet removes a set, which no rule may use any more.
func (b *nftBuilder) delSet(name string) {
	b.msg(nftMsgDelSet, 0, "delete set "+name, func(e *encoder) {
		e.str(nftaSetTable, b.table)
		e.str(nftaSetName, name)
	})
}

// exitTableRequests builds the table of an exit node (ApplyExitTable). With
// keep, a table of that name that is there already keeps newsrc4, where the
// clients' open connections are counted, and newrate4 with what they may open
// next: only a connection's first packet gets it in there, so with new sets all
// that is open would be forgotten, each time the table is made again.
// Everything else is made anew either way.
func exitTableRequests(name string, spec *ExitSpec, keep bool) []request {
	ifname := spec.Interface
	b := &nftBuilder{table: name}
	b.addTable()
	if keep {
		b.delRules()
		// (Added first, for the ones that are not there.)
		for _, s := range []string{setExitClients, setExitBlocked} {
			b.newSet(s, nftSetInterval, nftTypeIPAddr, 4)
			b.delSet(s)
		}
		b.newSet(setExitOthers, 0, nftTypeIfname, ifnamsiz)
		b.delSet(setExitOthers)
	} else {
		b.delTable()
		b.addTable()
	}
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
	var meter uint32
	if spec.PerClientLimit > 0 {
		meter = b.newSetSized(setMeter4, nftSetEval, nftTypeIPAddr, 4, meterSize)
	}
	var rate uint32
	if spec.PerClientRate > 0 {
		rate = b.newSetSized(setRate4, nftSetEval|nftSetTimeout, nftTypeIPAddr, 4, meterSize)
	}
	var others uint32
	if len(spec.Others) > 0 {
		others = b.ifnameSet(setExitOthers, spec.Others)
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
	if spec.PerClientLimit > 0 || spec.PerClientRate > 0 {
		b.rule(chainForward, "add rule: iifname "+ifname+" ct status confirmed ip saddr @"+setExitClients+" accept", func(x *exprList) {
			in(x)
			x.ctStatus(ctStatusConfirmed)
			x.nfproto(true)
			x.saddr(true)
			x.lookup(setExitClients, clients)
			x.verdict(nfAccept, "")
		})
	}
	if spec.PerClientLimit > 0 {
		b.rule(chainForward, fmt.Sprintf("add rule: iifname %s ct state new ip saddr @%s add saddr to %s ct count over %d counter drop", ifname, setExitClients, setMeter4, spec.PerClientLimit), func(x *exprList) {
			in(x)
			x.ctState(ctStateNew)
			x.nfproto(true)
			x.saddr(true)
			x.lookup(setExitClients, clients)
			x.countOver(setMeter4, meter, spec.PerClientLimit)
			drop(x)
		})
	}
	// (After the count: what that refuses takes nothing from the rate.)
	if spec.PerClientRate > 0 {
		b.rule(chainForward, fmt.Sprintf("add rule: iifname %s ct state new ip saddr @%s update saddr in %s limit rate over %d/second burst %d counter drop", ifname, setExitClients, setRate4, spec.PerClientRate, spec.PerClientBurst), func(x *exprList) {
			in(x)
			x.ctState(ctStateNew)
			x.nfproto(true)
			x.saddr(true)
			x.lookup(setExitClients, clients)
			x.rateOver(setRate4, rate, spec.PerClientRate, spec.PerClientBurst, rateMemory)
			drop(x)
		})
	}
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
	fromClient := func(x *exprList) {
		in(x)
		x.nfproto(true)
		x.saddr(true)
		x.lookup(setExitClients, clients)
	}
	for _, m := range spec.udpPorts() {
		b.rule("postrouting", fmt.Sprintf("add rule: iifname %s ip saddr @%s udp sport %d-%d masquerade to :%d-%d",
			ifname, setExitClients, m.from.From, m.from.To, m.to.From, m.to.To), func(x *exprList) {
			fromClient(x)
			x.udpSource(m.from)
			x.masqueradeTo(m.to)
		})
	}
	b.rule("postrouting", "add rule: iifname "+ifname+" ip saddr @"+setExitClients+" masquerade", func(x *exprList) {
		fromClient(x)
		x.expr("masq", nil)
	})
	return b.rs
}

// ApplyExitTable atomically replaces the inet table called name with the
// forwarding and NAT of an exit node (ExitSpec). It touches no other
// table. The clients' open connections stay counted (PerClientLimit), and so
// does what they opened lately (PerClientRate), unless the kernel doesn't take
// the table that way: then it is made from nothing.
// A count made under another limit keeps that one until the client has no
// connection left.
func (c *Client) ApplyExitTable(name string, spec ExitSpec) error {
	if err := validName("table", name); err != nil {
		return err
	}
	if err := spec.validate(); err != nil {
		return err
	}
	if c.nftBatch(exitTableRequests(name, &spec, true)) == nil {
		return nil
	}
	return c.nftBatch(exitTableRequests(name, &spec, false))
}
