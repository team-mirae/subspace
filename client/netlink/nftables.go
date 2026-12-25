// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"syscall"
	"time"
)

// nf_tables netlink API (linux/netfilter/nf_tables.h). Integer attribute
// payloads are big endian unless noted.
const (
	nftMsgNewTable   = 0
	nftMsgGetTable   = 1
	nftMsgDelTable   = 2
	nftMsgNewChain   = 3
	nftMsgNewRule    = 6
	nftMsgDelRule    = 8
	nftMsgNewSet     = 9
	nftMsgGetSet     = 10
	nftMsgDelSet     = 11
	nftMsgNewSetElem = 12
	nftMsgGetSetElem = 13
	nftMsgDelSetElem = 14

	nftaTableName = 1

	nftaChainTable  = 1
	nftaChainName   = 3
	nftaChainHook   = 4
	nftaChainPolicy = 5
	nftaChainType   = 7
	nftaHookHooknum = 1
	nftaHookPrio    = 2

	nftaRuleTable = 1
	nftaRuleChain = 2
	nftaRuleExprs = 4
	nftaListElem  = 1
	nftaExprName  = 1
	nftaExprData  = 2

	nftaSetTable    = 1
	nftaSetName     = 2
	nftaSetFlags    = 3
	nftaSetKeyType  = 4
	nftaSetKeyLen   = 5
	nftaSetDesc     = 9
	nftaSetID       = 10
	nftaSetUserdata = 13
	nftaSetDescSz   = 1

	nftSetAnonymous = 0x1
	nftSetConstant  = 0x2
	nftSetInterval  = 0x4
	nftSetTimeout   = 0x10
	nftSetEval      = 0x20 // nft's "flags dynamic"

	nftaSetElemListTable  = 1
	nftaSetElemListSet    = 2
	nftaSetElemListElems  = 3
	nftaSetElemListSetID  = 4
	nftaSetElemKey        = 1
	nftaSetElemFlags      = 3
	nftSetElemIntervalEnd = 1

	nftaDataValue    = 1
	nftaDataVerdict  = 2
	nftaVerdictCode  = 1
	nftaVerdictChain = 2

	nftaMetaDreg   = 1
	nftaMetaKey    = 2
	nftMetaMark    = 3
	nftMetaNFProto = 15
	nftMetaL4Proto = 16
	nftMetaIifname = 6
	nftMetaOifname = 7
	nftMetaTimeNS  = 30

	nftaCmpSreg = 1
	nftaCmpOp   = 2
	nftaCmpData = 3
	nftCmpEq    = 0
	nftCmpNeq   = 1
	nftCmpLte   = 3
	nftCmpGt    = 4
	nftCmpGte   = 5

	nftaPayloadDreg     = 1
	nftaPayloadBase     = 2
	nftaPayloadOffset   = 3
	nftaPayloadLen      = 4
	nftPayloadNetwork   = 1
	nftPayloadTransport = 2

	nftaCtDreg      = 1
	nftaCtKey       = 2
	nftaCtDirection = 3
	nftCtState      = 0
	nftCtMark       = 3
	nftCtSrcIP      = 19
	nftCtDstIP      = 20
	nftCtSrcIP6     = 21
	nftCtDstIP6     = 22
	ctDirOriginal   = 0

	nftaByteorderSreg = 1
	nftaByteorderDreg = 2
	nftaByteorderOp   = 3
	nftaByteorderLen  = 4
	nftaByteorderSize = 5
	nftByteorderHton  = 1

	nftaDynsetSetName = 1
	nftaDynsetSetID   = 2
	nftaDynsetOp      = 3
	nftaDynsetSregKey = 4
	nftaDynsetTimeout = 6
	nftaDynsetExpr    = 7
	nftDynsetOpAdd    = 0
	nftDynsetOpUpdate = 1

	nftaConnlimitCount = 1
	nftaConnlimitFlags = 2
	nftConnlimitFInv   = 1

	nftaLimitRate  = 1
	nftaLimitUnit  = 2
	nftaLimitBurst = 3
	nftaLimitType  = 4
	nftaLimitFlags = 5
	nftLimitPkts   = 0
	nftLimitFInv   = 1

	nftaBitwiseSreg = 1
	nftaBitwiseDreg = 2
	nftaBitwiseLen  = 3
	nftaBitwiseMask = 4
	nftaBitwiseXor  = 5

	nftaLookupSet   = 1
	nftaLookupSreg  = 2
	nftaLookupSetID = 4
	nftaLookupFlags = 5
	nftLookupFInv   = 1

	nftaImmediateDreg = 1
	nftaImmediateData = 2

	nftaMasqFlags       = 1
	nftaMasqRegProtoMin = 2
	nftaMasqRegProtoMax = 3
	nfNatProtoSpecified = 1 << 1 // NF_NAT_RANGE_PROTO_SPECIFIED

	nftRegVerdict = 0
	nftReg1       = 1
	nftReg2       = 2
	nftReg32_00   = 8 // the 4-byte registers; NFT_REG32_00 is where reg 1 starts

	nfDrop   = 0
	nfAccept = 1
	nftJump  = 0xfffffffd // NFT_JUMP (-3)

	nfInetPreRouting = 0
	nfInetLocalIn    = 1
	nfInetForward    = 2
	nfInetLocalOut   = 3

	// prioBeforeNAT is NF_IP_PRI_RAW_BEFORE_DEFRAG: a prerouting chain with
	// it sees a packet, or each fragment of one, as it arrived, before
	// connection tracking and any rule that rewrites its destination.
	prioBeforeNAT = -450

	ctStateInvalid     = 1
	ctStateEstablished = 2
	ctStateRelated     = 4
	ctStateNew         = 8

	// nft(8) data types, recorded in the set so nft can print elements.
	nftTypeIPAddr      = 7
	nftTypeIP6Addr     = 8
	nftTypeInetService = 13
	nftTypeTimeDate    = 43
	nftTypeBits        = 6 // a concatenation's type is its parts' types, 6 bits each

	ifnamsiz       = 16
	maxNameLen     = 64
	setElemsPerMsg = 512

	chainGuard   = "guard"
	chainInput   = "input"
	chainOutput  = "output"
	chainForward = "forward"
	chainMesh    = "mesh"
	chainAllow   = "allow"

	// The table's own sets (TableSpec.Peers, PerSourceLimit, HostBridges);
	// no Set in a TableSpec may have these names.
	setPeers4  = "peers4"
	setPeers6  = "peers6"
	setMeter4  = "newsrc4"
	setMeter6  = "newsrc6"
	setRate4   = "newrate4"
	setLease   = "lease"
	setBridges = "hostbridges"
	meterSize  = 65536
)

// Family selects the address family of a source set.
type Family uint8

const (
	IPv4 Family = 4
	IPv6 Family = 6
)

// IP protocol numbers for Allow.Proto.
const (
	ProtoICMP   uint8 = 1
	ProtoTCP    uint8 = 6
	ProtoUDP    uint8 = 17
	ProtoICMPv6 uint8 = 58
	ProtoSCTP   uint8 = 132
)

// PortRange is an inclusive destination port range; a single port has
// From == To.
type PortRange struct{ From, To uint16 }

// Set is a named set of source prefixes (an nftables interval set of type
// ipv4_addr or ipv6_addr). Overlapping and adjacent prefixes are merged.
type Set struct {
	Name     string
	Family   Family
	Prefixes []netip.Prefix
}

// Allow permits new connections. Every non-empty field must match.
type Allow struct {
	// Source names a Set in the same TableSpec; empty means any source.
	Source string
	// Proto is the layer 4 protocol (ProtoTCP, ...); 0 means any, in
	// which case Ports must be empty.
	Proto uint8
	// Ports restricts destination ports (TCP, UDP and SCTP only); empty
	// means every port.
	Ports []PortRange
	// ICMPTypes, for ProtoICMP and ProtoICMPv6 only, are the ICMP types
	// that may start a connection; empty means the echo request alone
	// (type 8, or 128 for ICMPv6), as in the userspace datapath's filter
	// (client/filter). ICMP errors about a connection pass as related to
	// it whatever this says. (Every type used to be accepted, so a source
	// allowed only to ping also had timestamp and other requests answered:
	// round-7.)
	ICMPTypes []uint8
}

// ICMP echo request types.
const (
	icmpEchoRequest   uint8 = 8
	icmpv6EchoRequest uint8 = 128
)

// icmpTypes is what an ICMP Allow admits as new, nil for other protocols.
func (a *Allow) icmpTypes() []uint8 {
	switch {
	case len(a.ICMPTypes) > 0:
		return a.ICMPTypes
	case a.Proto == ProtoICMP:
		return []uint8{icmpEchoRequest}
	case a.Proto == ProtoICMPv6:
		return []uint8{icmpv6EchoRequest}
	}
	return nil
}

// TableSpec is the complete destination-side policy for traffic that
// arrives on one interface (docs/spec.md §3c, §4). ApplyTable compiles it
// to an inet table with:
//
//	set peers4 { type ipv4_addr . ipv4_addr; elements = { P . P, ... } }    (per Peers address; peers6 likewise)
//	set newsrc4 { type ipv4_addr; size 65536; flags dynamic }    (with PerSourceLimit; newsrc6 likewise)
//	set hostbridges { type ifname; elements = { B, ... } }
//	chain guard {
//		type filter hook prerouting priority -450; policy accept;
//		ip daddr L iifname != IF iifname != "lo" iifname != @hostbridges counter drop    (per Local address)
//	}
//	chain input {
//		type filter hook input priority P; policy accept;
//		iifname IF jump mesh
//		iifname != IF iifname != "lo" ip daddr L counter drop    (per Local address)
//	}
//	chain output {
//		type filter hook output priority P; policy accept;
//		oifname IF meta time > E counter drop    (with Expires)
//		oifname IF ct mark & CutMark != 0 counter drop
//		oifname IF ct state new tcp flags & (fin | syn | rst | ack) != syn counter drop
//	}
//	chain forward {
//		type filter hook forward priority P; policy accept;
//		iifname IF meta time > E counter drop    (with Expires)
//		oifname IF meta time > E counter drop    (with Expires)
//		iifname IF ct mark & CutMark != 0 counter drop
//		oifname IF ct mark & CutMark != 0 counter drop
//		oifname IF ct state new tcp flags & (fin | syn | rst | ack) != syn counter drop
//		iifname IF ct state established accept
//		iifname IF ct state related ip saddr . ct original ip saddr @peers4 accept
//		iifname IF ct state related ip saddr . ct original ip daddr @peers4 accept    (ip6 likewise)
//		iifname IF counter drop
//	}
//	chain mesh {
//		meta time > E counter drop    (with Expires)
//		ct mark & CutMark != 0 counter drop
//		ct state established accept
//		ct state related ip daddr L ip saddr . ct original ip saddr @peers4 accept
//		ct state related ip daddr L ip saddr . ct original ip daddr @peers4 accept    (per Local address)
//		ct state related counter drop
//		ct state invalid drop
//		ct state new ct status ! confirmed add @newsrc4 { ip saddr ct count over N } counter drop    (with PerSourceLimit; ip6 likewise)
//		ip daddr L jump allow    (one rule per Local address; ip6 likewise)
//		counter drop
//	}
//	chain allow { <one rule per Allow, and per ICMP type in one> accept }
//
// A connection the policy stopped allowing is cut by marking its conntrack
// entry (Client.MarkConntrack with CutMark) rather than deleting it: the
// marked entry passes nothing in either direction and lives for as long as
// either side keeps sending. (If the policy allows the connection again, the
// mark comes off: Client.UnmarkConntrack.) Deleted, it would come back with
// the node's own next packet (a retransmission, a keepalive), as a connection
// this node opened, whose "replies" are then accepted. The forward chain
// drops marked entries too: the table lets a peer open nothing through the
// host, but one could while the table was gone (another program flushed the
// ruleset), and the established rule would pass that connection for as long
// as it lived.
//
// A connection opened while the kernel tracked none (conntrack rests while no
// table uses it) has no entry to mark. Conntrack makes one from the next packet
// it sees, in the name of whoever sent that. So a TCP packet that would start an
// entry on its way out through the interface has to be a SYN: the table doesn't
// take the host's part of a connection for one the host opened. (The other way
// in, a packet from a peer, is judged by the rules as a new connection.)
//
// An ICMP error passes as related to a connection only if it comes from
// the connection's far end, a peer (Peers), and, arriving at the node, is
// addressed to one of the node's own addresses. Conntrack itself checks
// only that an error is addressed to the quoted packet's source, so any
// peer could otherwise end the node's connections to other peers, or on
// other interfaces, with errors of its own making (round 8). The userspace
// filter has always required both. The far end is the connection's
// original source or destination, whichever is not this node: the sets
// pair each peer address with itself, so the lookup is an equality test.
//
// The node's own addresses are reachable only through the interface (and
// from the host itself): Linux answers for any local address on any
// interface, so without a drop a host on the same link as another
// interface could reach them with no policy applied. The drop is made
// twice. The guard chain comes before the host's own NAT: a container
// published on a Local address is reached by a rule that rewrites the
// destination in prerouting, after which the packet is forwarded and the
// input chain never sees it, nor the address it was sent to. The input
// chain then holds what the host's own bridges (HostBridges), which the
// guard chain lets through to published containers, send to the host
// itself, and what a rule rewrote to a Local address.
//
// New connections are accepted only to the node's own addresses (Local);
// nothing new is forwarded from the interface to elsewhere (there are no
// subnet routes), while replies to connections the host opened through it
// (e.g. from containers) still pass. Traffic on other interfaces is never
// affected (base chain policy is accept). Note that a drop in any other
// table still wins over an accept here.
// CutMark is the conntrack mark bit of a connection cut by a policy change.
const CutMark uint32 = 1 << 30

type TableSpec struct {
	Interface string // the subspace interface, e.g. "subspace0"
	Priority  int32  // base chain priority; 0 is nft's "filter"
	// Local are the node's own addresses on the interface; with none,
	// nothing new is accepted.
	Local []netip.Addr
	// Peers are the addresses of the peers on the interface: an ICMP
	// error is accepted as related to a connection only from the one of
	// them at its far end.
	Peers []netip.Addr
	Sets  []Set
	Allow []Allow
	// PerSourceLimit, if not 0, is how many connections one source
	// address may have open through the interface: a new one beyond that
	// is dropped, so one peer can't fill the kernel's conntrack table
	// (nf_conntrack_max), and with it every other connection the host has.
	//
	// It is a connection's first packet that is counted and held to the
	// limit. Until the connection is answered those that follow are "new" as
	// well, and a source at its limit would lose them; they go on to the rules
	// uncounted.
	PerSourceLimit int
	// HostBridges are the interfaces, besides Interface and lo, from which
	// a Local address may be sent to a container or virtual machine that
	// the host publishes on it: the bridges that have nothing but those on
	// them. A service of the host itself is not reachable from them.
	HostBridges []string
	// Expires, if not zero, is when the table stops passing anything
	// through the interface, in either direction, by the kernel's wall
	// clock: a lease its owner renews by applying the table again. Kernel
	// WireGuard peers and this table outlive the process that set them up;
	// the lease ends what they would go on carrying with no one left to
	// apply revocations and policy changes.
	Expires time.Time
	// GuardOnly leaves out everything but the drops of the Local addresses
	// on other interfaces (chains guard and input): for the userspace
	// datapath, whose own filter judges what arrives through the interface
	// but never sees what arrives beside it.
	GuardOnly bool
}

func validName(kind, s string) error {
	if s == "" || len(s) > maxNameLen {
		return fmt.Errorf("netlink: invalid %s name %q", kind, s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9'
		if !ok {
			return fmt.Errorf("netlink: invalid %s name %q (letters, digits, underscore)", kind, s)
		}
	}
	return nil
}

func (s *Set) keyLen() int {
	if s.Family == IPv6 {
		return 16
	}
	return 4
}

func validateSpec(name string, spec *TableSpec) error {
	if err := validName("table", name); err != nil {
		return err
	}
	if err := validIfname(spec.Interface); err != nil {
		return err
	}
	for _, l := range spec.Local {
		if !l.IsValid() || l.Is4In6() || l.Zone() != "" {
			return fmt.Errorf("netlink: invalid local address %v", l)
		}
	}
	for _, p := range spec.Peers {
		if !p.IsValid() || p.Is4In6() || p.Zone() != "" {
			return fmt.Errorf("netlink: invalid peer address %v", p)
		}
	}
	for _, n := range spec.HostBridges {
		if err := validIfname(n); err != nil {
			return err
		}
	}
	if spec.PerSourceLimit < 0 || spec.PerSourceLimit > 1<<30 {
		return fmt.Errorf("netlink: invalid per-source limit %d", spec.PerSourceLimit)
	}
	if !spec.Expires.IsZero() && spec.Expires.Before(time.Unix(0, 0)) {
		return fmt.Errorf("netlink: invalid expiry %v", spec.Expires)
	}
	sets := map[string]*Set{}
	for i := range spec.Sets {
		s := &spec.Sets[i]
		if err := validName("set", s.Name); err != nil {
			return err
		}
		if len(s.Name) >= 2 && s.Name[:2] == "__" || slices.Contains([]string{setPeers4, setPeers6, setMeter4, setMeter6, setLease, setBridges}, s.Name) {
			return fmt.Errorf("netlink: set name %q is reserved", s.Name)
		}
		if sets[s.Name] != nil {
			return fmt.Errorf("netlink: duplicate set %q", s.Name)
		}
		if s.Family != IPv4 && s.Family != IPv6 {
			return fmt.Errorf("netlink: set %q: family must be IPv4 or IPv6", s.Name)
		}
		if err := checkPrefixes(s.Family, s.Prefixes); err != nil {
			return fmt.Errorf("netlink: set %q: %w", s.Name, err)
		}
		sets[s.Name] = s
	}
	for i, a := range spec.Allow {
		if a.Source != "" && sets[a.Source] == nil {
			return fmt.Errorf("netlink: allow rule %d: unknown set %q", i, a.Source)
		}
		if len(a.Ports) > 0 && a.Proto != ProtoTCP && a.Proto != ProtoUDP && a.Proto != ProtoSCTP {
			return fmt.Errorf("netlink: allow rule %d: ports need protocol TCP, UDP or SCTP", i)
		}
		if len(a.ICMPTypes) > 0 && a.Proto != ProtoICMP && a.Proto != ProtoICMPv6 {
			return fmt.Errorf("netlink: allow rule %d: ICMP types need protocol ICMP or ICMPv6", i)
		}
		for _, p := range a.Ports {
			if p.From > p.To {
				return fmt.Errorf("netlink: allow rule %d: bad port range %d-%d", i, p.From, p.To)
			}
		}
	}
	return nil
}

func checkPrefixes(f Family, ps []netip.Prefix) error {
	for _, p := range ps {
		if _, err := validPrefix(p); err != nil {
			return err
		}
		if (f == IPv4) != p.Addr().Is4() {
			return fmt.Errorf("prefix %v does not match the set family", p)
		}
	}
	return nil
}

// interval is an inclusive range of big-endian keys of equal length.
type interval struct{ lo, hi []byte }

func prefixInterval(p netip.Prefix) interval {
	p = p.Masked()
	lo := p.Addr().AsSlice()
	hi := slices.Clone(lo)
	for i := p.Bits(); i < len(hi)*8; i++ {
		hi[i/8] |= 0x80 >> (i % 8)
	}
	return interval{lo, hi}
}

func portInterval(r PortRange) interval {
	return interval{
		binary.BigEndian.AppendUint16(nil, r.From),
		binary.BigEndian.AppendUint16(nil, r.To),
	}
}

// inc returns b+1 and whether it overflowed.
func inc(b []byte) ([]byte, bool) {
	out := slices.Clone(b)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			return out, false
		}
	}
	return out, true
}

// mergeIntervals sorts and merges overlapping and adjacent intervals.
func mergeIntervals(iv []interval) []interval {
	iv = slices.Clone(iv)
	slices.SortFunc(iv, func(a, b interval) int { return bytes.Compare(a.lo, b.lo) })
	var out []interval
	for _, x := range iv {
		if n := len(out); n > 0 {
			last := &out[n-1]
			next, ovf := inc(last.hi)
			if ovf || bytes.Compare(x.lo, next) <= 0 {
				if bytes.Compare(x.hi, last.hi) > 0 {
					last.hi = x.hi
				}
				continue
			}
		}
		out = append(out, interval{x.lo, x.hi})
	}
	return out
}

// setElem is one element of an interval set as the kernel stores it: the
// start of a range, or the first key after it (flagged INTERVAL_END).
type setElem struct {
	key []byte
	end bool
}

// intervalElems encodes merged intervals as start/end elements. A range
// that reaches the top of the key space has no end element, as in nft(8).
func intervalElems(iv []interval) []setElem {
	var out []setElem
	for _, x := range iv {
		out = append(out, setElem{key: x.lo})
		if next, ovf := inc(x.hi); !ovf {
			out = append(out, setElem{key: next, end: true})
		}
	}
	return out
}

// nftBuilder accumulates the messages of one batch.
type nftBuilder struct {
	table string
	rs    []request
	setID uint32
}

func (b *nftBuilder) msg(typ uint16, flags uint16, op string, fill func(e *encoder)) {
	e := encoder{b: nfgenHeader(nfprotoInet, 0)}
	fill(&e)
	b.rs = append(b.rs, request{typ: nfnlSubsysNFTables<<8 | typ, flags: flags, data: e.b, op: op})
}

func (b *nftBuilder) addTable() {
	b.msg(nftMsgNewTable, flagCreate, "add table inet "+b.table, func(e *encoder) {
		e.str(nftaTableName, b.table)
	})
}

func (b *nftBuilder) delTable() {
	b.msg(nftMsgDelTable, 0, "delete table inet "+b.table, func(e *encoder) {
		e.str(nftaTableName, b.table)
	})
}

func (b *nftBuilder) baseChain(name string, hook uint32, prio int32) {
	b.msg(nftMsgNewChain, flagCreate, "add chain "+name, func(e *encoder) {
		e.str(nftaChainTable, b.table)
		e.str(nftaChainName, name)
		h := e.nest(nftaChainHook)
		e.be32(nftaHookHooknum, hook)
		e.be32(nftaHookPrio, uint32(prio))
		e.end(h)
		e.be32(nftaChainPolicy, nfAccept)
		e.str(nftaChainType, "filter")
	})
}

func (b *nftBuilder) regularChain(name string) {
	b.msg(nftMsgNewChain, flagCreate, "add chain "+name, func(e *encoder) {
		e.str(nftaChainTable, b.table)
		e.str(nftaChainName, name)
	})
}

// newSet creates a set and returns its batch-local id.
func (b *nftBuilder) newSet(name string, flags, keyType uint32, keyLen int) uint32 {
	return b.newSetSized(name, flags, keyType, keyLen, 0)
}

// newSetSized is newSet with a maximum number of elements (0: none).
func (b *nftBuilder) newSetSized(name string, flags, keyType uint32, keyLen int, size uint32) uint32 {
	b.setID++
	id := b.setID
	b.msg(nftMsgNewSet, flagCreate, "add set "+name, func(e *encoder) {
		e.str(nftaSetTable, b.table)
		e.str(nftaSetName, name)
		e.be32(nftaSetFlags, flags)
		e.be32(nftaSetKeyType, keyType)
		e.be32(nftaSetKeyLen, uint32(keyLen))
		if size > 0 {
			d := e.nest(nftaSetDesc)
			e.be32(nftaSetDescSz, size)
			e.end(d)
		}
		e.be32(nftaSetID, id)
		if keyType == nftTypeIfname {
			// The kernel keeps this for nft(8) and doesn't read it: a record
			// (type, length, value) that says the keys are in the host's byte
			// order. Without it nft lists every interface name as "".
			const keyByteOrder, hostEndian = 0, 1
			e.attr(nftaSetUserdata, ne.AppendUint32([]byte{keyByteOrder, 4}, hostEndian))
		}
	})
	return id
}

// setElems adds (or deletes) elements, split into messages so each
// element list stays well below the 64 KiB attribute limit.
func (b *nftBuilder) setElems(typ uint16, set string, id uint32, elems []setElem) {
	op := "add elements to set " + set
	flags := uint16(flagCreate)
	if typ == nftMsgDelSetElem {
		op, flags = "delete elements from set "+set, 0
	}
	for len(elems) > 0 {
		chunk := elems[:min(len(elems), setElemsPerMsg)]
		elems = elems[len(chunk):]
		b.msg(typ, flags, op, func(e *encoder) {
			e.str(nftaSetElemListTable, b.table)
			e.str(nftaSetElemListSet, set)
			if id != 0 {
				e.be32(nftaSetElemListSetID, id)
			}
			l := e.nest(nftaSetElemListElems)
			for _, el := range chunk {
				n := e.nest(nftaListElem)
				k := e.nest(nftaSetElemKey)
				e.attr(nftaDataValue, el.key)
				e.end(k)
				if el.end {
					e.be32(nftaSetElemFlags, nftSetElemIntervalEnd)
				}
				e.end(n)
			}
			e.end(l)
		})
	}
}

func (b *nftBuilder) rule(chain, op string, exprs func(x *exprList)) {
	b.msg(nftMsgNewRule, flagCreate|0x800 /* NLM_F_APPEND */, op, func(e *encoder) {
		e.str(nftaRuleTable, b.table)
		e.str(nftaRuleChain, chain)
		l := e.nest(nftaRuleExprs)
		exprs(&exprList{e})
		e.end(l)
	})
}

// exprList writes rule expressions (NFTA_LIST_ELEM entries).
type exprList struct{ e *encoder }

func (x *exprList) expr(name string, data func(e *encoder)) {
	e := x.e
	l := e.nest(nftaListElem)
	e.str(nftaExprName, name)
	if data != nil {
		d := e.nest(nftaExprData)
		data(e)
		e.end(d)
	}
	e.end(l)
}

func (x *exprList) meta(key uint32) {
	x.expr("meta", func(e *encoder) {
		e.be32(nftaMetaDreg, nftReg1)
		e.be32(nftaMetaKey, key)
	})
}

func (x *exprList) cmp(op uint32, data []byte) {
	x.expr("cmp", func(e *encoder) {
		e.be32(nftaCmpSreg, nftReg1)
		e.be32(nftaCmpOp, op)
		d := e.nest(nftaCmpData)
		e.attr(nftaDataValue, data)
		e.end(d)
	})
}

func (x *exprList) payload(base, offset, length uint32) {
	x.expr("payload", func(e *encoder) {
		e.be32(nftaPayloadDreg, nftReg1)
		e.be32(nftaPayloadBase, base)
		e.be32(nftaPayloadOffset, offset)
		e.be32(nftaPayloadLen, length)
	})
}

// ctState matches when any of the given conntrack state bits is set.
func (x *exprList) ctState(bits uint32) {
	x.expr("ct", func(e *encoder) {
		e.be32(nftaCtDreg, nftReg1)
		e.be32(nftaCtKey, nftCtState)
	})
	x.expr("bitwise", func(e *encoder) {
		e.be32(nftaBitwiseSreg, nftReg1)
		e.be32(nftaBitwiseDreg, nftReg1)
		e.be32(nftaBitwiseLen, 4)
		m := e.nest(nftaBitwiseMask)
		e.attr(nftaDataValue, ne.AppendUint32(nil, bits)) // ct state is host order
		e.end(m)
		z := e.nest(nftaBitwiseXor)
		e.attr(nftaDataValue, make([]byte, 4))
		e.end(z)
	})
	x.cmp(nftCmpNeq, make([]byte, 4))
}

// ctMark matches when any of the given conntrack mark bits is set.
func (x *exprList) ctMark(bits uint32) {
	x.expr("ct", func(e *encoder) {
		e.be32(nftaCtDreg, nftReg1)
		e.be32(nftaCtKey, nftCtMark)
	})
	x.expr("bitwise", func(e *encoder) {
		e.be32(nftaBitwiseSreg, nftReg1)
		e.be32(nftaBitwiseDreg, nftReg1)
		e.be32(nftaBitwiseLen, 4)
		m := e.nest(nftaBitwiseMask)
		e.attr(nftaDataValue, ne.AppendUint32(nil, bits)) // ct mark is host order
		e.end(m)
		z := e.nest(nftaBitwiseXor)
		e.attr(nftaDataValue, make([]byte, 4))
		e.end(z)
	})
	x.cmp(nftCmpNeq, make([]byte, 4))
}

// tcpNotSYN matches a TCP packet whose flags are not those of a connection's
// first packet (nft's "tcp flags & (fin | syn | rst | ack) != syn").
func (x *exprList) tcpNotSYN() {
	const syn, finSynRstAck = 0x02, 0x17
	x.meta(nftMetaL4Proto)
	x.cmp(nftCmpEq, []byte{ProtoTCP})
	x.payload(nftPayloadTransport, 13, 1)
	x.expr("bitwise", func(e *encoder) {
		e.be32(nftaBitwiseSreg, nftReg1)
		e.be32(nftaBitwiseDreg, nftReg1)
		e.be32(nftaBitwiseLen, 1)
		m := e.nest(nftaBitwiseMask)
		e.attr(nftaDataValue, []byte{finSynRstAck})
		e.end(m)
		z := e.nest(nftaBitwiseXor)
		e.attr(nftaDataValue, make([]byte, 1))
		e.end(z)
	})
	x.cmp(nftCmpNeq, []byte{syn})
}

// metaMark matches when any of the given packet mark bits (the socket's
// SO_MARK, for a packet this host sends) is set.
func (x *exprList) metaMark(bits uint32) {
	x.meta(nftMetaMark)
	x.expr("bitwise", func(e *encoder) {
		e.be32(nftaBitwiseSreg, nftReg1)
		e.be32(nftaBitwiseDreg, nftReg1)
		e.be32(nftaBitwiseLen, 4)
		m := e.nest(nftaBitwiseMask)
		e.attr(nftaDataValue, ne.AppendUint32(nil, bits)) // meta mark is host order
		e.end(m)
		z := e.nest(nftaBitwiseXor)
		e.attr(nftaDataValue, make([]byte, 4))
		e.end(z)
	})
	x.cmp(nftCmpNeq, make([]byte, 4))
}

func (x *exprList) lookup(set string, id uint32) {
	x.expr("lookup", func(e *encoder) {
		e.str(nftaLookupSet, set)
		e.be32(nftaLookupSreg, nftReg1)
		e.be32(nftaLookupSetID, id)
	})
}

// lookupNot matches when reg 1 is not in the set.
func (x *exprList) lookupNot(set string, id uint32) {
	x.expr("lookup", func(e *encoder) {
		e.str(nftaLookupSet, set)
		e.be32(nftaLookupSreg, nftReg1)
		e.be32(nftaLookupSetID, id)
		e.be32(nftaLookupFlags, nftLookupFInv)
	})
}

func (x *exprList) verdict(code uint32, chain string) {
	x.expr("immediate", func(e *encoder) {
		e.be32(nftaImmediateDreg, nftRegVerdict)
		d := e.nest(nftaImmediateData)
		v := e.nest(nftaDataVerdict)
		e.be32(nftaVerdictCode, code)
		if chain != "" {
			e.str(nftaVerdictChain, chain)
		}
		e.end(v)
		e.end(d)
	})
}

func (x *exprList) counter() { x.expr("counter", nil) }

// nfproto matches the packet's family (IPv4 for an IPv4 address).
func (x *exprList) nfproto(v4 bool) {
	x.meta(nftMetaNFProto)
	if v4 {
		x.cmp(nftCmpEq, []byte{nfprotoIPv4})
	} else {
		x.cmp(nftCmpEq, []byte{nfprotoIPv6})
	}
}

// saddr and daddr load the network header's source or destination
// address into reg 1 (after nfproto).
func (x *exprList) saddr(v4 bool) {
	if v4 {
		x.payload(nftPayloadNetwork, 12, 4)
	} else {
		x.payload(nftPayloadNetwork, 8, 16)
	}
}

func (x *exprList) daddr(v4 bool) {
	if v4 {
		x.payload(nftPayloadNetwork, 16, 4)
	} else {
		x.payload(nftPayloadNetwork, 24, 16)
	}
}

// fromFarEnd matches an ICMP error whose source is a peer at the far end
// of the connection it is related to: the source address, concatenated
// with the connection's original source (orig false: destination), is in
// the family's peers set, whose elements pair each peer address with
// itself. The source goes to reg 1, the conntrack address to the 4-byte
// registers right after it, as nft does for "ip saddr . ct original ip
// daddr @set".
func (x *exprList) fromFarEnd(v4, origSrc bool, set string, id uint32) {
	x.saddr(v4)
	key, n := uint32(nftCtDstIP), uint32(4)
	switch {
	case v4 && origSrc:
		key = nftCtSrcIP
	case !v4 && origSrc:
		key, n = nftCtSrcIP6, 16
	case !v4:
		key, n = nftCtDstIP6, 16
	}
	x.expr("ct", func(e *encoder) {
		e.be32(nftaCtDreg, nftReg32_00+n/4)
		e.be32(nftaCtKey, key)
		e.u8(nftaCtDirection, ctDirOriginal)
	})
	x.lookup(set, id)
}

// ctUnconfirmed matches a connection's first packet: conntrack confirms the
// entry once that has passed the host (nft's "ct status ! confirmed").
func (x *exprList) ctUnconfirmed() {
	x.expr("ct", func(e *encoder) {
		e.be32(nftaCtDreg, nftReg1)
		e.be32(nftaCtKey, nftCtStatus)
	})
	x.expr("bitwise", func(e *encoder) {
		e.be32(nftaBitwiseSreg, nftReg1)
		e.be32(nftaBitwiseDreg, nftReg1)
		e.be32(nftaBitwiseLen, 4)
		m := e.nest(nftaBitwiseMask)
		e.attr(nftaDataValue, ne.AppendUint32(nil, ctStatusConfirmed)) // host order
		e.end(m)
		z := e.nest(nftaBitwiseXor)
		e.attr(nftaDataValue, make([]byte, 4))
		e.end(z)
	})
	x.cmp(nftCmpEq, make([]byte, 4))
}

// expired matches once the wall clock (meta time, nanoseconds since the
// epoch, in host order, turned big endian) is outside the lease set's one
// interval, from the epoch to the lease's end (nft's "meta time !=
// @lease"). The end is in a set, not the rule, so renewing the lease
// (Client.RenewLease) changes one element and leaves the rest of the table
// as it is: replacing the table would start every connection count over.
func (x *exprList) expired(id uint32) {
	x.meta(nftMetaTimeNS)
	x.expr("byteorder", func(e *encoder) {
		e.be32(nftaByteorderSreg, nftReg1)
		e.be32(nftaByteorderDreg, nftReg1)
		e.be32(nftaByteorderOp, nftByteorderHton)
		e.be32(nftaByteorderLen, 8)
		e.be32(nftaByteorderSize, 8)
	})
	x.lookupNot(setLease, id)
}

// leaseElems are the lease set's elements for a lease that ends at t: the
// interval from the epoch to t.
func leaseElems(t time.Time) []setElem {
	end := uint64(max(t.UnixNano(), 0))
	return intervalElems([]interval{{lo: make([]byte, 8), hi: binary.BigEndian.AppendUint64(nil, end)}})
}

// countOver adds the address in reg 1 to a dynamic set with a conntrack
// count, and matches when that address has more than n connections
// (nft's "add @set { ip saddr ct count over n }").
func (x *exprList) countOver(set string, id uint32, n int) {
	x.expr("dynset", func(e *encoder) {
		e.str(nftaDynsetSetName, set)
		e.be32(nftaDynsetSetID, id)
		e.be32(nftaDynsetOp, nftDynsetOpAdd)
		e.be32(nftaDynsetSregKey, nftReg1)
		d := e.nest(nftaDynsetExpr)
		e.str(nftaExprName, "connlimit")
		c := e.nest(nftaExprData)
		e.be32(nftaConnlimitCount, uint32(n))
		e.be32(nftaConnlimitFlags, nftConnlimitFInv)
		e.end(c)
		e.end(d)
	})
}

// rateOver adds the address in reg 1 to a dynamic set with a token bucket of
// its own, and matches when that is empty: at the packets beyond burst that
// come at more than perSecond (nft's "update @set { ip saddr timeout T limit
// rate over R/second burst B packets }"). An address that sent nothing for
// timeout is forgotten.
func (x *exprList) rateOver(set string, id uint32, perSecond, burst int, timeout time.Duration) {
	x.expr("dynset", func(e *encoder) {
		e.str(nftaDynsetSetName, set)
		e.be32(nftaDynsetSetID, id)
		e.be32(nftaDynsetOp, nftDynsetOpUpdate)
		e.be32(nftaDynsetSregKey, nftReg1)
		e.be64(nftaDynsetTimeout, uint64(timeout.Milliseconds()))
		d := e.nest(nftaDynsetExpr)
		e.str(nftaExprName, "limit")
		l := e.nest(nftaExprData)
		e.be64(nftaLimitRate, uint64(perSecond))
		e.be64(nftaLimitUnit, 1) // seconds
		e.be32(nftaLimitBurst, uint32(burst))
		e.be32(nftaLimitType, nftLimitPkts)
		e.be32(nftaLimitFlags, nftLimitFInv)
		e.end(l)
		e.end(d)
	})
}

func ifnameBytes(name string) []byte {
	b := make([]byte, ifnamsiz)
	copy(b, name)
	return b
}

// applyTableRequests compiles spec into one batch, so the kernel replaces the
// table atomically: create-if-missing, delete, recreate. With the names of the
// sets that a table of that name has (old), newsrc4 and newsrc6 of it stay,
// where the sources' open connections are counted: only a connection's first
// packet gets it in there, so with new sets all that is open would be
// forgotten, each time the table is made again. Everything else is made anew
// either way.
func applyTableRequests(name string, spec *TableSpec, old []string) []request {
	b := &nftBuilder{table: name}
	b.addTable()
	if len(old) > 0 {
		b.delRules()
		for _, s := range old {
			if s != setMeter4 && s != setMeter6 {
				b.delSet(s)
			}
		}
	} else {
		b.delTable()
		b.addTable()
	}
	bridges := b.ifnameSet(setBridges, spec.HostBridges)
	b.baseChain(chainGuard, nfInetPreRouting, prioBeforeNAT)
	b.baseChain(chainInput, nfInetLocalIn, spec.Priority)
	if spec.GuardOnly {
		b.guardRules(spec, bridges)
		return b.rs
	}

	type setInfo struct {
		id     uint32
		family Family
	}
	sets := map[string]setInfo{}
	for i := range spec.Sets {
		s := &spec.Sets[i]
		keyType := uint32(nftTypeIPAddr)
		if s.Family == IPv6 {
			keyType = nftTypeIP6Addr
		}
		id := b.newSet(s.Name, nftSetInterval, keyType, s.keyLen())
		sets[s.Name] = setInfo{id, s.Family}
		var iv []interval
		for _, p := range s.Prefixes {
			iv = append(iv, prefixInterval(p))
		}
		b.setElems(nftMsgNewSetElem, s.Name, id, intervalElems(mergeIntervals(iv)))
	}

	// The peers' addresses, each paired with itself (see fromFarEnd), and
	// the per-source connection counts.
	peerSet := map[bool]uint32{}
	meterSet := map[bool]uint32{}
	for _, v4 := range []bool{true, false} {
		name, keyType, n := setPeers4, uint32(nftTypeIPAddr), 4
		if !v4 {
			name, keyType, n = setPeers6, nftTypeIP6Addr, 16
		}
		peerSet[v4] = b.newSet(name, 0, keyType<<nftTypeBits|keyType, 2*n)
		var elems []setElem
		seen := map[netip.Addr]bool{}
		for _, p := range spec.Peers {
			if p.Is4() == v4 && !seen[p] {
				seen[p] = true
				elems = append(elems, setElem{key: append(p.AsSlice(), p.AsSlice()...)})
			}
		}
		b.setElems(nftMsgNewSetElem, name, peerSet[v4], elems)
		if spec.PerSourceLimit > 0 {
			name := setMeter4
			if !v4 {
				name = setMeter6
			}
			meterSet[v4] = b.newSetSized(name, nftSetEval, keyType, n, meterSize)
		}
	}
	var leaseSet uint32
	if !spec.Expires.IsZero() {
		leaseSet = b.newSet(setLease, nftSetInterval, nftTypeTimeDate, 8)
		b.setElems(nftMsgNewSetElem, setLease, leaseSet, leaseElems(spec.Expires))
	}

	b.regularChain(chainMesh)
	b.regularChain(chainAllow)
	b.baseChain(chainOutput, nfInetLocalOut, spec.Priority)
	b.baseChain(chainForward, nfInetForward, spec.Priority)

	if !spec.Expires.IsZero() {
		b.rule(chainMesh, "add rule: meta time past lease counter drop", func(x *exprList) {
			x.expired(leaseSet)
			x.counter()
			x.verdict(nfDrop, "")
		})
	}
	b.rule(chainMesh, "add rule: ct mark cut counter drop", func(x *exprList) {
		x.ctMark(CutMark)
		x.counter()
		x.verdict(nfDrop, "")
	})
	b.rule(chainMesh, "add rule: ct state established accept", func(x *exprList) {
		x.ctState(ctStateEstablished)
		x.verdict(nfAccept, "")
	})
	// ICMP errors: to a Local address, from the connection's far end.
	for _, l := range spec.Local {
		for _, origSrc := range []bool{true, false} {
			end := "daddr"
			if origSrc {
				end = "saddr"
			}
			b.rule(chainMesh, "add rule: ct state related daddr "+l.String()+" saddr . ct original "+end+" in peers accept", func(x *exprList) {
				x.ctState(ctStateRelated)
				x.nfproto(l.Is4())
				x.daddr(l.Is4())
				x.cmp(nftCmpEq, l.AsSlice())
				x.fromFarEnd(l.Is4(), origSrc, map[bool]string{true: setPeers4, false: setPeers6}[l.Is4()], peerSet[l.Is4()])
				x.verdict(nfAccept, "")
			})
		}
	}
	b.rule(chainMesh, "add rule: ct state related counter drop", func(x *exprList) {
		x.ctState(ctStateRelated)
		x.counter()
		x.verdict(nfDrop, "")
	})
	b.rule(chainMesh, "add rule: ct state invalid drop", func(x *exprList) {
		x.ctState(ctStateInvalid)
		x.verdict(nfDrop, "")
	})
	if spec.PerSourceLimit > 0 {
		for _, v4 := range []bool{true, false} {
			name := setMeter4
			if !v4 {
				name = setMeter6
			}
			b.rule(chainMesh, "add rule: ct state new not confirmed add saddr to "+name+" ct count over "+strconv.Itoa(spec.PerSourceLimit)+" counter drop", func(x *exprList) {
				x.ctState(ctStateNew)
				x.ctUnconfirmed()
				x.nfproto(v4)
				x.saddr(v4)
				x.countOver(name, meterSet[v4], spec.PerSourceLimit)
				x.counter()
				x.verdict(nfDrop, "")
			})
		}
	}
	for _, l := range spec.Local {
		b.rule(chainMesh, "add rule: daddr "+l.String()+" jump "+chainAllow, func(x *exprList) {
			x.nfproto(l.Is4())
			x.daddr(l.Is4())
			x.cmp(nftCmpEq, l.AsSlice())
			x.verdict(nftJump, chainAllow)
		})
	}
	b.rule(chainMesh, "add rule: counter drop", func(x *exprList) {
		x.counter()
		x.verdict(nfDrop, "")
	})
	for i, a := range spec.Allow {
		// Ports: one port is a plain comparison, anything else an
		// anonymous interval set (nft's "dport { 22, 80-90 }"); the full
		// range needs no match at all.
		var portSet uint32
		var onePort []byte
		if len(a.Ports) > 0 {
			var iv []interval
			for _, p := range a.Ports {
				iv = append(iv, portInterval(p))
			}
			iv = mergeIntervals(iv)
			switch {
			case len(iv) == 1 && bytes.Equal(iv[0].lo, iv[0].hi):
				onePort = iv[0].lo
			case len(iv) == 1 && bytes.Equal(iv[0].lo, []byte{0, 0}) && bytes.Equal(iv[0].hi, []byte{0xff, 0xff}):
			default:
				portSet = b.newSet("__set%d", nftSetAnonymous|nftSetConstant|nftSetInterval, nftTypeInetService, 2)
				b.setElems(nftMsgNewSetElem, "__set%d", portSet, intervalElems(iv))
			}
		}
		// ICMP: one rule per type that may start a connection (-1: the
		// rule is not about ICMP types).
		types := []int{-1}
		if ts := a.icmpTypes(); ts != nil {
			types = types[:0]
			for _, t := range ts {
				if !slices.Contains(types, int(t)) {
					types = append(types, int(t))
				}
			}
		}
		for _, typ := range types {
			op := "add rule: allow " + strconv.Itoa(i)
			if typ >= 0 {
				op += " icmp type " + strconv.Itoa(typ)
			}
			b.rule(chainAllow, op, func(x *exprList) {
				if a.Source != "" {
					si := sets[a.Source]
					if si.family == IPv4 {
						x.meta(nftMetaNFProto)
						x.cmp(nftCmpEq, []byte{nfprotoIPv4})
						x.payload(nftPayloadNetwork, 12, 4)
					} else {
						x.meta(nftMetaNFProto)
						x.cmp(nftCmpEq, []byte{nfprotoIPv6})
						x.payload(nftPayloadNetwork, 8, 16)
					}
					x.lookup(a.Source, si.id)
				}
				if a.Proto != 0 {
					x.meta(nftMetaL4Proto)
					x.cmp(nftCmpEq, []byte{a.Proto})
				}
				if typ >= 0 { // the ICMP type is the transport header's first byte
					x.payload(nftPayloadTransport, 0, 1)
					x.cmp(nftCmpEq, []byte{byte(typ)})
				}
				if portSet != 0 || onePort != nil {
					x.payload(nftPayloadTransport, 2, 2)
				}
				if portSet != 0 {
					x.lookup("__set%d", portSet)
				} else if onePort != nil {
					x.cmp(nftCmpEq, onePort)
				}
				x.verdict(nfAccept, "")
			})
		}
	}
	b.rule(chainInput, "add rule: iifname "+spec.Interface+" jump "+chainMesh, func(x *exprList) {
		x.meta(nftMetaIifname)
		x.cmp(nftCmpEq, ifnameBytes(spec.Interface))
		x.verdict(nftJump, chainMesh)
	})
	b.guardRules(spec, bridges)
	if !spec.Expires.IsZero() {
		b.rule(chainOutput, "add rule: oifname "+spec.Interface+" meta time past lease counter drop", func(x *exprList) {
			x.meta(nftMetaOifname)
			x.cmp(nftCmpEq, ifnameBytes(spec.Interface))
			x.expired(leaseSet)
			x.counter()
			x.verdict(nfDrop, "")
		})
	}
	b.rule(chainOutput, "add rule: oifname "+spec.Interface+" ct mark cut counter drop", func(x *exprList) {
		x.meta(nftMetaOifname)
		x.cmp(nftCmpEq, ifnameBytes(spec.Interface))
		x.ctMark(CutMark)
		x.counter()
		x.verdict(nfDrop, "")
	})
	b.midStreamOut(chainOutput, spec.Interface)
	if !spec.Expires.IsZero() {
		for _, key := range []uint32{nftMetaIifname, nftMetaOifname} {
			dir := "iifname "
			if key == nftMetaOifname {
				dir = "oifname "
			}
			b.rule(chainForward, "add rule: "+dir+spec.Interface+" meta time past lease counter drop", func(x *exprList) {
				x.meta(key)
				x.cmp(nftCmpEq, ifnameBytes(spec.Interface))
				x.expired(leaseSet)
				x.counter()
				x.verdict(nfDrop, "")
			})
		}
	}
	for _, key := range []uint32{nftMetaIifname, nftMetaOifname} {
		dir := "iifname "
		if key == nftMetaOifname {
			dir = "oifname "
		}
		b.rule(chainForward, "add rule: "+dir+spec.Interface+" ct mark cut counter drop", func(x *exprList) {
			x.meta(key)
			x.cmp(nftCmpEq, ifnameBytes(spec.Interface))
			x.ctMark(CutMark)
			x.counter()
			x.verdict(nfDrop, "")
		})
	}
	b.midStreamOut(chainForward, spec.Interface)
	b.rule(chainForward, "add rule: iifname "+spec.Interface+" ct state established accept", func(x *exprList) {
		x.meta(nftMetaIifname)
		x.cmp(nftCmpEq, ifnameBytes(spec.Interface))
		x.ctState(ctStateEstablished)
		x.verdict(nfAccept, "")
	})
	// ICMP errors about forwarded connections (a container's, through the
	// host's address): from the connection's far end only.
	for _, v4 := range []bool{true, false} {
		for _, origSrc := range []bool{true, false} {
			fam, end := "ip", "daddr"
			if !v4 {
				fam = "ip6"
			}
			if origSrc {
				end = "saddr"
			}
			b.rule(chainForward, "add rule: iifname "+spec.Interface+" ct state related "+fam+" saddr . ct original "+end+" in peers accept", func(x *exprList) {
				x.meta(nftMetaIifname)
				x.cmp(nftCmpEq, ifnameBytes(spec.Interface))
				x.ctState(ctStateRelated)
				x.nfproto(v4)
				x.fromFarEnd(v4, origSrc, map[bool]string{true: setPeers4, false: setPeers6}[v4], peerSet[v4])
				x.verdict(nfAccept, "")
			})
		}
	}
	b.rule(chainForward, "add rule: iifname "+spec.Interface+" counter drop", func(x *exprList) {
		x.meta(nftMetaIifname)
		x.cmp(nftCmpEq, ifnameBytes(spec.Interface))
		x.counter()
		x.verdict(nfDrop, "")
	})
	return b.rs
}

// midStreamOut adds the drop of a TCP packet that leaves by iface and would
// start a conntrack entry without being a SYN (see TableSpec).
func (b *nftBuilder) midStreamOut(chain, iface string) {
	b.rule(chain, "add rule: oifname "+iface+" ct state new tcp not syn counter drop", func(x *exprList) {
		x.meta(nftMetaOifname)
		x.cmp(nftCmpEq, ifnameBytes(iface))
		x.ctState(ctStateNew)
		x.tcpNotSYN()
		x.counter()
		x.verdict(nfDrop, "")
	})
}

// ifnameSet adds a set of interface names and returns its id.
func (b *nftBuilder) ifnameSet(name string, ifnames []string) uint32 {
	id := b.newSet(name, 0, nftTypeIfname, ifnamsiz)
	var elems []setElem
	for _, n := range slices.Compact(slices.Sorted(slices.Values(ifnames))) {
		elems = append(elems, setElem{key: ifnameBytes(n)})
	}
	b.setElems(nftMsgNewSetElem, name, id, elems)
	return id
}

// guardRules adds the drop of each Local address arriving on any interface
// but spec.Interface and lo: to the guard chain, which passes the host's
// own bridges (the set bridges), and to the input chain.
func (b *nftBuilder) guardRules(spec *TableSpec, bridges uint32) {
	for _, l := range spec.Local {
		b.rule(chainGuard, "add rule: daddr "+l.String()+" not from "+spec.Interface+", lo or the host's bridges: drop", func(x *exprList) {
			// The address first: nearly every packet the host receives is
			// for another one, and is done with after this comparison.
			x.nfproto(l.Is4())
			x.daddr(l.Is4())
			x.cmp(nftCmpEq, l.AsSlice())
			x.meta(nftMetaIifname)
			x.cmp(nftCmpNeq, ifnameBytes(spec.Interface))
			x.meta(nftMetaIifname)
			x.cmp(nftCmpNeq, ifnameBytes("lo"))
			x.meta(nftMetaIifname)
			x.lookupNot(setBridges, bridges)
			x.counter()
			x.verdict(nfDrop, "")
		})
		b.rule(chainInput, "add rule: daddr "+l.String()+" not from "+spec.Interface+" or lo: drop", func(x *exprList) {
			x.meta(nftMetaIifname)
			x.cmp(nftCmpNeq, ifnameBytes(spec.Interface))
			x.meta(nftMetaIifname)
			x.cmp(nftCmpNeq, ifnameBytes("lo"))
			x.meta(nftMetaNFProto)
			if l.Is4() {
				x.cmp(nftCmpEq, []byte{nfprotoIPv4})
				x.payload(nftPayloadNetwork, 16, 4)
			} else {
				x.cmp(nftCmpEq, []byte{nfprotoIPv6})
				x.payload(nftPayloadNetwork, 24, 16)
			}
			x.cmp(nftCmpEq, l.AsSlice())
			x.counter()
			x.verdict(nfDrop, "")
		})
	}
}

func batchEnds() (begin, end request) {
	h := nfgenHeader(familyUnspec, nfnlSubsysNFTables)
	return request{typ: nfnlMsgBatchBegin, flags: flagRequest, data: h, op: "nftables batch"},
		request{typ: nfnlMsgBatchEnd, flags: flagRequest, data: h, op: "nftables batch end"}
}

func (c *Client) nftBatch(rs []request) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.sock(protoNetfilter)
	if err != nil {
		return err
	}
	begin, end := batchEnds()
	return s.batch(begin, end, rs)
}

// ApplyTable atomically replaces the inet table called name with the
// policy in spec: one nftables transaction deletes the table if it exists
// and creates it again, so packets see either the old or the new policy,
// never a mix, and a failure leaves the old table in place. No other table
// is touched. The sources' open connections stay counted (PerSourceLimit),
// unless the kernel doesn't take the table that way: then it is made from
// nothing. A count made under another limit keeps that one until the source has
// no connection left.
func (c *Client) ApplyTable(name string, spec TableSpec) error {
	if err := validateSpec(name, &spec); err != nil {
		return err
	}
	if spec.PerSourceLimit > 0 && !spec.GuardOnly {
		if old, err := c.sets(name); err == nil && len(old) > 0 && c.nftBatch(applyTableRequests(name, &spec, old)) == nil {
			return nil
		}
	}
	return c.nftBatch(applyTableRequests(name, &spec, nil))
}

// RenewLease moves the end of the lease of a table ApplyTable made with
// Expires from old (what the table has now) to until, in one transaction
// that touches nothing else in the table. It fails, changing nothing, if
// the table's lease does not end at old.
func (c *Client) RenewLease(table string, old, until time.Time) error {
	if err := validName("table", table); err != nil {
		return err
	}
	if old.IsZero() || until.IsZero() || until.Before(time.Unix(0, 0)) {
		return fmt.Errorf("netlink: invalid lease renewal %v to %v", old, until)
	}
	b := &nftBuilder{table: table}
	b.setElems(nftMsgDelSetElem, setLease, 0, leaseElems(old))
	b.setElems(nftMsgNewSetElem, setLease, 0, leaseElems(until))
	return c.nftBatch(b.rs)
}

// LeaseEnd is when the lease of a table made with Expires ends, as
// RenewLease takes it. It fails if the table isn't there or has no lease.
func (c *Client) LeaseEnd(table string) (time.Time, error) {
	if err := validName("table", table); err != nil {
		return time.Time{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.sock(protoNetfilter)
	if err != nil {
		return time.Time{}, err
	}
	e := encoder{b: nfgenHeader(nfprotoInet, 0)}
	e.str(nftaSetElemListTable, table)
	e.str(nftaSetElemListSet, setLease)
	ms, err := s.dump(request{typ: nfnlSubsysNFTables<<8 | nftMsgGetSetElem, data: e.b, op: "read the lease of table inet " + table})
	if err != nil {
		return time.Time{}, err
	}
	return parseLeaseEnd(ms)
}

// parseLeaseEnd reads the end of the interval that leaseElems made out of
// the lease set's elements.
func parseLeaseEnd(ms []message) (time.Time, error) {
	for _, m := range ms {
		if len(m.data) < nfgenHdrLen {
			continue
		}
		am, err := attrMap(m.data[nfgenHdrLen:])
		if err != nil {
			return time.Time{}, err
		}
		elems, err := parseAttrs(am[nftaSetElemListElems])
		if err != nil {
			return time.Time{}, err
		}
		for _, el := range elems {
			em, err := attrMap(el.data)
			if err != nil {
				return time.Time{}, err
			}
			if f := em[nftaSetElemFlags]; len(f) != 4 || binary.BigEndian.Uint32(f)&nftSetElemIntervalEnd == 0 {
				continue
			}
			km, err := attrMap(em[nftaSetElemKey])
			if err != nil {
				return time.Time{}, err
			}
			// (The element is the first instant after the interval.)
			if v := km[nftaDataValue]; len(v) == 8 {
				return time.Unix(0, int64(binary.BigEndian.Uint64(v))-1), nil
			}
		}
	}
	return time.Time{}, errors.New("netlink: the table has no lease")
}

// DeleteTable deletes the inet table called name if it exists.
func (c *Client) DeleteTable(name string) error {
	if err := validName("table", name); err != nil {
		return err
	}
	b := &nftBuilder{table: name}
	b.addTable()
	b.delTable()
	return c.nftBatch(b.rs)
}

// NFT_MSG_NEWGEN and its generation attribute (the reply to nftMsgGetGen).
const (
	nftMsgNewGen = 15
	nftaGenID    = 1
)

// Generation returns the generation of the nf_tables ruleset in this
// network namespace: a number the kernel moves on by one with every
// committed transaction, on any table, by anyone. Two equal readings mean
// nothing changed in between, so a caller that remembers the generation its
// own ApplyTable produced can tell later, with one small request, that its
// table is still there as it left it (and must apply again if not: a
// flushed ruleset has no policy at all).
func (c *Client) Generation() (uint32, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.sock(protoNetfilter)
	if err != nil {
		return 0, err
	}
	ms, err := s.do(getGenRequest())
	if err != nil {
		return 0, err
	}
	return parseGeneration(ms)
}

func parseGeneration(ms []message) (uint32, error) {
	for _, m := range ms {
		if m.typ != nfnlSubsysNFTables<<8|nftMsgNewGen || len(m.data) < nfgenHdrLen {
			continue
		}
		am, err := attrMap(m.data[nfgenHdrLen:])
		if err != nil {
			return 0, err
		}
		if v := am[nftaGenID]; len(v) == 4 {
			return binary.BigEndian.Uint32(v), nil
		}
	}
	return 0, errors.New("netlink: the kernel's reply carries no ruleset generation")
}

// Tables lists the names of the inet tables.
func (c *Client) Tables() ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.sock(protoNetfilter)
	if err != nil {
		return nil, err
	}
	ms, err := s.dump(request{typ: nfnlSubsysNFTables<<8 | nftMsgGetTable, data: nfgenHeader(nfprotoInet, 0), op: "list tables"})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range ms {
		if len(m.data) < nfgenHdrLen || m.data[0] != nfprotoInet {
			continue
		}
		am, err := attrMap(m.data[nfgenHdrLen:])
		if err != nil {
			return nil, err
		}
		out = append(out, getStr(am, nftaTableName))
	}
	return out, nil
}

// sets lists the names of the sets of an inet table (none: it isn't there),
// without those a rule has to itself, which go with the rule.
func (c *Client) sets(table string) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.sock(protoNetfilter)
	if err != nil {
		return nil, err
	}
	e := encoder{b: nfgenHeader(nfprotoInet, 0)}
	e.str(nftaSetTable, table)
	ms, err := s.dump(request{typ: nfnlSubsysNFTables<<8 | nftMsgGetSet, data: e.b, op: "list sets of table inet " + table})
	if errors.Is(err, syscall.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range ms {
		if len(m.data) < nfgenHdrLen || m.data[0] != nfprotoInet {
			continue
		}
		am, err := attrMap(m.data[nfgenHdrLen:])
		if err != nil {
			return nil, err
		}
		if f := am[nftaSetFlags]; len(f) == 4 && binary.BigEndian.Uint32(f)&nftSetAnonymous != 0 || getStr(am, nftaSetTable) != table {
			continue
		}
		out = append(out, getStr(am, nftaSetName))
	}
	return out, nil
}

// AddSetElements adds prefixes to a source set of a table made by
// ApplyTable. The prefixes are merged among themselves but must not
// overlap or touch ranges already in the set (the kernel refuses with
// EEXIST); ApplyTable is the general way to change policy.
func (c *Client) AddSetElements(table, set string, prefixes []netip.Prefix) error {
	return c.setElemOp(nftMsgNewSetElem, table, set, prefixes)
}

// DeleteSetElements removes prefixes from a source set. Each prefix (after
// merging the list) must be exactly a range present in the set.
func (c *Client) DeleteSetElements(table, set string, prefixes []netip.Prefix) error {
	return c.setElemOp(nftMsgDelSetElem, table, set, prefixes)
}

func (c *Client) setElemOp(typ uint16, table, set string, prefixes []netip.Prefix) error {
	if err := validName("table", table); err != nil {
		return err
	}
	if err := validName("set", set); err != nil {
		return err
	}
	if len(prefixes) == 0 {
		return nil
	}
	f := IPv4
	if !prefixes[0].Addr().Is4() {
		f = IPv6
	}
	if err := checkPrefixes(f, prefixes); err != nil {
		return fmt.Errorf("netlink: %w", err)
	}
	var iv []interval
	for _, p := range prefixes {
		iv = append(iv, prefixInterval(p))
	}
	b := &nftBuilder{table: table}
	b.setElems(typ, set, 0, intervalElems(mergeIntervals(iv)))
	return c.nftBatch(b.rs)
}
