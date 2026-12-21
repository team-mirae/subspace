// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// OutGuardSpec is what keeps a node's traffic in its tunnel while an exit
// node carries it (ApplyOutGuard). The node sends everything to the exit by
// routes into the interface, and a route is only as good as the next more
// specific one: a DHCP server (classless static routes, option 121) or an
// IPv6 router advertisement on the network the node happens to be on can
// hand it routes that take any destination out by that network instead, in
// clear (round 11; "TunnelVision"). The table compiled from the spec is:
//
//	set lease { type time; flags interval; elements = { epoch-E } }
//	set mesh4 / mesh6 { ... }      (Mesh)
//	set local4 / local6 { ... }    (Local)
//	chain output {
//		type filter hook output priority 0; policy accept;
//		meta time != @lease accept
//		oifname IF accept
//		oifname "lo" accept
//		meta mark & Mark != 0 accept
//		ip daddr @mesh4 counter drop        (ip6 likewise)
//		udp sport 68 udp dport 67 accept
//		ip daddr @local4 accept             (ip6 likewise)
//		counter drop
//	}
//	chain forward {
//		type filter hook forward priority 0; policy accept;
//		meta time != @lease accept
//		iifname IF accept
//		oifname IF accept
//		ip daddr @mesh4 counter drop        (ip6 likewise)
//		ip daddr @local4 accept             (ip6 likewise)
//		counter drop
//	}
//
// What leaves by the interface is the tunnel's. The daemon's own sockets
// (WireGuard, the coordinator, relays, its lookups) carry Mark and go out
// by the network, as they must. An address in the mesh's ranges goes
// through the interface or nowhere. What is left may go out by another
// interface only to an address that is not the public internet's (Local:
// the LAN, link-local, multicast), which no exit carries either, and a
// DHCP client may always ask. Everything else, which is what an exit is
// for, is dropped unless it goes through the tunnel. The forward chain
// holds what the host forwards for others (containers) to the same, and
// leaves alone what comes out of the tunnel.
//
// The table has a lease, like the kernel datapath's policy table and to
// the opposite end: once it has run out the table passes everything, so a
// daemon that died does not leave the host cut off from the internet.
type OutGuardSpec struct {
	Interface string // the mesh interface, e.g. "subspace0"
	// Mark is the bit the daemon's own sockets carry (SO_MARK).
	Mark uint32
	// Mesh are the mesh's address ranges; Local the ranges that are not
	// the public internet's. Both may hold IPv4 and IPv6 prefixes.
	Mesh, Local []netip.Prefix
	// Expires ends the lease (RenewLease moves it).
	Expires time.Time
}

func (s *OutGuardSpec) validate() error {
	if err := validIfname(s.Interface); err != nil {
		return err
	}
	if s.Mark == 0 {
		return errors.New("netlink: an out guard needs the mark of the daemon's sockets")
	}
	if s.Expires.IsZero() || s.Expires.Before(time.Unix(0, 0)) {
		return errors.New("netlink: an out guard needs a lease")
	}
	v4 := false
	for _, p := range s.Local {
		if !p.IsValid() {
			return fmt.Errorf("netlink: invalid prefix %v", p)
		}
		v4 = v4 || p.Addr().Is4()
	}
	for _, p := range s.Mesh {
		if !p.IsValid() {
			return fmt.Errorf("netlink: invalid prefix %v", p)
		}
	}
	if !v4 {
		return errors.New("netlink: an out guard needs the IPv4 ranges that may leave outside the tunnel")
	}
	return nil
}

const (
	setGuardMesh4, setGuardMesh6   = "mesh4", "mesh6"
	setGuardLocal4, setGuardLocal6 = "local4", "local6"
)

// outGuardRequests builds the table of ApplyOutGuard.
func outGuardRequests(name string, spec *OutGuardSpec) []request {
	ifname := spec.Interface
	b := &nftBuilder{table: name}
	b.addTable()
	b.delTable()
	b.addTable()
	lease := b.newSet(setLease, nftSetInterval, nftTypeTimeDate, 8)
	b.setElems(nftMsgNewSetElem, setLease, lease, leaseElems(spec.Expires))
	// A set per family and kind, left out when it would be empty.
	set := func(name string, v4 bool, prefixes []netip.Prefix) uint32 {
		var iv []interval
		for _, p := range prefixes {
			if p.Addr().Is4() == v4 {
				iv = append(iv, prefixInterval(p.Masked()))
			}
		}
		if len(iv) == 0 {
			return 0
		}
		keyType, n := uint32(nftTypeIPAddr), 4
		if !v4 {
			keyType, n = nftTypeIP6Addr, 16
		}
		id := b.newSet(name, nftSetInterval, keyType, n)
		b.setElems(nftMsgNewSetElem, name, id, intervalElems(mergeIntervals(iv)))
		return id
	}
	type famSet struct {
		name string
		id   uint32
		v4   bool
	}
	mesh := []famSet{{setGuardMesh4, set(setGuardMesh4, true, spec.Mesh), true}, {setGuardMesh6, set(setGuardMesh6, false, spec.Mesh), false}}
	local := []famSet{{setGuardLocal4, set(setGuardLocal4, true, spec.Local), true}, {setGuardLocal6, set(setGuardLocal6, false, spec.Local), false}}
	b.baseChain(chainOutput, nfInetLocalOut, 0)
	b.baseChain(chainForward, nfInetForward, 0)
	iface := func(x *exprList, key uint32, name string) {
		x.meta(key)
		x.cmp(nftCmpEq, ifnameBytes(name))
	}
	fam := func(v4 bool) string {
		if v4 {
			return "ip"
		}
		return "ip6"
	}
	for _, chain := range []string{chainOutput, chainForward} {
		b.rule(chain, "add rule: meta time past lease accept", func(x *exprList) {
			x.expired(lease)
			x.verdict(nfAccept, "")
		})
		if chain == chainForward {
			b.rule(chain, "add rule: iifname "+ifname+" accept", func(x *exprList) {
				iface(x, nftMetaIifname, ifname)
				x.verdict(nfAccept, "")
			})
		}
		b.rule(chain, "add rule: oifname "+ifname+" accept", func(x *exprList) {
			iface(x, nftMetaOifname, ifname)
			x.verdict(nfAccept, "")
		})
		if chain == chainOutput {
			b.rule(chain, "add rule: oifname lo accept", func(x *exprList) {
				iface(x, nftMetaOifname, "lo")
				x.verdict(nfAccept, "")
			})
			b.rule(chain, "add rule: meta mark daemon accept", func(x *exprList) {
				x.metaMark(spec.Mark)
				x.verdict(nfAccept, "")
			})
		}
		for _, s := range mesh {
			if s.id == 0 {
				continue
			}
			b.rule(chain, "add rule: "+fam(s.v4)+" daddr @"+s.name+" counter drop", func(x *exprList) {
				x.nfproto(s.v4)
				x.daddr(s.v4)
				x.lookup(s.name, s.id)
				x.counter()
				x.verdict(nfDrop, "")
			})
		}
		if chain == chainOutput {
			b.rule(chain, "add rule: udp sport 68 dport 67 accept", func(x *exprList) {
				x.nfproto(true)
				x.meta(nftMetaL4Proto)
				x.cmp(nftCmpEq, []byte{17})
				x.payload(nftPayloadTransport, 0, 4)
				x.cmp(nftCmpEq, []byte{0, 68, 0, 67})
				x.verdict(nfAccept, "")
			})
		}
		for _, s := range local {
			if s.id == 0 {
				continue
			}
			b.rule(chain, "add rule: "+fam(s.v4)+" daddr @"+s.name+" accept", func(x *exprList) {
				x.nfproto(s.v4)
				x.daddr(s.v4)
				x.lookup(s.name, s.id)
				x.verdict(nfAccept, "")
			})
		}
		b.rule(chain, "add rule: counter drop", func(x *exprList) {
			x.counter()
			x.verdict(nfDrop, "")
		})
	}
	return b.rs
}

// ApplyOutGuard atomically replaces the inet table called name with the
// one that keeps traffic in the tunnel of an exit's client (OutGuardSpec).
// It touches no other table. RenewLease moves its lease.
func (c *Client) ApplyOutGuard(name string, spec OutGuardSpec) error {
	if err := validName("table", name); err != nil {
		return err
	}
	if err := spec.validate(); err != nil {
		return err
	}
	return c.nftBatch(outGuardRequests(name, &spec))
}
