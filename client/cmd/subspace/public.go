// SPDX-License-Identifier: BSD-2-Clause

package main

// This node's public address, for status and peers. Nothing asks for it:
// it is what the coordinator saw this node's sync come from (the map's
// self.public_addr) and what each relay saw its UDP come from (the relay's
// echo or BindAck), both of which the daemon holds already. Each is that
// party's claim, so each address is shown with who says so, and two that
// disagree are two lines.

import (
	"net/netip"
	"strings"

	"github.com/team-mirae/subspace/client/daemon"
)

// publicSeen is one address this node is seen at, and by whom.
type publicSeen struct {
	addr netip.Addr
	by   []string // "coordinator", "relay <name>"
}

// cgnat is the shared address space of RFC 6598: a carrier's NAT, not an
// address anyone outside it can reach.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// seenAddr is a as an address worth showing: unmapped, and none that is no
// host's address. One with a zone is refused whole: a zone is free text,
// and no party sees this node at a zoned address.
func seenAddr(a netip.Addr) (netip.Addr, bool) {
	if a.Zone() != "" {
		return netip.Addr{}, false
	}
	a = a.Unmap()
	return a, a.IsValid() && !a.IsUnspecified() && !a.IsMulticast()
}

// publicAddrs lists the addresses this node is seen at: IPv4 before IPv6,
// the coordinator's view first within each. Every address is parsed here
// and printed from what was parsed, never as the text that arrived; what
// doesn't parse is left out. A relay counts while it is registered (its
// mapping is from this registration).
func publicAddrs(st daemon.Status) []publicSeen {
	var out []publicSeen
	add := func(a netip.Addr, by string) {
		a, ok := seenAddr(a)
		if !ok {
			return
		}
		for i := range out {
			if out[i].addr == a {
				out[i].by = append(out[i].by, by)
				return
			}
		}
		out = append(out, publicSeen{addr: a, by: []string{by}})
	}
	if a, err := netip.ParseAddr(st.PublicAddr); err == nil {
		add(a, "coordinator")
	}
	for _, r := range st.Relays {
		if !r.Registered || r.Mapped == "" {
			continue
		}
		if ap, err := netip.ParseAddrPort(r.Mapped); err == nil {
			add(ap.Addr(), "relay "+r.Name)
		}
	}
	// Stable: the order above is kept within a family.
	v4 := make([]publicSeen, 0, len(out))
	var v6 []publicSeen
	for _, p := range out {
		if p.addr.Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return append(v4, v6...)
}

// notPublic reports whether a is an address only its own network reaches
// (the coordinator or relay is on this node's LAN, or behind the same
// carrier NAT): seen, but not this node's address on the internet.
func notPublic(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

const (
	publicUnknown = "not yet seen by the coordinator or a relay"
	publicPrivate = "not a public address"
)

// publicLine is the plain (piped) form, one line:
//
//	public address 203.0.113.64 (seen by coordinator, relay aws); 2001:db8::5 (seen by relay v6)
//	public address unknown (not yet seen by the coordinator or a relay)
func publicLine(st daemon.Status) string {
	seen := publicAddrs(st)
	if len(seen) == 0 {
		return "public address unknown (" + publicUnknown + ")"
	}
	parts := make([]string, len(seen))
	for i, p := range seen {
		parts[i] = p.addr.String() + " (seen by " + strings.Join(p.by, ", ")
		if notPublic(p.addr) {
			parts[i] += "; " + publicPrivate
		}
		parts[i] += ")"
	}
	return "public address " + strings.Join(parts, "; ")
}

// public is the styled form: one body per address, for rows under one
// label.
func (l look) public(st daemon.Status) []string {
	seen := publicAddrs(st)
	if len(seen) == 0 {
		return []string{l.paint(roleWarn, "unknown") + l.sep() + l.dim(publicUnknown)}
	}
	out := make([]string, len(seen))
	for i, p := range seen {
		out[i] = p.addr.String() + l.sep() + l.dim("seen by ") + strings.Join(p.by, ", ")
		if notPublic(p.addr) {
			out[i] += l.sep() + l.paint(roleWarn, publicPrivate)
		}
	}
	return out
}
