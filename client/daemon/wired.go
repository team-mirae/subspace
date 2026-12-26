// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net"
	"net/netip"
)

// wired reports whether an address on a network this node is on is reached by a
// cable (relaynet.Sock.SetWired): Ethernet, a Thunderbolt bridge. Of several
// interfaces on that network each has to be, for which of them the system takes
// isn't known here. What isn't known to be wired isn't.
func wired(a netip.Addr) bool {
	a = a.Unmap()
	best, all := -1, false
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, s := range addrs {
			p, err := netip.ParsePrefix(s.String())
			if err != nil || p.IsSingleIP() || !p.Contains(a) || p.Bits() < best {
				continue
			}
			if p.Bits() > best {
				best, all = p.Bits(), true
			}
			all = all && wiredInterface(ifc.Name)
		}
	}
	return all
}
