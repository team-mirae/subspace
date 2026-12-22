// SPDX-License-Identifier: BSD-2-Clause

package datapath

// Which of the host's interfaces are its own bridges: the networks of its
// containers and virtual machines, with nobody else on them. The guard of
// the mesh address lets these through to a container that is published on
// it (netlink.TableSpec.HostBridges) and nothing that comes from outside
// the machine.

import (
	"slices"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/client/netlink"
)

// hostBridges are the names of the bridges among links whose every port is
// the host's end of a container's or a virtual machine's link (veth, tun
// and tap devices, and the dummy some managers keep a bridge up with),
// sorted. A bridge with any other port (a network card, a bond, a VLAN, a
// tunnel) has whoever is on that network on it, and is none of these; nor
// is one without ports, on which there is nobody. A veth that is no port
// of a bridge isn't either: it is a container's link in some setups, and in
// a container it is the way out.
func hostBridges(links []netlink.Link) []string {
	ports, others := map[int]bool{}, map[int]bool{}
	for _, l := range links {
		if l.Master == 0 {
			continue
		}
		switch l.Kind {
		case "veth", "tun", "dummy":
			ports[l.Master] = true
		default:
			others[l.Master] = true
		}
	}
	var out []string
	for _, l := range links {
		if l.Kind == "bridge" && l.Master == 0 && ports[l.Index] && !others[l.Index] {
			out = append(out, l.Name)
		}
	}
	slices.Sort(out)
	return out
}

// bridgeCheckEvery is how often the host's bridges are looked at again: at
// most, when the kernel says that an interface changed (watchTables: a host
// that starts many containers changes many), and at least, when a look at
// the tables comes by.
var bridgeCheckEvery = 3 * time.Second

// bridgeList is the host's own bridges as last seen.
type bridgeList struct {
	names []string
	at    time.Time
	// changed: the kernel announced a change of the interfaces since the
	// last look. The watch sets it, without the lock that guards the rest.
	changed atomic.Bool
}

// look returns the host's own bridges, from the kernel if an interface
// changed since the last look, that is bridgeCheckEvery ago, or now is set.
// While the interfaces can't be read it is what was seen last, and none
// before there was a first time: what comes from a bridge is then dropped
// like the rest.
func (b *bridgeList) look(nl nlClient, now bool) []string {
	// (Taken back before the interfaces are read: a change from here on is
	// announced again.)
	if t := time.Now(); b.changed.Swap(false) || now || b.at.IsZero() || t.Sub(b.at) >= bridgeCheckEvery || t.Before(b.at) {
		b.at = t
		if links, err := nl.Links(); err == nil {
			b.names = hostBridges(links)
		}
	}
	return b.names
}
