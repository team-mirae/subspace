// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"

	"github.com/team-mirae/subspace/client/netlink"
)

// LinuxInterface is the interface the Linux datapaths use.
const LinuxInterface = "subspace0"

// leftoverNL is what removeLeftovers needs from netlink (*netlink.Client).
type leftoverNL interface {
	guardNL
	LinkByName(name string) (netlink.Link, error)
	DeleteLink(name string) error
	UnreachableRoutes() ([]netlink.Route, error)
	DeleteUnreachableRoute(r netlink.Route) error
}

// removeLeftovers takes away what a Linux datapath leaves behind when its
// process ends without closing it (SIGKILL, a crash, the OOM killer): the
// kernel WireGuard interface iface, which keeps its peers and keys and goes
// on carrying traffic, and subspace's nftables table, whose lease would
// otherwise only end it ten minutes later (finding #112). That is what a
// daemon that stops cleanly takes away itself. Given the mesh ranges
// (backstops), it also removes the unreachable routes beneath them
// (routes.backstop), which a clean stop keeps so that a restart leaks
// nothing; only for when subspace goes for good (uninstall). It returns
// what it removed.
//
// held: the node's traffic is held to an exit node, and its daemon may come
// back. The table that holds it stays then too, for outGuardStay at most, as
// after a clean stop.
//
// A link of another kind under the name is not touched: the userspace
// datapath's TUN device goes with its process, and anything else is not
// subspace's. Nor is an unreachable route to anything but one of the
// ranges, in the main table at the backstop metric, as the daemon adds
// them: one that only shares the metric is someone else's (every
// unreachable route at that metric used to go).
func removeLeftovers(nl leftoverNL, iface string, backstops []netip.Prefix, held bool) ([]string, error) {
	var done []string
	var errs []error
	switch l, err := nl.LinkByName(iface); {
	case err == nil && l.Kind == "wireguard":
		if err := nl.DeleteLink(iface); err != nil {
			errs = append(errs, err)
		} else {
			done = append(done, "interface "+iface)
		}
	case err != nil && !errors.Is(err, syscall.ENODEV):
		errs = append(errs, err)
	}
	switch names, err := nl.Tables(); {
	case err != nil:
		errs = append(errs, err)
	default:
		for _, t := range []string{TableName, ExitTableName, OutGuardTableName} {
			if !slices.Contains(names, t) {
				continue
			}
			if t == OutGuardTableName && held {
				stays, err := endGuardSoon(nl)
				if stays {
					continue
				}
				if err != nil {
					// Better gone than there for its whole lease.
					errs = append(errs, fmt.Errorf("keeping the exit node's guard for a restart: %w", err))
				}
			}
			if err := nl.DeleteTable(t); err != nil {
				errs = append(errs, err)
			} else {
				done = append(done, "nftables table "+t)
			}
		}
	}
	if len(backstops) > 0 {
		routes, err := nl.UnreachableRoutes()
		if err != nil {
			errs = append(errs, err)
		}
		for _, r := range routes {
			// Only ours: to a mesh range, in the main table, at the
			// backstop metric.
			if r.Table != 0 || r.Metric != backstopMetric || !slices.Contains(backstops, r.Dst) {
				continue
			}
			if err := nl.DeleteUnreachableRoute(netlink.Route{Dst: r.Dst, Metric: backstopMetric}); err != nil {
				errs = append(errs, fmt.Errorf("removing the unreachable route to %v: %w", r.Dst, err))
				continue
			}
			done = append(done, "unreachable route to "+r.Dst.String())
		}
	}
	return done, joinErrors(errs...)
}
