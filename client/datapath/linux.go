// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package datapath

import (
	"net/netip"

	"github.com/team-mirae/subspace/client/netlink"
)

// Open picks kernel WireGuard when available, else the userspace device
// (kernel.go has both).
func Open(o Options) (Datapath, error) {
	if o.Interface == "" {
		o.Interface = LinuxInterface
	}
	if o.Port == 0 {
		o.Port = DefaultPort
	}
	nl, err := netlink.Open()
	if err != nil {
		return nil, err
	}
	return openLinux(o, nl, !o.ForceUserspace && netlink.Supported().OK(), func(o Options, osn osNet) (Datapath, error) {
		u, err := newUserspace(o, osn)
		if err != nil {
			return nil, err // not a nil *userspace in a non-nil Datapath
		}
		return u, nil
	})
}

// RemoveLeftovers removes what a datapath whose process ended without
// closing it left on this host, and the unreachable routes beneath the
// mesh ranges given as backstops too (see removeLeftovers; none given:
// they stay). With the node held to an exit (held), what holds it stays for
// a minute at most. It returns what it removed.
func RemoveLeftovers(backstops []netip.Prefix, held bool) ([]string, error) {
	nl, err := netlink.Open()
	if err != nil {
		return nil, err
	}
	defer nl.Close()
	return removeLeftovers(nl, LinuxInterface, backstops, held)
}

// DropExitGuard takes away at once what an earlier process left in place to
// hold the node's traffic to an exit node (LeaveExitGuard, or a kill).
func DropExitGuard() error {
	nl, err := netlink.Open()
	if err != nil {
		return err
	}
	defer nl.Close()
	return dropExitGuard(nl)
}
