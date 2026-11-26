// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package datapath

import "github.com/team-mirae/subspace/client/netlink"

// Open picks kernel WireGuard when available, else the userspace device
// (kernel.go has both).
func Open(o Options) (Datapath, error) {
	if o.Interface == "" {
		o.Interface = "subspace0"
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
