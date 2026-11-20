// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package datapath

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// Open returns the userspace datapath on a utun interface (macOS has no
// kernel WireGuard; spec §1a).
func Open(o Options) (Datapath, error) {
	if o.Port == 0 {
		o.Port = DefaultPort
	}
	o.Interface = "" // utun picks the next free unit
	return newUserspace(o, darwinNet{})
}

// darwinNet uses the system ifconfig and route tools (OS hooks, fixed
// argument lists, no shell).
type darwinNet struct{}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (darwinNet) setAddress(ifname string, ip netip.Addr) error {
	if ip.Is6() {
		return run("/sbin/ifconfig", ifname, "inet6", ip.String(), "prefixlen", "128", "alias")
	}
	// Point-to-point: local and destination are both the node address.
	return run("/sbin/ifconfig", ifname, "inet", ip.String(), ip.String(), "netmask", "255.255.255.255", "up")
}

func (darwinNet) addRoute(ifname string, p netip.Prefix) error {
	fam := "-inet"
	if p.Addr().Is6() {
		fam = "-inet6"
	}
	return run("/sbin/route", "-q", "-n", "add", fam, p.String(), "-interface", ifname)
}

func (darwinNet) delRoute(ifname string, p netip.Prefix) error {
	fam := "-inet"
	if p.Addr().Is6() {
		fam = "-inet6"
	}
	return run("/sbin/route", "-q", "-n", "delete", fam, p.String(), "-interface", ifname)
}

func (darwinNet) up(ifname string) error { return run("/sbin/ifconfig", ifname, "mtu", "1420", "up") }

// close: routes on a utun disappear with the interface.
func (darwinNet) close(string) {}
