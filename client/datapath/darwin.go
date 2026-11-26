// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package datapath

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/team-mirae/subspace/core/wireguard"
)

// Open returns the userspace datapath on a utun interface (macOS has no
// kernel WireGuard; spec §1a).
func Open(o Options) (Datapath, error) {
	if o.Port == 0 {
		o.Port = DefaultPort
	}
	o.Interface = "" // utun picks the next free unit
	u, err := newUserspace(o, &darwinNet{})
	if err != nil {
		return nil, err // not a nil *userspace in a non-nil Datapath
	}
	return u, nil
}

// darwinNet uses the system ifconfig and route tools (OS hooks, fixed
// argument lists, absolute paths, no shell).
type darwinNet struct {
	mu     sync.Mutex
	v4, v6 bool // an address of that family was set
}

// command runs a tool and returns its combined output (tests replace it).
var command = func(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// sysctlUint32 reads an integer sysctl (tests replace it).
var sysctlUint32 = syscall.SysctlUint32

func run(name string, args ...string) error {
	out, err := command(name, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (d *darwinNet) setAddress(ifname string, ip netip.Addr) error {
	var err error
	if ip.Is6() {
		err = run("/sbin/ifconfig", ifname, "inet6", ip.String(), "prefixlen", "128", "alias")
	} else {
		// Point-to-point: local and destination are both the node address.
		err = run("/sbin/ifconfig", ifname, "inet", ip.String(), ip.String(), "netmask", "255.255.255.255", "up")
	}
	if err == nil {
		d.mu.Lock()
		if ip.Is6() {
			d.v6 = true
		} else {
			d.v4 = true
		}
		d.mu.Unlock()
	}
	return err
}

func (*darwinNet) addRoute(ifname string, p netip.Prefix) error {
	fam := "-inet"
	if p.Addr().Is6() {
		fam = "-inet6"
	}
	return run("/sbin/route", "-q", "-n", "add", fam, p.String(), "-interface", ifname)
}

func (*darwinNet) up(ifname string) error {
	return run("/sbin/ifconfig", ifname, "mtu", strconv.Itoa(wireguard.DefaultMTU), "up")
}

// close: routes on a utun disappear with the interface.
func (*darwinNet) close(string) {}

// guardErr: macOS needs no rule of ours to keep the utun's address off the
// other interfaces. The kernel drops a packet that arrives on an interface
// other than the one holding its destination address (check_interface),
// but only while the host isn't forwarding: with Internet Sharing or a
// virtual machine's shared network on, a host on the LAN (or the guest)
// reaches whatever listens on the mesh address, past the filter, which
// only sees the tunnel.
func (d *darwinNet) guardErr() error {
	d.mu.Lock()
	v4, v6 := d.v4, d.v6
	d.mu.Unlock()
	check := func(family, forwarding, checkInterface string) error {
		if v, err := sysctlUint32(forwarding); err == nil && v != 0 {
			return fmt.Errorf("the mesh address is reachable from other interfaces: %s forwarding is on (%s=%d: Internet Sharing, or a virtual machine's shared network)", family, forwarding, v)
		}
		if v, err := sysctlUint32(checkInterface); err == nil && v == 0 {
			return fmt.Errorf("the mesh address is reachable from other interfaces: %s=0", checkInterface)
		}
		return nil
	}
	if v4 {
		if err := check("IPv4", "net.inet.ip.forwarding", "net.inet.ip.check_interface"); err != nil {
			return err
		}
	}
	if v6 {
		if err := check("IPv6", "net.inet6.ip6.forwarding", "net.inet6.ip6.check_interface"); err != nil {
			return err
		}
	}
	return nil
}
