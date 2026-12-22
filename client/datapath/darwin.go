// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package datapath

import (
	"fmt"
	"log/slog"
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
	pfStart(o.Log)
	u, err := newUserspace(o, &darwinNet{log: o.Log})
	if err != nil {
		return nil, err // not a nil *userspace in a non-nil Datapath
	}
	return u, nil
}

// darwinNet uses the system ifconfig, route and pfctl tools (OS hooks,
// fixed argument lists, absolute paths, no shell).
type darwinNet struct {
	mu     sync.Mutex
	v4, v6 bool // an address of that family was set
	log    *slog.Logger

	// The pf guard (finding #62): rules in an anchor under com.apple/*,
	// which the stock /etc/pf.conf evaluates, drop packets for the mesh
	// addresses that arrive on any interface but the utun (and lo0).
	ifname  string
	addr4   netip.Addr
	addr6   netip.Addr
	pfErr   error  // why the guard is not in place; nil when it is
	pfSaid  string // the last pfErr logged
	pfToken string // our reference on pf being enabled (pfctl -E)
	// exitOn: an exit node carries this node's traffic, and the anchor
	// holds the rules that keep it in the tunnel (pfExitRules), for the
	// mesh ranges exitMesh.
	exitOn   bool
	exitMesh []netip.Prefix
	restored int
	signal   guardSignal
	stop     chan struct{}
	wake     chan struct{} // the anchor could not be put in place
	watching sync.WaitGroup
	closed   bool
}

// command runs a tool and returns its combined output (tests replace it).
var command = func(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// query runs a tool and returns its standard output only: pfctl writes
// notices such as "No ALTQ support in kernel" to stderr (tests replace it).
var query = func(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).Output()
}

// commandIn runs a tool with stdin and returns its combined output (tests
// replace it).
var commandIn = func(stdin, name string, args ...string) ([]byte, error) {
	c := exec.Command(name, args...)
	c.Stdin = strings.NewReader(stdin)
	return c.CombinedOutput()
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
			d.v6, d.addr6 = true, ip
		} else {
			d.v4, d.addr4 = true, ip
		}
		d.ifname = ifname
		if !d.closed {
			d.applyPFLocked()
			if d.stop == nil && pfCheckEvery > 0 {
				d.stop, d.wake = make(chan struct{}), make(chan struct{}, 1)
				d.watching.Add(1)
				go d.watchPF(pfCheckEvery, d.stop, d.wake)
			}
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

func (*darwinNet) deleteRoute(ifname string, p netip.Prefix) error {
	fam := "-inet"
	if p.Addr().Is6() {
		fam = "-inet6"
	}
	return run("/sbin/route", "-q", "-n", "delete", fam, p.String(), "-interface", ifname)
}

func (*darwinNet) up(ifname string) error {
	return run("/sbin/ifconfig", ifname, "mtu", strconv.Itoa(wireguard.DefaultMTU), "up")
}

// close: routes on a utun disappear with the interface; the pf anchor is
// emptied and our reference on pf being enabled given back.
func (d *darwinNet) close(string) {
	d.mu.Lock()
	d.closed = true
	stop := d.stop
	d.stop = nil
	d.mu.Unlock()
	if stop != nil {
		close(stop)
		d.watching.Wait()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ifname == "" {
		return
	}
	if err := run(pfctl, "-a", pfAnchor, "-F", "rules"); err != nil && d.log != nil {
		d.log.Warn("emptying the pf anchor", "err", err)
	}
	if d.pfToken != "" {
		releasePFToken(d.pfToken)
		d.pfToken = ""
	}
}

// guardErr: the pf anchor keeps the utun's addresses off the other
// interfaces. Without it the kernel alone drops a packet that arrives on an
// interface other than the one holding its destination address
// (check_interface), but only while the host isn't forwarding: with
// Internet Sharing, Docker or a virtual machine's shared network on, a host
// on the LAN (or the guest) would reach whatever listens on the mesh
// address, past the filter, which only sees the tunnel.
func (d *darwinNet) guardErr() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.noteGuardLocked()
}

// noteGuardLocked is guardErr for who holds d.mu. It notes the answer and
// tells if it is another than the last one (guardChanges), whoever asked: the
// kernel's switches are read here as they are now, so the ssh loop or status
// may see a change before the watch does.
func (d *darwinNet) noteGuardLocked() error {
	err := d.guardErrLocked()
	d.signal.set(err != nil)
	return err
}

// guardErrLocked works the answer out; everything but noteGuardLocked asks
// that one.
func (d *darwinNet) guardErrLocked() error {
	v4, v6, pfErr := d.v4, d.v6, d.pfErr
	if (v4 || v6) && pfErr == nil {
		return nil
	}
	check := func(family, forwarding, checkInterface string) error {
		if v, err := sysctlUint32(forwarding); err == nil && v != 0 {
			return fmt.Errorf("the mesh address is reachable from other interfaces: %s forwarding is on (%s=%d: Internet Sharing, or a virtual machine's shared network) and %v", family, forwarding, v, pfErr)
		}
		if v, err := sysctlUint32(checkInterface); err == nil && v == 0 {
			return fmt.Errorf("the mesh address is reachable from other interfaces: %s=0 and %v", checkInterface, pfErr)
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

// guardChanges tells when guardErr may answer otherwise than before: the
// watch found the anchor gone or put it back, or, while the anchor is not in
// place, the kernel's switches were changed (watchPF), or guardErr itself
// gave another answer than the time before.
func (d *darwinNet) guardChanges() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.signal.changes()
}
