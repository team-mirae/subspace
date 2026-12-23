// SPDX-License-Identifier: BSD-2-Clause

package datapath

// The exit node role on a Linux host (the userspace datapath): the
// nftables table that forwards and NATs for the exit's clients, watched
// with the mesh address guard, and the host's IPv4 forwarding, turned on
// for as long as the role lasts and no longer. Like the rest of the Linux
// configuration it reaches the kernel through nlClient and two files, so
// it is tested on every platform.

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/team-mirae/subspace/client/netlink"
)

// ExitTableName is the nftables table of an exit node (forwarding, NAT).
const ExitTableName = "subspace_exit"

// ForwardFileName is the file in the daemon's state directory that says
// IPv4 forwarding was off before an exit node turned it on
// (Options.ForwardFile, RestoreForwarding).
const ForwardFileName = "ip-forward"

// exitCheckEvery is how often an exit node looks whether the nftables
// ruleset changed where nothing tells it when to look (tableCheckEvery for
// every other node; 0: no more often than that; see watchTables). The guard
// table's loss opens the mesh address to the host's other networks; the
// exit table's loss sends the clients' packets out as they came, without
// NAT, for as long as it goes unseen.
var exitCheckEvery = 250 * time.Millisecond

// exitWant is what an exit node's host is asked to do (exitNet.setExit).
type exitWant struct {
	// clients are the mesh addresses forwarded for; blocked the IPv4
	// ranges nothing is forwarded to.
	clients []netip.Addr
	blocked []netip.Prefix
	// ports are the UDP ports of the node's own sockets, which the NAT
	// gives to no client.
	ports netlink.PortRange
	// gate is told whether forwarding and NAT for the clients are in
	// place: at once, and whenever that changes. Nothing may be handed to
	// the OS for them while they are not.
	gate func(open bool)
}

// otherIfaces lists the host's interfaces but loopback and skip (tests
// replace it): those an exit node that turned forwarding on itself must not
// start routing between.
var otherIfaces = func(skip string) []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, i := range ifs {
		if i.Name != skip && i.Flags&net.FlagLoopback == 0 && len(out) < 64 {
			out = append(out, i.Name)
		}
	}
	return out
}

// exitRole is the exit role of a host as linuxNet keeps it (l.mu).
type exitRole struct {
	ifname string
	exitWant
	// tableErr: why the table is not in place; err: why the role as a whole
	// is not (the table, or forwarding).
	tableErr, err error
	open          bool // what gate was last told
	restored      int
	// others are the host's other interfaces as they were when the role
	// began, if IPv4 forwarding was off then: turning it on for the
	// clients must not make the host a router between them (round 11).
	// Interfaces that appear later (a container runtime's bridge) are not
	// among them, and a host that forwarded already has none.
	others []string
}

// gateLocked tells the role's gate, if that is news to it.
func (x *exitRole) gateLocked(open bool) {
	if x.open != open {
		x.open = open
		x.gate(open)
	}
}

// setExit makes this host an exit node for the mesh interface (want nil:
// no longer one): the exit table, then IPv4 forwarding. When the role
// ends, the table goes and forwarding is put back as it was found.
func (l *linuxNet) setExit(ifname string, want *exitWant) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if want == nil {
		return l.endExitLocked()
	}
	switch {
	case l.closed:
		return errors.New("the datapath is closed")
	case !l.guard:
		return errors.New("an exit node needs the userspace datapath")
	case !l.addr.Is4():
		return errors.New("an exit node needs its mesh address first")
	}
	if x := l.exit; x != nil && x.err == nil && x.open && x.ifname == ifname &&
		slices.Equal(x.clients, want.clients) && slices.Equal(x.blocked, want.blocked) && x.ports == want.ports {
		return nil // as it is; the watch looks after it
	}
	x := &exitRole{ifname: ifname, exitWant: exitWant{clients: slices.Clone(want.clients), blocked: slices.Clone(want.blocked), ports: want.ports, gate: want.gate}}
	if old := l.exit; old != nil {
		// The table is replaced in one step, and the filter already holds
		// the new clients: nothing closes in between.
		x.open, x.restored, x.others = old.open, old.restored, old.others
	} else if l.fwd.wasOff() {
		x.others = otherIfaces(ifname)
	}
	l.exit = x
	l.applyTablesLocked(false)
	l.settleExitLocked()
	if err := x.err; err != nil {
		// Nothing half-made stays: the caller tries again.
		l.endExitLocked()
		return err
	}
	poke(l.wake)
	return nil
}

// settleExitLocked brings the rest of the exit role in line with the table
// as applyTablesLocked left it: forwarding on once the table is in place,
// and the gate open only with both. l.mu is held.
func (l *linuxNet) settleExitLocked() {
	x := l.exit
	if x == nil {
		return
	}
	x.err = x.tableErr
	if x.err == nil {
		// The table first: with forwarding on and no table, the host would
		// route between every network it is on, the tunnel among them.
		x.err = l.fwd.enable(l.log)
	}
	x.gateLocked(x.err == nil)
	l.wakeOwedLocked()
}

// endExitLocked ends the exit role, if this host has it: nothing more is
// passed for the clients, forwarding is as it was before the role, and the
// table is gone. l.mu is held.
func (l *linuxNet) endExitLocked() error {
	x := l.exit
	if x == nil {
		return nil
	}
	x.gateLocked(false)
	l.exit = nil
	_, ferr := l.fwd.restore(l.log)
	before, berr := l.nl.Generation()
	terr := l.nl.DeleteTable(ExitTableName)
	// This process's own commit: the guard beside it is as it was.
	if after, aerr := l.nl.Generation(); l.ok && terr == nil && berr == nil && aerr == nil && before == l.gen && after == before+1 {
		l.gen = after
	} else {
		l.ok = false
		l.wakeOwedLocked()
	}
	if terr != nil {
		terr = fmt.Errorf("removing the exit node's table: %w", terr)
	}
	return joinErrors(ferr, terr)
}

// sweepExitLocked takes away, once, what an earlier process that ended
// without closing left of the exit role: its table, which names an
// interface and an address that may no longer be this node's, and
// forwarding it turned on. If this node is still an exit, the role is
// made anew right after. l.mu is held.
func (l *linuxNet) sweepExitLocked() {
	if l.swept || l.exit != nil {
		return
	}
	l.swept = true
	if names, err := l.nl.Tables(); err == nil && slices.Contains(names, ExitTableName) {
		l.nl.DeleteTable(ExitTableName)
	}
	l.fwd.restore(l.log)
}

// exitErr says why this host, an exit node, is not forwarding for its
// clients; nil when it is, or when it is no exit node. It looks at the
// tables first (checkGuard), so status never reports an exit table another
// program removed as in place.
func (l *linuxNet) exitErr() error {
	l.checkGuard()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.exit == nil {
		return nil
	}
	return l.exit.err
}

// exitWarning says which limit on its clients' connections this host, an exit
// node, goes without because its kernel refused it ("": none).
func (l *linuxNet) exitWarning() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	missing := l.exitLimitsMissing()
	if l.exit == nil || missing == "" {
		return ""
	}
	return "this node's kernel can't limit " + missing + "; one client can fill its table of connections and stop everyone else's"
}

// poke wakes a watch without waiting for it.
func poke(c chan struct{}) {
	if c == nil {
		return
	}
	select {
	case c <- struct{}{}:
	default:
	}
}

// ---- IPv4 forwarding ----

// forwarding is the host's IPv4 forwarding switch as an exit node uses it:
// turned on when the role begins, and turned off again when it ends if,
// and only if, it was off before. Other software may have turned it on for
// itself (a container runtime, a router's configuration), and then it is
// not the exit's to turn off. "It was off before this turned it on" is
// kept in a file, so that a daemon that died is cleaned up after
// (RestoreForwarding), with the boot it holds for: the switch starts over
// with every boot, and an older note says nothing about this one.
type forwarding struct {
	// proc is the switch and bootID what names this boot ("": the
	// kernel's files); marker is the note ("": none is kept).
	proc, bootID, marker string
	// ours: this process turned forwarding on and has not put it back.
	ours bool
}

func (f *forwarding) procPath() string {
	if f.proc != "" {
		return f.proc
	}
	return "/proc/sys/net/ipv4/ip_forward"
}

// boot names the running boot, "" if that can't be read.
func (f *forwarding) boot() string {
	p := f.bootID
	if p == "" {
		p = "/proc/sys/kernel/random/boot_id"
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// noted reports whether the note says that forwarding was off before an
// exit node turned it on in this boot. A note from another boot is removed.
func (f *forwarding) noted() bool {
	if f.marker == "" {
		return false
	}
	b, err := os.ReadFile(f.marker)
	if err != nil {
		return false
	}
	if boot := f.boot(); boot != "" && strings.TrimSpace(string(b)) == boot {
		return true
	}
	os.Remove(f.marker)
	return false
}

// wasOff reports whether forwarding is off, or on only because an exit
// node of this boot turned it on: the host is no router of its own.
func (f *forwarding) wasOff() bool {
	if f.ours || f.noted() {
		return true
	}
	cur, err := os.ReadFile(f.procPath())
	return err == nil && strings.TrimSpace(string(cur)) == "0"
}

// enable turns forwarding on. If it was off, that is noted first: a
// process that dies between the two leaves a note about a switch it never
// turned, which costs nothing, and not a switch without a note.
func (f *forwarding) enable(log *slog.Logger) error {
	cur, err := os.ReadFile(f.procPath())
	if err != nil {
		return fmt.Errorf("reading IPv4 forwarding: %w", err)
	}
	if strings.TrimSpace(string(cur)) != "0" {
		return nil // on: by this role already, or as the host has it anyway
	}
	if f.marker != "" {
		boot := f.boot()
		if err := os.WriteFile(f.marker, []byte(boot+"\n"), 0o600); (err != nil || boot == "") && log != nil {
			log.Warn("could not note that IPv4 forwarding was off before this exit node turned it on; if the daemon is killed, it stays on", "err", err)
		}
	}
	if err := os.WriteFile(f.procPath(), []byte("1\n"), 0o644); err != nil {
		if f.marker != "" {
			os.Remove(f.marker)
		}
		return fmt.Errorf("turning on IPv4 forwarding: %w", err)
	}
	f.ours = true
	return nil
}

// restore turns forwarding off again if an exit node turned it on (this
// process, or one before it in this boot that left the note), and reports
// whether it did.
func (f *forwarding) restore(log *slog.Logger) (bool, error) {
	if !f.ours && !f.noted() {
		return false, nil
	}
	if err := os.WriteFile(f.procPath(), []byte("0\n"), 0o644); err != nil {
		return false, fmt.Errorf("turning IPv4 forwarding off again: %w", err)
	}
	f.ours = false
	if f.marker != "" {
		os.Remove(f.marker)
	}
	if log != nil {
		log.Info("IPv4 forwarding is off again, as it was before this node became an exit node")
	}
	return true, nil
}

// RestoreForwarding turns the host's IPv4 forwarding off again if the note
// at marker (Options.ForwardFile) says an exit node turned it on in this
// boot and has not put it back: for after a daemon that ended without
// closing its datapath, like RemoveLeftovers. It reports whether it did.
func RestoreForwarding(marker string) (bool, error) {
	if marker == "" {
		return false, nil
	}
	f := forwarding{marker: marker}
	return f.restore(nil)
}

// hostAddrs are the addresses this host holds, on every interface (tests
// replace it).
var hostAddrs = systemHostAddrs

func systemHostAddrs() ([]netip.Addr, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range as {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			if addr = addr.Unmap(); !slices.Contains(out, addr) {
				out = append(out, addr)
			}
		}
	}
	return out, nil
}
