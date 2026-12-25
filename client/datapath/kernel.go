// SPDX-License-Identifier: BSD-2-Clause

package datapath

// The Linux datapaths: kernel WireGuard with an nftables policy table, and
// the address, route and guard configuration that it and the userspace
// device share. Everything here reaches the kernel through nlClient, so
// the logic is tested on every platform with a fake; only Open (linux.go)
// makes a real netlink client.

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/client/filter"
	"github.com/team-mirae/subspace/client/netlink"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/wireguard"
)

// TableName is subspace's own nftables table; no other table is touched.
const TableName = "subspace"

// nlClient is what the Linux datapaths need from netlink (*netlink.Client).
type nlClient interface {
	CreateWireGuard(name string) error
	DeleteLink(name string) error
	SetLinkMTU(name string, mtu int) error
	SetLinkUp(name string, up bool) error
	AddAddress(name string, p netip.Prefix) error
	AddRoute(name string, r netlink.Route) error
	DeleteRoute(name string, r netlink.Route) error
	ApplyExitTable(name string, spec netlink.ExitSpec) error
	ApplyOutGuard(name string, spec netlink.OutGuardSpec) error
	AddUnreachableRoute(r netlink.Route) error
	DeleteUnreachableRoute(r netlink.Route) error
	ConfigureDevice(name string, cfg netlink.DeviceConfig) error
	SetPresharedKey(name string, peer, psk netlink.Key) error
	Device(name string) (*netlink.Device, error)
	ApplyTable(name string, spec netlink.TableSpec) error
	RenewLease(name string, old, until time.Time) error
	DeleteTable(name string) error
	Generation() (uint32, error)
	RulesetChanges() (<-chan struct{}, error)
	LinkChanges() (<-chan struct{}, error)
	Tables() ([]string, error)
	Links() ([]netlink.Link, error)
	MarkConntrack(match func(netlink.Flow) bool, bits uint32) (int, error)
	UnmarkConntrack(match func(netlink.Flow) bool, bits uint32) (int, error)
	DeleteConntrack(match func(netlink.Flow) bool) (int, error)
	Close() error
}

// openLinux picks kernel WireGuard when it is usable (kernelOK), else the
// userspace device, both on the one netlink client nl. A kernel datapath
// that fails late (the link won't come up, the table is refused) is taken
// away again with the client left open, because the userspace datapath
// that follows uses it: it used to be handed a closed one, and then no
// tunnel came up at all (finding #62).
func openLinux(o Options, nl nlClient, kernelOK bool, newUserspace func(Options, osNet) (Datapath, error)) (Datapath, error) {
	if !o.ForceUserspace && kernelOK {
		k, err := newKernel(nl, o)
		if err == nil {
			return k, nil
		}
		if o.Log != nil {
			o.Log.Warn("kernel WireGuard unavailable; using the userspace datapath", "err", err)
		}
	}
	u, err := newUserspace(o, &linuxNet{nl: nl, guard: true, log: o.Log, fwd: forwarding{marker: o.ForwardFile}})
	if err != nil {
		nl.Close() // nothing else holds it now (closing twice is fine)
		return nil, err
	}
	return u, nil
}

// ---- address/route configuration via rtnetlink (both datapaths) ----

type linuxNet struct {
	nl nlClient
	// guard (userspace datapath): keep the mesh address unreachable from
	// other interfaces with a small nftables table. The userspace filter
	// only sees what comes through the TUN; Linux would answer for the
	// address on any interface. (The kernel datapath's table has the same
	// rule.) Without nf_tables the address is set all the same, and
	// guardErr says that it is not shielded.
	guard bool
	log   *slog.Logger
	// fwd turns IPv4 forwarding on for the exit role and puts it back
	// (exit.go).
	fwd forwarding

	mu   sync.Mutex
	gerr error // why the guard is not in place (nil: it is, or no address yet)
	// The tables as last installed: the guard for ifname and addr, and the
	// exit node's (exit) beside it. gen is the ruleset generation the last
	// of those commits produced, and ok that each moved it by exactly one,
	// so they were this process's commits alone. Like the kernel datapath's
	// table, both are looked at again when the ruleset changes (watchTables)
	// and whenever status asks (checkGuard): a flushed ruleset took them
	// away for good, and status went on saying they were in place (round 8).
	ifname   string
	addr     netip.Addr
	ok       bool
	gen      uint32
	restored int
	closed   bool
	// bridges are the host's own bridges, and guarded those the guard was
	// last installed with.
	bridges bridgeList
	guarded []string
	// swept: what an earlier process may have left of the exit role (its
	// table, forwarding it turned on) was taken away.
	swept bool
	// exit is the exit role this host has (setExit); nil for none.
	exit *exitRole
	// noExitRate: the kernel refused the exit table with a limit on how fast
	// each client opens connections, and took it without; noExitLimit: that
	// on how many each has open, too.
	noExitRate, noExitLimit bool
	// conntrackMax is the file with the size of the host's conntrack table
	// ("": the kernel's; tests replace it).
	conntrackMax string
	// out is the table that keeps this node's traffic in the tunnel while
	// an exit carries it (setExitGuard, outguard.go); nil for none.
	out *outGuard

	signal   guardSignal
	stop     chan struct{} // closed by close: the watch ends
	wake     chan struct{} // the watch's interval changed, or something is owed
	stopOnce sync.Once
	watching sync.WaitGroup
}

func (l *linuxNet) setAddress(ifname string, ip netip.Addr) error {
	bits := 32
	if ip.Is6() {
		bits = 128
	}
	if err := l.nl.AddAddress(ifname, netip.PrefixFrom(ip, bits)); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepExitLocked()
	if l.guard {
		first := !l.addr.IsValid()
		l.ifname, l.addr = ifname, ip
		l.applyTablesLocked(true)
		// The exit table names the address: with another one it is made
		// anew, and nothing is forwarded until it is.
		l.settleExitLocked()
		if first && tableCheckEvery > 0 && !l.closed {
			l.stop, l.wake = make(chan struct{}), make(chan struct{}, 1)
			l.watching.Add(1)
			go l.watchGuard(tableCheckEvery, exitCheckEvery, l.stop, l.wake)
			l.wakeOwedLocked()
		}
	}
	return nil
}

// applyTablesLocked installs the guard table for l.ifname and l.addr, and
// the exit table if this host is an exit node, and records why each is not
// in place, if it is not. l.mu is held.
func (l *linuxNet) applyTablesLocked(warn bool) {
	l.ok = false
	alone := true
	var gen uint32
	// commit applies one table and notes whether the ruleset generation
	// moved by exactly one across it.
	commit := func(apply func() error) error {
		before, berr := l.nl.Generation()
		if err := apply(); err != nil {
			alone = false
			return err
		}
		after, aerr := l.nl.Generation()
		if berr != nil || aerr != nil || after != before+1 {
			alone = false
		}
		gen = after
		return nil
	}
	if l.guard && l.addr.IsValid() {
		l.guarded = l.bridges.look(l.nl, false)
		spec := netlink.TableSpec{Interface: l.ifname, Local: []netip.Addr{l.addr}, HostBridges: l.guarded, GuardOnly: true}
		err := commit(func() error { return l.nl.ApplyTable(TableName, spec) })
		if err != nil {
			if warn && l.log != nil {
				l.log.Warn("could not shield the mesh address from other interfaces (nftables); hosts on the same link as another interface can reach it unfiltered", "err", err)
			}
			err = fmt.Errorf("the mesh address is reachable from other interfaces: no nftables guard: %w", err)
		}
		l.gerr = err
	}
	if x := l.exit; x != nil {
		spec := netlink.ExitSpec{Interface: x.ifname, Local: l.addr, Clients: x.clients, Blocked: x.blocked, Others: x.others, OwnPorts: x.ports}
		var limits exitLimits
		apply := func() error {
			noRate, noLimit := l.noExitRate, l.noExitLimit
			var refused error
			for {
				limits = l.exitLimits()
				spec.PerClientLimit, spec.PerClientRate, spec.PerClientBurst = limits.open, limits.rate, limits.burst
				err := l.nl.ApplyExitTable(ExitTableName, spec)
				if err == nil {
					if refused != nil && l.log != nil {
						l.log.Warn("the kernel refused a limit on the exit clients' connections; the exit goes without it", "missing", l.exitLimitsMissing(), "err", refused)
					}
					return nil
				}
				if refused == nil {
					refused = err
				}
				// As for the kernel datapath's table: a kernel that lacks what
				// a limit needs gets the table without that limit.
				switch {
				case unsupported(err) && !l.noExitRate:
					l.noExitRate = true
				case unsupported(err) && !l.noExitLimit:
					l.noExitLimit = true
				default: // it is not the limits
					l.noExitRate, l.noExitLimit = noRate, noLimit
					return refused
				}
			}
		}
		// Once more if the limits are others afterwards: the first table to
		// use conntrack is what loads it, and its size shows only then.
		for range 2 {
			if x.tableErr = commit(apply); x.tableErr != nil || l.exitLimits() == limits {
				break
			}
		}
	}
	if o := l.out; o != nil {
		o.until = leaseEnd(outGuardLease)
		o.err = commit(func() error { return l.nl.ApplyOutGuard(OutGuardTableName, o.spec()) })
		o.said(l.log)
	}
	l.ok, l.gen = alone, gen
	l.signal.set(l.gerr != nil)
	l.wakeOwedLocked()
}

// exitLimits are the limits on one client of the exit: the connections it may
// have open, and how many it may open a second, beyond burst at once. 0 for
// none.
type exitLimits struct{ open, rate, burst int }

// exitClientRate is how many connections a second one client of an exit may go
// on opening. A heavy web page takes 50 to 100 connections with its lookups, a
// browser that restores a hundred tabs some thousands at once, a package
// manager some tens; over minutes a busy household or an office of thirty comes
// to 10 or 20 a second. What goes on faster than this is a scan, a flood or a
// peer-to-peer swarm.
const exitClientRate = 100

// exitLimits are the limits for the size of the host's conntrack table (n).
//
// Open: as many as a peer of the kernel datapath, but not more than a quarter
// of n, which on a host with half a gigabyte of memory (4096 in all) is as much
// as the limit itself.
//
// Opened: as many again at once, and then exitClientRate a second, but no more
// than keeps the closed ones, which stay in the table for netlink.ClosedFor, to
// a half of n. So one client never has more than three quarters of the table:
// at 65536, what the kernel takes for a host with 1 to 4 GB, it has 31 % at
// most, and at 4096 its rate is 8 a second after a burst of 1024.
func (l *linuxNet) exitLimits() exitLimits {
	path := l.conntrackMax
	if path == "" {
		path = "/proc/sys/net/netfilter/nf_conntrack_max"
	}
	// (Unread, conntrack is not loaded; 0 is no limit.)
	a := exitLimits{perSourceConns, exitClientRate, perSourceConns}
	b, _ := os.ReadFile(path)
	if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 {
		a.open = max(1, min(perSourceConns, n/4))
		a.burst = a.open
		a.rate = max(1, min(exitClientRate, (n/2-a.burst)/int(netlink.ClosedFor/time.Second)))
	}
	if l.noExitRate {
		a.rate, a.burst = 0, 0
	}
	if l.noExitLimit {
		a.open = 0
	}
	return a
}

// exitLimitsMissing names the limits the kernel can't do ("": it does both).
func (l *linuxNet) exitLimitsMissing() string {
	switch {
	case l.noExitLimit:
		return "how many connections a client has open and how fast it opens them (nft_connlimit, nft_limit)"
	case l.noExitRate:
		return "how fast a client opens connections (nft_limit)"
	}
	return ""
}

// watchGuard runs checkGuard when the ruleset, the interfaces or the clock
// changed, until close (watchTables). Where nothing tells, it looks every interval: every,
// or fast while this host is an exit node.
func (l *linuxNet) watchGuard(every, fast time.Duration, stop, wake chan struct{}) {
	defer l.watching.Done()
	watchTables(l.nl, l.log, func() time.Duration {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.exit != nil && fast > 0 && fast < every {
			return fast
		}
		return every
	}, l.checkGuard, &l.bridges, stop, wake)
}

// owedLocked reports whether a table is not in place, or not known to be
// as this process installed it: the watch tries again. l.mu is held.
func (l *linuxNet) owedLocked() bool {
	return !l.ok || l.gerr != nil || (l.exit != nil && l.exit.err != nil) || (l.out != nil && l.out.err != nil)
}

// wakeOwedLocked tells the watch of something owed. l.mu is held.
func (l *linuxNet) wakeOwedLocked() {
	if l.owedLocked() {
		poke(l.wake)
	}
}

// checkGuard installs the guard table, and an exit node's table, again if
// the nftables ruleset or the host's own bridges changed since they were
// installed, or installing one failed, as the kernel datapath's checkTable
// does for its table. Whatever changed the ruleset may have taken the exit
// table with it: from the moment that is seen until the table is in place
// again, the filter passes nothing for exit clients (settleExitLocked).
func (l *linuxNet) checkGuard() tableLook {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.guard || !l.addr.IsValid() || l.closed {
		return tableLook{}
	}
	gen, err := l.nl.Generation()
	if err == nil && l.ok && gen == l.gen && l.out != nil && l.out.err == nil && l.out.leaseDue() {
		// Nothing changed but the time: the out guard's lease moves on, one
		// element of its table.
		until := leaseEnd(outGuardLease)
		if l.nl.RenewLease(OutGuardTableName, l.out.until, until) == nil {
			l.out.until = until
			if after, err := l.nl.Generation(); err == nil && after == gen+1 {
				gen, l.gen = after, after
			}
		} else {
			l.ok = false // installed again whole, below
		}
	}
	if err != nil {
		return tableLook{owed: true}
	}
	bridges := l.bridges.look(l.nl, gen != l.gen)
	if gen == l.gen && slices.Equal(bridges, l.guarded) && !l.owedLocked() {
		return tableLook{}
	}
	if l.exit != nil {
		l.exit.gateLocked(false)
	}
	missing, exitMissing := false, false
	if names, err := l.nl.Tables(); err == nil {
		missing = !slices.Contains(names, TableName)
		exitMissing = l.exit != nil && !slices.Contains(names, ExitTableName)
	}
	failed := l.gerr != nil
	exitFailed := l.exit != nil && l.exit.err != nil
	l.applyTablesLocked(false)
	switch {
	case l.gerr != nil && !failed && l.log != nil:
		l.log.Error("the nftables ruleset changed and the mesh address guard could not be installed again; hosts on the same link as another interface can reach the mesh address unfiltered", "err", l.gerr)
	case l.gerr == nil && missing:
		l.restored++
		if l.log != nil {
			l.log.Warn("another program removed the nftables guard table (a flushed ruleset?); it is installed again", "times", l.restored)
		}
	}
	if x := l.exit; x != nil {
		l.settleExitLocked()
		switch {
		case x.err != nil && !exitFailed && l.log != nil:
			l.log.Error("the nftables ruleset changed and the exit node's table could not be installed again; nothing is forwarded for the exit's clients until it is", "err", x.err)
		case x.err == nil && exitMissing:
			x.restored++
			if l.log != nil {
				l.log.Warn("another program removed the exit node's nftables table (a flushed ruleset?); it is installed again", "times", x.restored)
			}
		}
	}
	return tableLook{changed: true, owed: l.owedLocked()}
}

// guardErr looks at the guard table first (checkGuard), so status never
// reports a guard another program removed as in place.
func (l *linuxNet) guardErr() error {
	l.checkGuard()
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.gerr
}

func (l *linuxNet) guardChanges() <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.signal.changes()
}

func (l *linuxNet) addRoute(ifname string, p netip.Prefix) error {
	return l.nl.AddRoute(ifname, netlink.Route{Dst: p})
}

func (l *linuxNet) deleteRoute(ifname string, p netip.Prefix) error {
	return l.nl.DeleteRoute(ifname, netlink.Route{Dst: p})
}

// addBackstop adds an unreachable route to p beneath the interface's own
// (backstopMetric): it is not used while the interface is there, and
// stays when the interface goes.
func (l *linuxNet) addBackstop(p netip.Prefix) error {
	return l.nl.AddUnreachableRoute(netlink.Route{Dst: p, Metric: backstopMetric})
}

func (l *linuxNet) removeBackstop(p netip.Prefix) error {
	return l.nl.DeleteUnreachableRoute(netlink.Route{Dst: p, Metric: backstopMetric})
}

func (l *linuxNet) up(ifname string) error {
	if err := l.nl.SetLinkMTU(ifname, wireguard.DefaultMTU); err != nil {
		return err
	}
	return l.nl.SetLinkUp(ifname, true)
}

func (l *linuxNet) close(string) {
	l.mu.Lock()
	l.closed = true
	stop := l.stop
	l.mu.Unlock()
	if stop != nil {
		l.stopOnce.Do(func() { close(stop) })
	}
	l.watching.Wait()
	// The exit role ends with the process: its table goes, and forwarding
	// is as it was before.
	l.mu.Lock()
	if err := l.endExitLocked(); err != nil && l.log != nil {
		l.log.Warn("ending the exit node role", "err", err)
	}
	if l.out != nil {
		l.out = nil
		l.nl.DeleteTable(OutGuardTableName)
	}
	l.mu.Unlock()
	if l.guard {
		l.nl.DeleteTable(TableName)
	}
	l.nl.Close()
}

// ---- kernel WireGuard + nftables ----

type kernel struct {
	nl   nlClient
	net  *linuxNet
	name string
	port uint16
	log  *slog.Logger

	routes routes

	// configured holds the peers this process has configured and not yet
	// seen removed (pmu). Peers that left are removed from it as well as
	// from what the device reports, so a device that can't be read doesn't
	// leave them configured (finding #112). peers are the current peers as
	// they were last set, each with the pre-shared key it has now: what a
	// peer is configured from again when its sessions are dropped
	// (DropSessions).
	pmu        sync.Mutex
	configured map[netlink.Key]bool
	peers      map[netlink.Key]Peer

	// The inbound policy's inputs (fmu): rules, the node's own address,
	// and every source prefix ever configured for a peer in this session
	// (conntrack entries from those are re-judged on policy changes).
	fmu     sync.Mutex
	rules   []api.InboundRule
	local   netip.Addr
	sources map[netip.Prefix]bool
	// holders is the peer that has each mesh address, or had it last, and
	// passedOn are the addresses that went from one peer to another: a deleted
	// node's is given to a new one after a while. A connection may outlive
	// that (conntrack keeps a silent one for five days), and must not become
	// the new one's: passOnLocked cuts it, and restoreLocked leaves it cut.
	holders  map[netip.Addr]netlink.Key
	passedOn map[netip.Addr]bool
	// cutBefore are the connections that were cut when this process first
	// looked (nil until then). An earlier one did that, and who had the
	// address then isn't known here: restoreLocked leaves them cut, too.
	cutBefore map[netlink.Flow]bool
	// peerAddrs are the current peers' addresses, sorted: ICMP errors are
	// accepted only from the far end of the connection they are about.
	peerAddrs []netip.Addr
	// lease is how long the table passes traffic without being renewed
	// (0: for good), and leaseUntil when the table's lease ends. The watch
	// renews it (checkTable); a daemon that died stops renewing it.
	lease      time.Duration
	leaseUntil time.Time
	// bridges are the host's own bridges (tableSpec).
	bridges bridgeList
	// noExtras: the kernel refused the per-source limit or the lease
	// (an old kernel), and the table goes without them.
	noExtras bool
	// recheck: the rules changed, or a peer source appeared, and the
	// connections the rules don't allow have not been cut yet (SetInbound).
	// gapCut: the same cut, owed because the table was gone for a while
	// (checkTable), which the table check itself tries until it is done.
	recheck bool
	gapCut  bool
	// The table as this process last installed it, and the ruleset
	// generation that commit produced (applyLocked). tableErr is why the
	// table for the current rules and address is not in place.
	applied    *netlink.TableSpec
	appliedGen uint32
	tableErr   error
	// restored counts the times the table was found removed by another
	// program and installed again (checkTable); closed: Close was called.
	restored int
	closed   bool
	signal   guardSignal

	stop     chan struct{} // closed by Close: the table watch ends
	wake     chan struct{} // something is owed that the watch is to try again
	stopOnce sync.Once
	watching sync.WaitGroup
}

// tableCheckEvery is how often the kernel datapath looks whether another
// program changed the nftables ruleset since its own last commit, and
// installs its table again if so (0: never), where nothing tells it when to
// look, and how soon it tries again what failed (watchTables). A flushed
// ruleset ("nft flush ruleset", a reload of nftables.service) takes the
// table with it, and with no table every peer reaches every port; the next
// map could be hours away.
var tableCheckEvery = 3 * time.Second

const (
	// DefaultLease is how long the kernel datapath's policy table goes on
	// passing traffic through the interface after its daemon last renewed
	// it (Options.Lease). Kernel WireGuard and the table outlive the
	// process: a daemon that died and was not started again (a unit that
	// gave up restarting) used to leave every peer able to reach the node
	// with its old keys and old rules, with no one to apply revocations.
	DefaultLease = 10 * time.Minute
	// leaseRenewEvery is how often the lease is renewed: it is renewed
	// once less than lease-leaseRenewEvery of it is left, or more than
	// lease+leaseRenewEvery (the clock was set back).
	leaseRenewEvery = time.Minute
	// perSourceConns is how many connections one peer address may have
	// open through the kernel datapath, and one client through an exit node: the userspace filter's per-peer
	// share of its flow table, applied to the kernel's conntrack table,
	// which one peer with one open port could otherwise fill.
	perSourceConns = 4096
	// backstopMetric is the metric of the unreachable routes beneath the
	// interface's routes to the mesh ranges (routes.backstop).
	backstopMetric = 1<<31 - 1
)

func newKernel(nl nlClient, o Options) (*kernel, error) {
	if err := nl.CreateWireGuard(o.Interface); err != nil {
		if !errors.Is(err, syscall.EEXIST) {
			return nil, err
		}
		// A leftover from an unclean exit: replace it.
		nl.DeleteLink(o.Interface)
		if err := nl.CreateWireGuard(o.Interface); err != nil {
			return nil, err
		}
	}
	priv := netlink.Key(o.Private)
	port := o.Port
	if err := nl.ConfigureDevice(o.Interface, netlink.DeviceConfig{PrivateKey: &priv, ListenPort: &port, ReplacePeers: true}); err != nil {
		nl.DeleteLink(o.Interface)
		return nil, err
	}
	k := &kernel{nl: nl, net: &linuxNet{nl: nl, log: o.Log, fwd: forwarding{marker: o.ForwardFile}}, name: o.Interface, port: o.Port, log: o.Log,
		configured: map[netlink.Key]bool{}, sources: map[netip.Prefix]bool{},
		holders: map[netip.Addr]netlink.Key{}, passedOn: map[netip.Addr]bool{}, stop: make(chan struct{}), wake: make(chan struct{}, 1)}
	switch {
	case o.Lease == 0:
		k.lease = DefaultLease
	case o.Lease > 0:
		k.lease = o.Lease
	}
	if err := k.net.up(o.Interface); err != nil {
		k.remove()
		return nil, err
	}
	// Until the first map arrives, nothing new is admitted.
	if err := k.SetInbound(nil); err != nil {
		k.remove()
		return nil, fmt.Errorf("nftables: %w", err)
	}
	if tableCheckEvery > 0 {
		k.watching.Add(1)
		go k.watchTable(tableCheckEvery)
	}
	return k, nil
}

// watchTable runs checkTable when the ruleset, the interfaces or the clock
// changed, until Close (watchTables); every interval where nothing tells.
func (k *kernel) watchTable(every time.Duration) {
	defer k.watching.Done()
	watchTables(k.nl, k.log, func() time.Duration { return every }, k.checkTable, &k.bridges, k.stop, k.wake)
}

// owedLocked reports whether the table is not in place, or not known to be
// as this process installed it, or a cut has not been done: the watch tries
// again. k.fmu is held.
func (k *kernel) owedLocked() bool { return k.applied == nil || k.tableErr != nil || k.gapCut }

// checkTable installs the policy table again if the nftables ruleset or
// the host's own bridges changed since this process last committed it, or
// the last attempt failed. Most changes are other programs' commits to
// their own tables, and installing an unchanged table again is harmless; a
// table that is gone is logged, and counted for status, and the connections
// opened while it was gone are judged by the rules again.
func (k *kernel) checkTable() tableLook {
	k.fmu.Lock()
	defer k.fmu.Unlock()
	if k.closed {
		return tableLook{}
	}
	gen, err := k.nl.Generation()
	if err != nil {
		return tableLook{owed: true}
	}
	bridges := k.bridges.look(k.nl, gen != k.appliedGen)
	if k.applied != nil && gen == k.appliedGen && k.tableErr == nil && slices.Equal(bridges, k.applied.HostBridges) {
		if k.leaseDue() {
			k.renewLeaseLocked(gen)
		}
		if k.gapCut {
			k.cutAfterGapLocked()
		}
		return tableLook{owed: k.owedLocked()}
	}
	missing, known := false, false
	if names, err := k.nl.Tables(); err == nil {
		missing, known = !slices.Contains(names, TableName), true
	}
	failed := k.tableErr != nil
	if err := k.applyLocked(); err != nil {
		if !failed && k.log != nil {
			k.log.Error("the nftables ruleset changed and the policy table could not be installed again; peers may reach every port", "err", err)
		}
		return tableLook{changed: true, owed: true}
	}
	if missing {
		k.restored++
		if k.log != nil {
			k.log.Warn("another program removed the nftables policy table (a flushed ruleset?); it is installed again", "times", k.restored)
		}
	}
	// While the table was gone every peer could open a connection to any
	// port, and the restored table passes established connections: cut
	// what the rules don't allow, as a change of rules does.
	if missing || failed || !known || k.gapCut {
		k.cutAfterGapLocked()
	}
	return tableLook{changed: true, owed: k.owedLocked()}
}

// cutAfterGapLocked does the cut SetInbound does on a change of rules
// (recheckLocked), and that of what the kernel took up in the gap
// (forgetTakenUpLocked), for checkTable, which has no caller to return an
// error to: a cut that fails stays owed, and the next look tries again.
// k.fmu is held.
func (k *kernel) cutAfterGapLocked() {
	k.recheck = true
	err := k.recheckLocked()
	if err == nil {
		err = k.forgetTakenUpLocked()
	}
	if err != nil {
		if !k.gapCut && k.log != nil {
			k.log.Warn("cutting the connections opened while the policy table was gone failed; trying again", "err", err)
		}
		k.gapCut = true
		return
	}
	k.gapCut = false
}

func (k *kernel) Kind() string      { return "kernel" }
func (k *kernel) Interface() string { return k.name }
func (k *kernel) Port() uint16      { return k.port }

// SetAddress assigns the mesh address and re-applies the inbound policy,
// which admits new connections only to it.
func (k *kernel) SetAddress(ip netip.Addr) error {
	if err := k.net.setAddress(k.name, ip); err != nil {
		return err
	}
	k.fmu.Lock()
	defer k.fmu.Unlock()
	old := k.local
	k.local = ip
	if err := k.applyLocked(); err != nil {
		return err
	}
	if old.IsValid() && old != ip {
		k.flushLocked(func(f netlink.Flow) bool { return f.Dst.Addr() == old })
	}
	return nil
}

// GuardErr: the policy table holds the rule that keeps the mesh address
// off the other interfaces, so the address is shielded while the table for
// it is in place.
//
// The table is looked at again on every call (checkTable), so status never
// reports a table another program removed as in place.
func (k *kernel) GuardErr() error {
	k.checkTable()
	k.fmu.Lock()
	defer k.fmu.Unlock()
	if k.tableErr != nil {
		return fmt.Errorf("the mesh address is reachable from other interfaces: the nftables table is not in place: %w", k.tableErr)
	}
	return nil
}

// GuardChanges tells when the table was lost or is in place again.
func (k *kernel) GuardChanges() <-chan struct{} {
	k.fmu.Lock()
	defer k.fmu.Unlock()
	return k.signal.changes()
}

// TableRestored is how many times another program removed the policy
// table and it was installed again.
func (k *kernel) TableRestored() int {
	k.fmu.Lock()
	defer k.fmu.Unlock()
	return k.restored
}

func (k *kernel) SetEndpoint(peer wireguard.PublicKey, ep netip.AddrPort) error {
	return k.nl.ConfigureDevice(k.name, netlink.DeviceConfig{Peers: []netlink.PeerConfig{
		{PublicKey: netlink.Key(peer), UpdateOnly: true, Endpoint: ep}}})
}

// SetPeers updates the kernel peer set by difference: peers that are gone
// are removed, existing peers are updated in place (their live sessions
// survive), and an existing peer's endpoint is only overwritten when it has
// no recent handshake, so endpoints learned by roaming (e.g. behind NAT)
// aren't clobbered by the map's guess.
//
// A device that can't be read is an error the caller gets (and should try
// again on): it used to mean, silently, that no peer was removed, so a
// revoked peer stayed configured until some later map (finding #112). The
// peers this process configured are removed all the same, from its own
// record, and the wanted ones are still set.
func (k *kernel) SetPeers(peers []Peer) error {
	k.pmu.Lock()
	defer k.pmu.Unlock()
	cur := map[netlink.Key]netlink.Peer{}
	d, readErr := k.nl.Device(k.name)
	if readErr == nil {
		for _, p := range d.Peers {
			cur[p.PublicKey] = p
		}
	} else {
		readErr = fmt.Errorf("reading the peers of %s: %w", k.name, readErr)
	}
	cfg := netlink.DeviceConfig{}
	var want []netip.Prefix
	keep := map[netlink.Key]bool{}
	k.peers = make(map[netlink.Key]Peer, len(peers))
	for _, p := range peers {
		key := netlink.Key(p.PublicKey)
		keep[key] = true
		p.PSK = nonZeroPSK(p.PSK)
		k.peers[key] = p
		psk := netlink.Key(p.PSK)
		ka := p.Keepalive
		pc := netlink.PeerConfig{PublicKey: key, PresharedKey: &psk, PersistentKeepalive: &ka,
			ReplaceAllowedIPs: true, AllowedIPs: p.AllowedIPs}
		// An endpoint the kernel can't take (one with a zone) is left out:
		// the peer is configured without one. So is the endpoint of a peer
		// that is configured already while the device can't be read: what
		// it has may be one it roamed to.
		old, exists := cur[key]
		stale := !exists || old.LastHandshake.IsZero() || time.Since(old.LastHandshake) > 3*time.Minute || !old.Endpoint.IsValid()
		if readErr != nil && k.configured[key] {
			stale = false
		}
		if stale && p.Endpoint.Addr().Zone() == "" && !p.Endpoint.Addr().IsUnspecified() {
			pc.Endpoint = p.Endpoint
		}
		cfg.Peers = append(cfg.Peers, pc)
		for _, a := range p.AllowedIPs {
			if a.Bits() > 0 { // never a default route into the tunnel
				want = append(want, a)
			}
		}
	}
	gone := map[netlink.Key]bool{}
	for key := range cur {
		gone[key] = !keep[key]
	}
	for key := range k.configured {
		gone[key] = !keep[key]
	}
	for key, remove := range gone {
		if remove {
			cfg.Peers = append(cfg.Peers, netlink.PeerConfig{PublicKey: key, Remove: true})
		}
	}
	// Recorded before they are set: a peer the kernel then refuses is
	// harmless in the record (removing one that isn't there is no error),
	// and one that was set must never be missing from it.
	for key := range keep {
		k.configured[key] = true
	}
	k.fmu.Lock()
	passErr := k.passOnLocked(peers) // before the new one can send
	k.fmu.Unlock()
	var cfgErr error
	if len(cfg.Peers) > 0 {
		if err := k.nl.ConfigureDevice(k.name, cfg); err != nil {
			// One peer the kernel refuses must not keep every other change
			// from applying (finding #30: removals of revoked peers stopped
			// there). Apply them one by one and go on.
			cfgErr = err
			for _, pc := range cfg.Peers {
				err := k.nl.ConfigureDevice(k.name, netlink.DeviceConfig{Peers: []netlink.PeerConfig{pc}})
				if err != nil && k.log != nil {
					k.log.Warn("configure peer", "peer", wireguard.PublicKey(pc.PublicKey).String(), "remove", pc.Remove, "err", err)
				}
				if err == nil && pc.Remove {
					delete(k.configured, pc.PublicKey)
				}
			}
		} else {
			for key, remove := range gone {
				if remove {
					delete(k.configured, key)
				}
			}
		}
	}
	k.fmu.Lock()
	for _, p := range want {
		if !k.sources[p] {
			// A source this process hasn't judged yet: conntrack may hold
			// its connections from before a restart, admitted by rules that
			// may be gone. The next SetInbound checks them against its own.
			k.sources[p], k.recheck = true, true
		}
	}
	var tableErr error
	if addrs := peerAddrs(want); !slices.Equal(addrs, k.peerAddrs) {
		k.peerAddrs = addrs
		if err := k.applyLocked(); err != nil {
			tableErr = fmt.Errorf("nftables: %w", err)
		}
	}
	k.fmu.Unlock()
	return joinErrors(readErr, passErr, cfgErr, tableErr, k.routes.add(k.net, k.name, peerRoutes, want))
}

// passOnLocked records who has which mesh address, and cuts the connections
// opened from one that goes from one peer to another: they are the former
// one's. k.fmu is held.
func (k *kernel) passOnLocked(peers []Peer) error {
	now, passed := map[netip.Addr]netlink.Key{}, map[netip.Addr]bool{}
	for _, p := range peers {
		for _, a := range peerAddrs(p.AllowedIPs) {
			now[a] = netlink.Key(p.PublicKey)
			if h, ok := k.holders[a]; ok && h != now[a] {
				passed[a], k.passedOn[a] = true, true
			}
		}
	}
	if len(passed) > 0 {
		if err := k.flushLocked(func(f netlink.Flow) bool { return passed[f.Src.Addr()] }); err != nil {
			return err // (the holders stay as they were: the next call tries again)
		}
	}
	maps.Copy(k.holders, now)
	return nil
}

// peerAddrs are the addresses of allowed IPs that are one address, sorted
// and without repeats: the peers' mesh addresses.
func peerAddrs(allowed []netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for _, p := range allowed {
		if p.IsSingleIP() && !p.Addr().Is4In6() && p.Addr().Zone() == "" {
			out = append(out, p.Addr())
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(out)
}

// SetMeshRanges adds routes to the WireGuard interface; the kernel refuses
// packets to an address no peer has (ENOKEY). Beneath them go unreachable
// routes that outlive the interface (routes.backstop).
func (k *kernel) SetMeshRanges(ranges []netip.Prefix) error {
	err := k.routes.add(k.net, k.name, rangeRoutes, ranges)
	k.routes.backstop(k.net, ranges, k.log)
	return err
}

func (k *kernel) FailedRoutes() []*RouteError { return k.routes.failures() }

func (k *kernel) RemoveBackstops() error { return k.routes.removeBackstops(k.net) }

// SetPSK updates only this peer's PSK; the kernel uses it from the next
// handshake (at most RekeyAfterTime later while traffic flows).
func (k *kernel) SetPSK(peer wireguard.PublicKey, psk wireguard.PresharedKey, _ bool) error {
	psk = nonZeroPSK(psk)
	k.pmu.Lock()
	defer k.pmu.Unlock()
	if p, ok := k.peers[netlink.Key(peer)]; ok {
		p.PSK = psk
		k.peers[netlink.Key(peer)] = p
	}
	return k.nl.SetPresharedKey(k.name, netlink.Key(peer), netlink.Key(psk))
}

// DropSessions ends the kernel's sessions with a peer. WireGuard's netlink
// interface has no call for that, so the peer is removed, which discards
// its sessions, and configured again as it was: its allowed IPs, its
// keepalive, the pre-shared key it has now and the endpoint the kernel was
// sending to (it may have roamed there). Its counters start over.
func (k *kernel) DropSessions(peer wireguard.PublicKey) error {
	k.pmu.Lock()
	defer k.pmu.Unlock()
	key := netlink.Key(peer)
	p, ok := k.peers[key]
	if !ok {
		return nil
	}
	ep := p.Endpoint
	if d, err := k.nl.Device(k.name); err == nil {
		for _, kp := range d.Peers {
			if kp.PublicKey == key && kp.Endpoint.IsValid() {
				ep = kp.Endpoint
			}
		}
	}
	if err := k.nl.ConfigureDevice(k.name, netlink.DeviceConfig{Peers: []netlink.PeerConfig{{PublicKey: key, Remove: true}}}); err != nil {
		return fmt.Errorf("removing peer %s to end its sessions: %w", peer, err)
	}
	psk, ka := netlink.Key(p.PSK), p.Keepalive
	pc := netlink.PeerConfig{PublicKey: key, PresharedKey: &psk, PersistentKeepalive: &ka, ReplaceAllowedIPs: true, AllowedIPs: p.AllowedIPs}
	if ep.IsValid() && ep.Addr().Zone() == "" && !ep.Addr().IsUnspecified() {
		pc.Endpoint = ep
	}
	if err := k.nl.ConfigureDevice(k.name, netlink.DeviceConfig{Peers: []netlink.PeerConfig{pc}}); err != nil {
		// Gone from the device, and still a peer: the next SetPeers
		// configures it (the caller applies its map again on an error).
		delete(k.configured, key)
		return fmt.Errorf("configuring peer %s again after ending its sessions: %w", peer, err)
	}
	return nil
}

// DropStaleSessions: the kernel ends its sessions by its own clock, which
// counts the time asleep.
func (k *kernel) DropStaleSessions() int { return 0 }

// SetInbound replaces the nftables policy and, if the rules changed or a
// peer source is new to this process (SetPeers), cuts the connections
// peers opened that the rules don't allow: otherwise conntrack's
// "established" would keep them passing, across a daemon restart too. The
// cut stays owed until it has been done: if the table or conntrack fails
// now, the next call (with the same rules, so no change in sight) does it.
func (k *kernel) SetInbound(rules []api.InboundRule) error {
	k.fmu.Lock()
	defer k.fmu.Unlock()
	if !reflect.DeepEqual(k.rules, rules) {
		k.recheck = true
	}
	k.rules = rules
	if err := k.applyLocked(); err != nil {
		return err
	}
	return k.recheckLocked()
}

// recheckLocked does the cut SetInbound owes (k.recheck): the connections
// peers opened that the table would not admit. It admits a peer's new
// connection only to this node's mesh address, on a port k.rules allow; one
// to another address of the host, or through the host to somewhere else,
// can only have been opened while no table stood in the way (a flushed
// ruleset, a daemon not yet started), and is cut like one the rules stopped
// allowing. One that was cut and that the rules allow again goes on, as in
// the userspace filter (filter.SetRules). k.fmu is held.
func (k *kernel) recheckLocked() error {
	if k.recheck && k.local.IsValid() {
		if k.cutBefore == nil {
			before := map[netlink.Flow]bool{}
			if _, err := k.nl.UnmarkConntrack(func(f netlink.Flow) bool { before[f] = true; return false }, netlink.CutMark); err != nil {
				return fmt.Errorf("conntrack: %w", err)
			}
			k.cutBefore = before
		}
		rules, local := k.rules, k.local
		admitted := func(f netlink.Flow) bool {
			return f.Dst.Addr() == local && filter.Allows(rules, f.Proto, f.Src.Addr(), f.Dst.Port())
		}
		if err := k.flushLocked(func(f netlink.Flow) bool { return !admitted(f) }); err != nil {
			return err
		}
		if err := k.restoreLocked(admitted); err != nil {
			return err
		}
	}
	k.recheck = false
	return nil
}

// forgetTakenUpLocked deletes the conntrack entries towards the mesh that may
// be about a connection a peer opened while the policy table was gone. The
// kernel tracks nothing while no table asks it to; when one does again it
// makes an entry of the next packet it sees, and if that is the host's answer,
// the entry says that the host opened the connection. For TCP conntrack says
// which entries began in the middle; for anything else there is no telling.
//
// Deleted, not marked as cut, because the host may have opened it after all.
// The host's next TCP packet can't bring the entry back (netlink.TableSpec), so
// a TCP connection goes on only if the rules admit the peer's next packet; the
// host's own UDP flows go on with its next datagram. k.fmu is held.
func (k *kernel) forgetTakenUpLocked() error {
	n, err := k.nl.DeleteConntrack(func(f netlink.Flow) bool {
		return (f.MidStream || f.Proto != netlink.ProtoTCP) && !k.meshSourceLocked(f.Src.Addr()) && k.meshSourceLocked(f.Dst.Addr())
	})
	if n > 0 && k.log != nil {
		k.log.Info("forgot connections to peers that the kernel took up while the policy table was gone", "count", n)
	}
	if err != nil {
		return fmt.Errorf("conntrack: %w", err)
	}
	return nil
}

// meshSourceLocked reports whether a is a peer's: in a prefix some peer has
// had, and not this node's own address. k.fmu is held.
func (k *kernel) meshSourceLocked(a netip.Addr) bool {
	if a == k.local {
		return false
	}
	for p := range k.sources {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// flushLocked cuts the connections opened from a mesh source (a prefix some
// peer has had) that match: their conntrack entries are marked, and the
// table drops marked entries in both directions (netlink.TableSpec). If the
// kernel can't mark (no conntrack marks), they are deleted instead, which
// cuts them only until this node's next packet on them. k.fmu is held.
func (k *kernel) flushLocked(match func(netlink.Flow) bool) error {
	sel := func(f netlink.Flow) bool { return k.meshSourceLocked(f.Src.Addr()) && match(f) }
	n, err := k.nl.MarkConntrack(sel, netlink.CutMark)
	if err != nil {
		if k.log != nil {
			k.log.Warn("marking cut connections failed; deleting their conntrack entries instead", "err", err)
		}
		var d int
		d, err = k.nl.DeleteConntrack(sel)
		n += d
	}
	if n > 0 && k.log != nil {
		k.log.Info("cut connections the inbound policy no longer allows", "count", n)
	}
	if err != nil {
		return fmt.Errorf("conntrack: %w", err)
	}
	return nil
}

// restoreLocked takes the mark of a cut (flushLocked) off the connections
// opened from a mesh source that match, unless the source has been another
// peer's (passOnLocked) or may have been (cutBefore). Left on, it would hold
// for as long as either end goes on sending: a UDP socket that is kept, a TCP
// client that always comes from the same port. k.fmu is held.
func (k *kernel) restoreLocked(match func(netlink.Flow) bool) error {
	n, err := k.nl.UnmarkConntrack(func(f netlink.Flow) bool {
		return k.meshSourceLocked(f.Src.Addr()) && !k.passedOn[f.Src.Addr()] && !k.cutBefore[f] && match(f)
	}, netlink.CutMark)
	if n > 0 && k.log != nil {
		k.log.Info("connections that had been cut go on: the inbound policy allows them again", "count", n)
	}
	if err != nil {
		return fmt.Errorf("conntrack: %w", err)
	}
	return nil
}

// applyLocked installs the nftables policy for k.rules and k.local, unless
// the table in the kernel is already that one. Every map used to replace
// the table, and most maps change nothing in it.
//
// "Already that one" takes more than this process's memory of what it
// installed: another program may have flushed the ruleset since, and with
// no table every peer reaches every port. So the kernel's ruleset
// generation is compared as well. It moves on by one with every commit to
// any table: equal to the one this process's own commit produced, nothing
// has changed anywhere. A commit only counts as "ours alone" if the
// generation moved by exactly one across it; otherwise, or when the
// generation can't be read, nothing is remembered and the next call
// applies again. k.fmu is held.
func (k *kernel) applyLocked() error {
	defer func() {
		k.signal.set(k.tableErr != nil)
		if k.owedLocked() {
			poke(k.wake)
		}
	}()
	if k.leaseDue() {
		k.leaseUntil = leaseEnd(k.lease)
	}
	spec := k.tableSpec()
	before, berr := k.nl.Generation()
	if berr == nil && k.applied != nil && before == k.appliedGen && reflect.DeepEqual(spec, *k.applied) {
		return nil
	}
	k.applied = nil
	err := k.nl.ApplyTable(TableName, spec)
	if err != nil && !k.noExtras && (spec.PerSourceLimit > 0 || !spec.Expires.IsZero()) && unsupported(err) {
		// A kernel without connlimit or meta time (before 5.4): the
		// table goes without the per-source limit and the lease rather
		// than not at all.
		k.noExtras = true
		basic := k.tableSpec()
		before, berr = k.nl.Generation()
		if k.nl.ApplyTable(TableName, basic) == nil {
			if k.log != nil {
				k.log.Warn("the kernel refused the per-peer connection limit or the table's lease; the nftables policy goes without them", "err", err)
			}
			spec, err = basic, nil
		} else {
			k.noExtras = false
		}
	}
	if err != nil {
		k.tableErr = err
		return err
	}
	k.tableErr = nil
	if after, err := k.nl.Generation(); berr == nil && err == nil && after == before+1 {
		k.applied, k.appliedGen = &spec, after
	}
	return nil
}

// unsupported reports whether err is how the kernel refuses an nftables
// expression it doesn't have.
func unsupported(err error) bool {
	return errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.EINVAL)
}

// leaseEnd is when a lease of d that starts now ends, by the wall clock
// (the kernel's meta time), to the second.
func leaseEnd(d time.Duration) time.Time {
	return time.Now().Add(d).Round(0).Truncate(time.Second)
}

// leaseDue reports whether the table's lease is to be renewed: less than
// lease-leaseRenewEvery of it is left, or more than lease+leaseRenewEvery
// (the clock was set back). k.fmu is held.
func (k *kernel) leaseDue() bool {
	if k.lease <= 0 || k.noExtras {
		return false
	}
	left := time.Until(k.leaseUntil)
	return k.leaseUntil.IsZero() || left < k.lease-leaseRenewEvery || left > k.lease+leaseRenewEvery
}

// renewLeaseLocked renews the lease of the table that is in place as this
// process installed it (gen is the ruleset generation now): one element of
// the table changes, and the per-source connection counts stay. If that
// fails, the table is installed again whole. k.fmu is held.
func (k *kernel) renewLeaseLocked(gen uint32) {
	until := leaseEnd(k.lease)
	if err := k.nl.RenewLease(TableName, k.leaseUntil, until); err != nil {
		k.leaseUntil = until
		k.applied = nil
		if err := k.applyLocked(); err != nil && k.log != nil {
			k.log.Error("the nftables policy table's lease could not be renewed; traffic through the tunnel stops when it ends", "err", err)
		}
		return
	}
	k.leaseUntil = until
	spec := *k.applied
	spec.Expires = until
	k.applied = nil
	if after, err := k.nl.Generation(); err == nil && after == gen+1 {
		k.applied, k.appliedGen = &spec, after
	}
}

// tableSpec is the policy table for k.rules and k.local. k.fmu is held.
func (k *kernel) tableSpec() netlink.TableSpec {
	spec := netlink.TableSpec{Interface: k.name, Peers: k.peerAddrs}
	if k.local.IsValid() {
		spec.Local = []netip.Addr{k.local}
		spec.HostBridges = k.bridges.look(k.nl, false)
	}
	if !k.noExtras {
		spec.PerSourceLimit = perSourceConns
		if k.lease > 0 {
			spec.Expires = k.leaseUntil
		}
	}
	for i, r := range k.rules {
		v4 := netlink.Set{Name: fmt.Sprintf("r%d4", i), Family: netlink.IPv4}
		v6 := netlink.Set{Name: fmt.Sprintf("r%d6", i), Family: netlink.IPv6}
		for _, s := range r.Sources {
			if s.Addr().Is4() {
				v4.Prefixes = append(v4.Prefixes, s)
			} else {
				v6.Prefixes = append(v6.Prefixes, s)
			}
		}
		for _, set := range []netlink.Set{v4, v6} {
			if len(set.Prefixes) == 0 {
				continue
			}
			spec.Sets = append(spec.Sets, set)
			var tcp, udp []netlink.PortRange
			for _, p := range r.Ports {
				pr := netlink.PortRange{From: p.From, To: p.To}
				if p.Proto == "tcp" {
					tcp = append(tcp, pr)
				} else if p.Proto == "udp" {
					udp = append(udp, pr)
				}
			}
			if len(tcp) > 0 {
				spec.Allow = append(spec.Allow, netlink.Allow{Source: set.Name, Proto: netlink.ProtoTCP, Ports: tcp})
			}
			if len(udp) > 0 {
				spec.Allow = append(spec.Allow, netlink.Allow{Source: set.Name, Proto: netlink.ProtoUDP, Ports: udp})
			}
			icmp := netlink.ProtoICMP
			if set.Family == netlink.IPv6 {
				icmp = netlink.ProtoICMPv6
			}
			spec.Allow = append(spec.Allow, netlink.Allow{Source: set.Name, Proto: icmp})
		}
	}
	return spec
}

func (k *kernel) Stats() map[wireguard.PublicKey]Stats {
	out := map[wireguard.PublicKey]Stats{}
	d, err := k.nl.Device(k.name)
	if err != nil {
		return out
	}
	for _, p := range d.Peers {
		out[wireguard.PublicKey(p.PublicKey)] = Stats{Endpoint: p.Endpoint, LastHandshake: p.LastHandshake, RxBytes: p.RxBytes, TxBytes: p.TxBytes}
	}
	return out
}

// remove takes the interface and the table away. The link first: with the
// table gone and the link still up, peers would have a moment with no
// policy at all. The netlink client stays open.
func (k *kernel) remove() {
	k.nl.DeleteLink(k.name)
	k.nl.DeleteTable(TableName)
}

func (k *kernel) Close() error {
	k.stopOnce.Do(func() { close(k.stop) })
	k.watching.Wait()
	k.fmu.Lock()
	k.closed = true
	k.fmu.Unlock()
	k.remove()
	k.nl.Close()
	return nil
}
