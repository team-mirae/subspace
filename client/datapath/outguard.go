// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/team-mirae/subspace/client/bypass"
	"github.com/team-mirae/subspace/client/filter"
	"github.com/team-mirae/subspace/client/netlink"
)

// OutGuardTableName is the nftables table that keeps a node's traffic in
// the tunnel while an exit node carries it (netlink.OutGuardSpec).
const OutGuardTableName = "subspace_out"

const (
	// outGuardLease is how long the table goes on dropping after its
	// daemon last renewed it: a daemon that died (and with it the routes
	// into the tunnel) must not leave the host without the internet.
	outGuardLease = 10 * time.Minute
	// outGuardRenewEvery is how often the lease is renewed.
	outGuardRenewEvery = time.Minute
)

// exitGuard is an osNet that can hold a node's traffic to its tunnel while
// an exit node carries it: routes into the tunnel alone do not, since any
// more specific route wins, and the network the node is on can hand it
// such routes (DHCP option 121, IPv6 router advertisements; round 11).
type exitGuard interface {
	// setExitGuard puts the guard in place for the tunnel ifname and the
	// mesh's ranges (on), or takes it away. It is called again while on,
	// and does nothing where nothing changed.
	setExitGuard(ifname string, mesh []netip.Prefix, on bool) error
}

// outGuard is the Linux guard as last asked for (linuxNet.out).
type outGuard struct {
	ifname string
	mesh   []netip.Prefix
	until  time.Time // the lease of the table as installed
	err    error     // why the table is not in place
	told   string    // the last err logged
}

func (o *outGuard) spec() netlink.OutGuardSpec {
	return netlink.OutGuardSpec{Interface: o.ifname, Mark: bypass.Mark, Mesh: o.mesh, Local: filter.OffInternet(), Expires: o.until}
}

// leaseDue reports whether the table's lease is to be renewed, as the
// kernel datapath's is (kernel.leaseDue).
func (o *outGuard) leaseDue() bool {
	left := time.Until(o.until)
	return left < outGuardLease-outGuardRenewEvery || left > outGuardLease+outGuardRenewEvery
}

// said logs a change in whether the table is in place.
func (o *outGuard) said(log *slog.Logger) {
	msg := ""
	if o.err != nil {
		msg = o.err.Error()
	}
	if msg == o.told || log == nil {
		return
	}
	o.told = msg
	if msg != "" {
		log.Error("exit node: the table that keeps traffic in the tunnel is not in place; a route from the network can take traffic out beside the exit", "err", o.err)
	} else {
		log.Info("exit node: traffic is held to the tunnel again")
	}
}

// canMark is bypass.CanMark (tests replace it).
var canMark = bypass.CanMark

func (l *linuxNet) setExitGuard(ifname string, mesh []netip.Prefix, on bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	defer l.wakeOwedLocked()
	if !on || l.closed {
		if l.out == nil {
			return nil
		}
		l.out = nil
		l.ok = false // the ruleset changes: the next look installs the others again
		return l.nl.DeleteTable(OutGuardTableName)
	}
	if o := l.out; o != nil && o.ifname == ifname && slices.Equal(o.mesh, mesh) {
		return o.err // as it stands; the watch (checkGuard) puts back what is missing
	}
	// The table drops what the daemon's own sockets send unless they are
	// marked: where they can't be, it is not installed.
	if err := canMark(); err != nil {
		if l.out != nil {
			l.out = nil
			l.ok = false
			l.nl.DeleteTable(OutGuardTableName)
		}
		return fmt.Errorf("the daemon's own traffic can't be told from the rest: %w", err)
	}
	o := &outGuard{ifname: ifname, mesh: slices.Clone(mesh), until: leaseEnd(outGuardLease)}
	if l.out != nil {
		o.told = l.out.told
	}
	l.out = o
	// One more commit of this process's own: if nothing else changed the
	// ruleset around it, the other tables stand as they were installed.
	before, berr := l.nl.Generation()
	o.err = l.nl.ApplyOutGuard(OutGuardTableName, o.spec())
	if after, aerr := l.nl.Generation(); l.ok && o.err == nil && berr == nil && aerr == nil && before == l.gen && after == before+1 {
		l.gen = after
	} else {
		l.ok = false
	}
	o.said(l.log)
	return o.err
}
