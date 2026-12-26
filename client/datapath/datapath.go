// SPDX-License-Identifier: BSD-2-Clause

// Package datapath configures the node's tunnel: kernel WireGuard with
// nftables on Linux, or the userspace WireGuard device with its own stateful
// filter on macOS and on Linux without the wireguard module (spec §1a, §2,
// §4). The daemon drives either through the same interface.
package datapath

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/client/wgdev"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/wireguard"
)

// nonZeroPSK returns psk, or a random key in place of an all-zero one.
// WireGuard takes a zero PSK as none, which would leave the tunnel without
// its post-quantum half; the daemon never passes one (it gives a peer a
// random placeholder until the PQ exchange completes), and a caller that
// forgot to gets a peer that can't handshake rather than a classical one.
func nonZeroPSK(psk wireguard.PresharedKey) wireguard.PresharedKey {
	if psk == (wireguard.PresharedKey{}) {
		rand.Read(psk[:])
	}
	return psk
}

// Peer is one configured WireGuard peer.
type Peer struct {
	PublicKey  wireguard.PublicKey
	PSK        wireguard.PresharedKey
	Endpoint   netip.AddrPort
	AllowedIPs []netip.Prefix
	// ExitIPs, for the exit node this node sends its internet traffic
	// through, are the peer's share of IPv4 (filter.ExitRoutes): packets to
	// them go to it and packets from them are taken from it, beside its
	// own mesh address. They are never routes of their own (SetExitRoute
	// routes what goes to an exit), and a datapath that can't use an exit
	// ignores them.
	ExitIPs []netip.Prefix
	// Keepalive keeps NAT mappings open (0 = off).
	Keepalive time.Duration
	// Candidates are the addresses the map says the peer may send from.
	// The userspace datapath keeps their handshake initiations apart from
	// strangers' under load; the kernel datapath ignores them.
	Candidates []netip.AddrPort
}

// Stats is a peer's live state.
type Stats struct {
	Endpoint      netip.AddrPort
	LastHandshake time.Time
	RxBytes       uint64
	TxBytes       uint64
}

// Datapath is a configured tunnel interface.
type Datapath interface {
	// Kind is "kernel" or "userspace".
	Kind() string
	// Interface is the OS interface name.
	Interface() string
	// Port is the WireGuard UDP port.
	Port() uint16
	// SetAddress assigns the node's mesh address. Inbound mesh traffic is
	// admitted only to this address.
	SetAddress(ip netip.Addr) error
	// SetPeers replaces the peer set and adds the routes to it. Routes are
	// never removed before Close: traffic to a peer that left is dropped
	// in the tunnel, not sent in clear by whatever other route matches
	// (finding #28). A peer the datapath can't configure doesn't keep the
	// others from changing (#30). The error names everything that went
	// wrong: the device couldn't be read, a peer was refused, a route
	// couldn't be added (a *RouteError each).
	SetPeers(peers []Peer) error
	// SetMeshRanges routes the mesh's address ranges to the interface until
	// Close, for the same reason: no mesh address is reached any other way.
	// A range that can't be routed is an error to show, not only to log:
	// until it is fixed, addresses in it that no peer has follow the
	// system's other routes (a *RouteError each; see also FailedRoutes).
	SetMeshRanges(ranges []netip.Prefix) error
	// SetEndpoint points one peer at an endpoint (path selection: a direct
	// address, or the relay path's virtual/loopback endpoint) without
	// touching its sessions.
	SetEndpoint(peer wireguard.PublicKey, ep netip.AddrPort) error
	// SetPSK rotates one peer's pre-shared key; rekey asks for an
	// immediate handshake where the datapath supports it.
	SetPSK(peer wireguard.PublicKey, psk wireguard.PresharedKey, rekey bool) error
	// DropSessions ends every session with a peer now. A new pre-shared
	// key only applies to the next handshake: when a peer's PSK ended
	// without a successor (the PQ exchange failed closed, or the peer's
	// static key changed), the daemon sets the new PSK and then drops the
	// sessions agreed under the old one, which would otherwise run on for
	// up to three minutes (finding #46). A peer that isn't configured is no
	// error.
	DropSessions(peer wireguard.PublicKey) error
	// DropStaleSessions ends the sessions that are older than a session
	// may be by the wall clock, and returns how many those were: for after
	// a wake, when the datapath's own timers, which stop while the machine
	// sleeps, haven't got to them yet (finding P1). The kernel datapath
	// keeps its own time and has nothing to do.
	DropStaleSessions() int
	// SetInbound replaces the inbound filter rules. Connections peers
	// opened that the new rules no longer allow are cut.
	SetInbound(rules []api.InboundRule) error
	// Stats reports per-peer state.
	Stats() map[wireguard.PublicKey]Stats
	// Close removes the interface, routes and filter.
	Close() error
}

// Guarded is implemented by the datapaths that can tell whether the node's
// mesh address is shielded: reachable through the tunnel only, not from
// hosts on the networks of the machine's other interfaces, where no mesh
// policy is applied (finding #62). GuardErr is nil while it is shielded and
// says why not otherwise:
//
//   - Linux, userspace datapath: the small nftables table that drops the
//     address on other interfaces couldn't be installed (no nf_tables), or
//     another program removed it and it can't be put back;
//   - Linux, kernel datapath: the policy table, which holds the same rule,
//     isn't in place for the current address;
//   - macOS: the pf anchor that drops the address on other interfaces isn't
//     in place, and IP forwarding is on (Internet Sharing, a virtual
//     machine's shared network): the kernel's own check that a packet
//     arrived on the interface that has its address only works while
//     forwarding is off.
//
// The daemon should start no service on the mesh address (the managed
// sshd) while GuardErr is not nil.
type Guarded interface {
	GuardErr() error
}

// GuardErr is dp's GuardErr; nil for a datapath that can't tell.
func GuardErr(dp Datapath) error {
	if g, ok := dp.(Guarded); ok {
		return g.GuardErr()
	}
	return nil
}

// Nudge has the datapath send a peer a keepalive, if there is a session with it
// and the datapath can: the peer follows it to this node's new endpoint.
func Nudge(dp Datapath, peer wireguard.PublicKey) {
	if n, ok := dp.(interface{ Nudge(wireguard.PublicKey) }); ok {
		n.Nudge(peer)
	}
}

// SetPinhole lets a peer's address open TCP connections to one of this node's
// ports until then, whatever the inbound rules say (filter.SetPinhole; an
// invalid from closes it). It reports false for a datapath that can't.
func SetPinhole(dp Datapath, from netip.Addr, to netip.AddrPort, until time.Time) bool {
	p, ok := dp.(interface {
		SetPinhole(netip.Addr, netip.AddrPort, time.Time)
	})
	if ok {
		p.SetPinhole(from, to, until)
	}
	return ok
}

// GuardWatcher is implemented by the datapaths that look after the guard
// themselves and say when they found it otherwise than before: a value on
// the channel means that GuardErr may answer nil now and didn't before, or
// the other way round. There is one reader per datapath. The channel is
// nil if the datapath can't tell, and it is never closed.
type GuardWatcher interface {
	GuardChanges() <-chan struct{}
}

// GuardChanges is dp's GuardChanges; nil for a datapath that can't tell.
func GuardChanges(dp Datapath) <-chan struct{} {
	if g, ok := dp.(GuardWatcher); ok {
		return g.GuardChanges()
	}
	return nil
}

// ExitServer is implemented by the datapath that can be an exit node:
// ExitErr says why this node, as an exit node, is not forwarding for its
// clients right now (nil: it is, or it is no exit node). Like GuardErr it
// looks at the host's packet filter tables first.
// ExitWarning is what is missing although it is forwarding ("": nothing).
type ExitServer interface {
	ExitErr() error
	ExitWarning() string
}

// ExitErr is dp's ExitErr; nil for a datapath that can't be an exit node.
func ExitErr(dp Datapath) error {
	if e, ok := dp.(ExitServer); ok {
		return e.ExitErr()
	}
	return nil
}

// ExitWarning is dp's ExitWarning; "" for a datapath that can't be an exit
// node.
func ExitWarning(dp Datapath) string {
	if e, ok := dp.(ExitServer); ok {
		return e.ExitWarning()
	}
	return ""
}

// RouteError is a prefix that should be routed to the tunnel and is not.
type RouteError struct {
	Prefix    netip.Prefix
	Interface string
	Err       error
}

func (e *RouteError) Error() string {
	return fmt.Sprintf("%v is not routed to %s: %v", e.Prefix, e.Interface, e.Err)
}

func (e *RouteError) Unwrap() error { return e.Err }

// RouteReporter is implemented by the datapaths: FailedRoutes lists the
// prefixes of the last SetPeers and SetMeshRanges that are still not routed
// to the tunnel (each is tried again on the next call), in address order.
// Empty means every mesh address goes into the tunnel; status can show the
// rest (finding #111).
type RouteReporter interface {
	FailedRoutes() []*RouteError
}

// FailedRoutes is dp's FailedRoutes; nil for a datapath that keeps none.
func FailedRoutes(dp Datapath) []*RouteError {
	if r, ok := dp.(RouteReporter); ok {
		return r.FailedRoutes()
	}
	return nil
}

// Options selects and configures a datapath.
type Options struct {
	Interface string // "subspace0" on Linux; ignored on macOS (utunN)
	Port      uint16 // WireGuard UDP port (0 = random)
	Private   wireguard.PrivateKey
	// ForceUserspace skips kernel WireGuard even where available.
	ForceUserspace bool
	Log            *slog.Logger
	// WrapConn, if set, wraps the userspace datapath's UDP socket (relay
	// paths, endpoint discovery and hole punching share it; client/relaynet).
	WrapConn func(*net.UDPConn) wgdev.PacketConn
	// FlowFile, if set, carries the userspace filter's flow table from one
	// daemon process to the next (written on Close, read and removed on
	// Open), so a restart doesn't cut established connections. The kernel
	// datapath needs none: conntrack outlives the daemon.
	FlowFile string
	// ForwardFile, if set, is where an exit node notes that IPv4
	// forwarding was off before it turned it on, so that it is turned off
	// again when the exit role ends, also after a daemon that died
	// (RestoreForwarding). Without it only a datapath that is closed puts
	// forwarding back.
	ForwardFile string
	// Lease is how long the kernel datapath's nftables policy goes on
	// passing traffic through the interface without this process renewing
	// it, which it does every minute while it runs: 0 means DefaultLease,
	// a negative value no lease (the table passes traffic until it is
	// removed, also after the process died).
	Lease time.Duration
	// NewDevice, if set, makes the userspace datapath's WireGuard device in
	// place of wgdev.NewWithConn, from the same arguments: the socket
	// (wrapped, if WrapConn is set), the TUN as the device must read it
	// (without the packets the filter refuses to send), the filter's hook
	// and the log. The daemon uses it to give the device options that only
	// it knows (what a relay path is, when a key rotation is due), without
	// this package having to carry each of them.
	NewDevice func(priv wireguard.PrivateKey, conn wgdev.PacketConn, tun wgdev.TUN, filter wgdev.Filter, log *slog.Logger) (*wgdev.Device, error)
}

// The two lists of prefixes a datapath is given to route.
const (
	peerRoutes = iota
	rangeRoutes
	routeKinds
)

// routes are the prefixes routed to the tunnel interface. They are added
// once and stay (finding #28): there is no call that removes one before the
// interface goes. What couldn't be added is remembered per list, so it can
// be shown, and tried again with the next list.
type routes struct {
	mu     sync.Mutex
	have   map[netip.Prefix]bool
	failed [routeKinds]map[netip.Prefix]*RouteError
	// stops are the mesh ranges with a backstop (see backstop); warned,
	// those whose backstop failed and was logged.
	stops, warned map[netip.Prefix]bool
}

// backstopper is an osNet that can add a route which outlives the
// interface (Linux).
type backstopper interface {
	addBackstop(p netip.Prefix) error
	removeBackstop(p netip.Prefix) error
}

// removeBackstops takes away the backstops this process added.
func (r *routes) removeBackstops(osn osNet) error {
	b, ok := osn.(backstopper)
	if !ok {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var errs []error
	for p := range r.stops {
		if err := b.removeBackstop(p); err != nil {
			errs = append(errs, fmt.Errorf("removing the unreachable route to %v: %w", p, err))
			continue
		}
		delete(r.stops, p)
	}
	return joinErrors(errs...)
}

// Backstopped is implemented by the datapaths that put unreachable routes
// beneath the mesh ranges (Linux; see routes.backstop).
// RemoveBackstops takes them away, for when the tunnel is taken down on
// purpose ("subspace down", logout) rather than by a restart or a crash:
// mesh addresses then follow the system's other routes again.
type Backstopped interface {
	RemoveBackstops() error
}

// RemoveBackstops is dp's RemoveBackstops; nil for a datapath without
// backstops.
func RemoveBackstops(dp Datapath) error {
	if b, ok := dp.(Backstopped); ok {
		return b.RemoveBackstops()
	}
	return nil
}

// backstop puts an unreachable route beneath the interface's route to
// each mesh range of want: unused while the interface is there, it stays
// when the interface goes. A daemon that exits, crashes or restarts takes
// the interface, and its routes, with it; until the next one has routed
// the ranges again, addresses in them used to follow the default route,
// out in clear to whatever network the host was on (round 8). Close
// leaves them; RemoveBackstops (subspace down) takes them away, and a
// reboot does. One that can't be added is logged once and tried again with the
// next list; it is no route error (the interface's own route is what
// status shows).
func (r *routes) backstop(osn osNet, want []netip.Prefix, log *slog.Logger) {
	b, ok := osn.(backstopper)
	if !ok {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stops == nil {
		r.stops, r.warned = map[netip.Prefix]bool{}, map[netip.Prefix]bool{}
	}
	for _, p := range want {
		if r.stops[p] {
			continue
		}
		if err := b.addBackstop(p); err != nil {
			if !r.warned[p] && log != nil {
				log.Warn("could not add the unreachable route beneath a mesh range; while the tunnel is down, addresses in it follow the other routes", "range", p, "err", err)
			}
			r.warned[p] = true
			continue
		}
		r.stops[p] = true
	}
}

// add routes to ifname every prefix of want (the whole current list of
// its kind) that isn't routed yet, and returns what failed.
func (r *routes) add(osn osNet, ifname string, kind int, want []netip.Prefix) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.have == nil {
		r.have = map[netip.Prefix]bool{}
	}
	failed := map[netip.Prefix]*RouteError{}
	var errs []error
	for _, p := range want {
		if r.have[p] || failed[p] != nil {
			continue
		}
		if err := osn.addRoute(ifname, p); err != nil {
			failed[p] = &RouteError{Prefix: p, Interface: ifname, Err: err}
			errs = append(errs, failed[p])
			continue
		}
		r.have[p] = true
	}
	r.failed[kind] = failed
	return joinErrors(errs...)
}

// failures lists the prefixes of the last lists that are not routed.
func (r *routes) failures() []*RouteError {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*RouteError
	for _, m := range r.failed {
		for p, e := range m {
			if !r.have[p] && !slices.ContainsFunc(out, func(o *RouteError) bool { return o.Prefix == p }) {
				out = append(out, e)
			}
		}
	}
	slices.SortFunc(out, func(a, b *RouteError) int {
		if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
			return c
		}
		return a.Prefix.Bits() - b.Prefix.Bits()
	})
	return out
}

// joined is several errors as one line (errors.Join puts each on its own),
// for a log entry or a status line.
type joined []error

func (j joined) Error() string {
	s := make([]string, len(j))
	for i, e := range j {
		s[i] = e.Error()
	}
	return strings.Join(s, "; ")
}

func (j joined) Unwrap() []error { return j }

// joinErrors returns the non-nil errors as one: nil for none, the error
// itself for one.
func joinErrors(errs ...error) error {
	var j joined
	for _, e := range errs {
		if e != nil {
			j = append(j, e)
		}
	}
	switch len(j) {
	case 0:
		return nil
	case 1:
		return j[0]
	}
	return j
}

// DefaultPort is the default WireGuard port; the PQ exchange uses Port+1.
const DefaultPort = 41820
