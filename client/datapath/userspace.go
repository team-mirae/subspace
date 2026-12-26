// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"fmt"
	"github.com/team-mirae/subspace/client/bypass"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/team-mirae/subspace/client/filter"
	"github.com/team-mirae/subspace/client/netlink"
	"github.com/team-mirae/subspace/client/tun"
	"github.com/team-mirae/subspace/client/wgdev"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/wireguard"
)

// userspace is wgdev on a TUN device with the conntrack filter.
type userspace struct {
	dev    *wgdev.Device
	tun    tun.Device
	filter *filter.Filter
	flows  string // Options.FlowFile
	os     osNet
	log    *slog.Logger
	routes routes

	udp *net.UDPConn

	exitMu     sync.Mutex
	exitServe  bool // this host forwards for exit clients (setExit on)
	exitRouted []netip.Prefix
	// meshRanges are the mesh's ranges as last set (SetMeshRanges), for
	// the exit guard.
	meshRanges []netip.Prefix
}

// flowFileMaxAge is how old a saved flow table may be to be taken over: a
// restart takes a second or two; anything older is another run's.
const flowFileMaxAge = 2 * time.Minute

// osNet configures addresses and routes on an interface (netlink on Linux,
// ifconfig/route on macOS).
type osNet interface {
	setAddress(ifname string, ip netip.Addr) error
	addRoute(ifname string, p netip.Prefix) error
	deleteRoute(ifname string, p netip.Prefix) error
	up(ifname string) error
	close(ifname string)
	// guardErr says why the address set last is not shielded from the
	// machine's other interfaces (Guarded); nil when it is.
	guardErr() error
	// guardChanges tells when guardErr may answer otherwise than before
	// (GuardWatcher); nil if it can't.
	guardChanges() <-chan struct{}
}

// filteredTUN is the TUN as the device reads it: without the packets this
// node may not send. The filter used to see what this node sends only to
// record it (the device ignores its packet hook's verdict on the way out),
// so a server here kept streaming to a peer whose connection the rules had
// cut, while the kernel datapath drops both directions (finding #61). Such
// a packet is now dropped where it is read, before the device has it.
type filteredTUN struct {
	tun.Device
	filter *filter.Filter
}

func (t filteredTUN) Read(p []byte) (int, error) {
	for {
		n, err := t.Device.Read(p)
		if err != nil || t.filter.OutboundAllowed(p[:n]) {
			return n, err
		}
	}
}

// ReadWaiting is Read for a packet that is already there (see
// wgdev.WaitingTUN). It doesn't go on to the next one as Read does: packets
// that are already encrypted wait for it, and any program on this machine
// can keep the TUN full of packets the filter refuses.
func (t filteredTUN) ReadWaiting(p []byte) (int, bool) {
	w, ok := t.Device.(wgdev.WaitingTUN)
	if !ok {
		return 0, false
	}
	n, ok := w.ReadWaiting(p)
	if ok && !t.filter.OutboundAllowed(p[:n]) {
		n = 0
	}
	return n, ok
}

// filterHook is the device's packet hook: the filter judges what a peer
// sends before it reaches the OS. What this node sends was judged, and
// recorded for its replies, when it was read from the TUN (filteredTUN).
func filterHook(f *filter.Filter) wgdev.Filter {
	return func(_ wireguard.PublicKey, pkt []byte, inbound bool) bool {
		return !inbound || f.Inbound(pkt)
	}
}

const readBuffer = 4 << 20

func newUserspace(o Options, osn osNet) (*userspace, error) {
	t, err := tun.Open(o.Interface)
	if err != nil {
		return nil, err
	}
	return newUserspaceOn(o, osn, t)
}

// newUserspaceOn builds the userspace datapath on an open TUN, which it
// closes if it fails.
func newUserspaceOn(o Options, osn osNet, t tun.Device) (*userspace, error) {
	f := filter.New()
	if o.FlowFile != "" {
		if b, err := os.ReadFile(o.FlowFile); err == nil {
			os.Remove(o.FlowFile)
			if n := f.Restore(b, flowFileMaxAge); n > 0 && o.Log != nil {
				o.Log.Info("carried over the filter's connections from the previous run", "flows", n)
			}
		}
	}
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.IPv6Unspecified(), o.Port)))
	if err != nil {
		t.Close()
		return nil, err
	}
	if runtime.GOOS != "linux" { // (there package udpio sees to it)
		// A burst from a fast link has to wait somewhere: at the usual size
		// macOS dropped some of each.
		udp.SetReadBuffer(readBuffer)
	}
	// Off the tunnel while an exit node carries the rest (package bypass).
	if err := bypass.Track(udp); err != nil && o.Log != nil {
		o.Log.Warn("could not pin the WireGuard socket to the physical interface", "err", err)
	}
	var conn wgdev.PacketConn = udp
	if o.WrapConn != nil {
		conn = o.WrapConn(udp)
	}
	newDevice := o.NewDevice
	if newDevice == nil {
		newDevice = wgdev.NewWithConn
	}
	dev, err := newDevice(o.Private, conn, filteredTUN{t, f}, filterHook(f), o.Log)
	if err != nil {
		conn.Close()
		t.Close()
		return nil, err
	}
	u := &userspace{dev: dev, tun: t, filter: f, flows: o.FlowFile, os: osn, log: o.Log, udp: udp}
	if err := osn.up(t.Name()); err != nil {
		u.Close()
		return nil, err
	}
	return u, nil
}

func (u *userspace) Kind() string      { return "userspace" }
func (u *userspace) Interface() string { return u.tun.Name() }
func (u *userspace) Port() uint16      { return u.dev.Port() }

// SetAddress assigns the mesh address; the filter then admits only packets
// addressed to it.
func (u *userspace) SetAddress(ip netip.Addr) error {
	if err := u.os.setAddress(u.tun.Name(), ip); err != nil {
		return err
	}
	u.filter.SetLocal(ip)
	return nil
}

// GuardErr: the filter sees only what comes through the TUN, so keeping the
// address off the other interfaces is the OS's part (osNet).
func (u *userspace) GuardErr() error { return u.os.guardErr() }

func (u *userspace) GuardChanges() <-chan struct{} { return u.os.guardChanges() }

func (u *userspace) SetEndpoint(peer wireguard.PublicKey, ep netip.AddrPort) error {
	u.dev.SetEndpoint(peer, ep)
	return nil
}

func (u *userspace) SetPinhole(from netip.Addr, to netip.AddrPort, until time.Time) {
	u.filter.SetPinhole(from, to, until)
}

func (u *userspace) Nudge(peer wireguard.PublicKey) { u.dev.Nudge(peer) }

func (u *userspace) SetPeers(peers []Peer) error {
	cfgs := make([]wgdev.PeerConfig, len(peers))
	var want, reach []netip.Prefix
	for i, p := range peers {
		// The device sends a peer what its allowed IPs and, for the exit
		// node in use, its share of IPv4 cover, and takes nothing else from
		// it. Only the mesh addresses become routes here: what goes to the
		// exit is routed by SetExitRoute.
		allowed := p.AllowedIPs
		if len(p.ExitIPs) > 0 {
			allowed = slices.Concat(p.AllowedIPs, p.ExitIPs)
		}
		cfgs[i] = wgdev.PeerConfig{PublicKey: p.PublicKey, PSK: nonZeroPSK(p.PSK), Endpoint: p.Endpoint, AllowedIPs: allowed, Keepalive: p.Keepalive, Candidates: p.Candidates}
		reach = append(reach, allowed...)
		for _, a := range p.AllowedIPs {
			if a.Bits() > 0 { // never a default route from a peer's list
				want = append(want, a)
			}
		}
	}
	// The filter first: it keeps a flow, and so takes the answers, only
	// for what this node sends where the device has a peer.
	u.filter.SetPeers(reach)
	u.dev.SetPeers(cfgs)
	return u.routes.add(u.os, u.tun.Name(), peerRoutes, want)
}

// SetMeshRanges adds routes to the TUN; the device drops what it has no
// peer for (no peer's allowed IPs reach into the mesh ranges beyond its own
// address, an exit node's included). On Linux, unreachable routes that
// outlive the TUN go beneath them (routes.backstop).
func (u *userspace) SetMeshRanges(ranges []netip.Prefix) error {
	u.exitMu.Lock()
	u.meshRanges = slices.Clone(ranges)
	u.exitMu.Unlock()
	err := u.routes.add(u.os, u.tun.Name(), rangeRoutes, ranges)
	u.routes.backstop(u.os, ranges, u.log)
	return err
}

func (u *userspace) FailedRoutes() []*RouteError { return u.routes.failures() }

func (u *userspace) RemoveBackstops() error { return u.routes.removeBackstops(u.os) }

func (u *userspace) SetPSK(peer wireguard.PublicKey, psk wireguard.PresharedKey, rekey bool) error {
	u.dev.SetPSK(peer, nonZeroPSK(psk), rekey)
	return nil
}

func (u *userspace) DropSessions(peer wireguard.PublicKey) error {
	u.dev.DropSessions(peer)
	return nil
}

func (u *userspace) DropStaleSessions() int { return u.dev.DropStaleSessions() }

func (u *userspace) SetInbound(rules []api.InboundRule) error {
	u.filter.SetRules(rules)
	return nil
}

func (u *userspace) Stats() map[wireguard.PublicKey]Stats {
	out := map[wireguard.PublicKey]Stats{}
	for _, s := range u.dev.Stats() {
		out[s.PublicKey] = Stats{Endpoint: s.Endpoint, LastHandshake: s.LastHandshake, RxBytes: s.RxBytes, TxBytes: s.TxBytes}
	}
	return out
}

func (u *userspace) Close() error {
	name := u.tun.Name()
	u.dev.Close() // also closes the TUN
	bypass.Untrack(u.udp)
	if u.flows != "" {
		if err := os.WriteFile(u.flows, u.filter.Save(), 0o600); err != nil && u.log != nil {
			u.log.Warn("saving the filter's connections for the next run", "err", err)
		}
	}
	u.os.close(name)
	return nil
}

// exitNet is an osNet that can make the host an exit node (Linux).
type exitNet interface {
	// setExit makes the host forward and NAT what arrives through ifname
	// from want's clients (nil: no longer), and tells want.gate whether
	// that is in place, now and whenever it changes.
	setExit(ifname string, want *exitWant) error
	// exitErr says why the host is not forwarding for its clients.
	exitErr() error
	// exitWarning says what is missing where it is forwarding ("": nothing).
	exitWarning() string
}

// exitRoutes cover all of IPv4 without replacing the default route, and
// all of IPv6, which no exit carries: with an exit chosen, IPv6 goes into
// the tunnel and is dropped there rather than leaving outside it.
var exitRoutes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"),
	netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"),
}

// SetExitClients makes this node an exit for clients (none: no longer
// one): the filter passes their packets to public addresses, and the OS
// forwards and NATs them. It is called again whenever the clients, the
// mesh ranges or this host's own addresses may have changed, and does
// nothing where nothing did.
//
// The filter is told the host's addresses each time, and passes nothing
// for the clients while the OS side is not in place (filter.SetExitOpen):
// that is the host's to say (exitNet), which watches its table.
func (u *userspace) SetExitClients(clients []netip.Addr, mesh []netip.Prefix) error {
	u.exitMu.Lock()
	defer u.exitMu.Unlock()
	en, ok := u.os.(exitNet)
	if len(clients) == 0 {
		u.filter.SetExit(filter.Exit{})
		if !ok || !u.exitServe {
			return nil
		}
		u.exitServe = false
		return en.setExit(u.tun.Name(), nil)
	}
	if !ok {
		u.filter.SetExit(filter.Exit{})
		return errors.New("an exit node must be a Linux host")
	}
	off := func(err error) error {
		u.filter.SetExit(filter.Exit{})
		if u.exitServe {
			u.exitServe = false
			en.setExit(u.tun.Name(), nil)
		}
		return err
	}
	host, err := hostAddrs()
	if err != nil {
		return off(fmt.Errorf("reading this host's addresses: %w", err))
	}
	u.filter.SetExit(filter.Exit{Clients: clients, Mesh: mesh, Host: host})
	u.exitServe = true
	// (The key exchange is on the port after WireGuard's.)
	ports := netlink.PortRange{From: u.Port(), To: max(u.Port(), u.Port()+1)}
	if err := en.setExit(u.tun.Name(), &exitWant{clients: clients, blocked: filter.ExitBlocked(mesh), ports: ports, gate: u.filter.SetExitOpen}); err != nil {
		return off(err)
	}
	return nil
}

// ExitErr says why this node, an exit node, is not forwarding for its
// clients right now (its table can't be installed, forwarding can't be
// turned on); nil when it is, or when it is no exit node.
func (u *userspace) ExitErr() error {
	u.exitMu.Lock()
	defer u.exitMu.Unlock()
	if en, ok := u.os.(exitNet); ok && u.exitServe {
		return en.exitErr()
	}
	return nil
}

// ExitWarning says what this node, an exit node, does without because its
// kernel lacks it: the limits on each client's connections.
func (u *userspace) ExitWarning() string {
	u.exitMu.Lock()
	defer u.exitMu.Unlock()
	if en, ok := u.os.(exitNet); ok && u.exitServe {
		return en.exitWarning()
	}
	return ""
}

// SetExitRoute sends all traffic into the tunnel (on), where the exit
// peer's share of IPv4 takes what an exit forwards and everything else is
// dropped, or stops doing so. With no exit peer configured nothing leaves:
// that is how a node whose chosen exit is unavailable keeps its traffic
// from going out directly. The daemon's own sockets must already bypass
// the tunnel (package bypass).
//
// It is called again while on, and adds what is missing. An IPv4 route
// that can't be added is the error: IPv4 would not go to the exit. An IPv6
// route that can't be added is the warning: the exit is used all the same,
// and IPv6 is then not kept off the other interfaces.
func (u *userspace) SetExitRoute(on bool) (warning, err error) {
	u.exitMu.Lock()
	defer u.exitMu.Unlock()
	var errs []error
	guard, guarded := u.os.(exitGuard)
	if !on {
		// The guard goes first: with the routes gone and it still there,
		// nothing would leave at all.
		if guarded {
			if err := guard.setExitGuard(u.tun.Name(), nil, false); err != nil {
				errs = append(errs, fmt.Errorf("removing the exit guard: %w", err))
			}
		}
		var left []netip.Prefix
		for _, p := range u.exitRouted {
			if err := u.os.deleteRoute(u.tun.Name(), p); err != nil {
				errs = append(errs, fmt.Errorf("removing the exit route %v: %w", p, err))
				left = append(left, p)
			}
		}
		u.exitRouted = left
		return nil, joinErrors(errs...)
	}
	for _, p := range exitRoutes {
		if slices.Contains(u.exitRouted, p) {
			continue
		}
		if err := u.os.addRoute(u.tun.Name(), p); err != nil {
			if p.Addr().Is4() {
				return nil, fmt.Errorf("adding the exit route %v: %w", p, err)
			}
			errs = append(errs, fmt.Errorf("%v is not routed into the tunnel: %w", p, err))
			continue
		}
		u.exitRouted = append(u.exitRouted, p)
	}
	// The routes take traffic into the tunnel only until the network
	// offers a more specific one: what holds it there is the guard.
	if guarded {
		if err := guard.setExitGuard(u.tun.Name(), u.meshRanges, true); err != nil {
			errs = append(errs, fmt.Errorf("traffic is not held to the tunnel (a route from the network this node is on can take it out beside the exit): %w", err))
		}
	}
	return joinErrors(errs...), nil
}

// LeaveExitGuard leaves what holds the node's traffic to the tunnel in place
// for the daemon that follows this one, for a minute at most (outGuardStay):
// SetExitRoute(false) and Close, which come next, no longer take it away. It
// reports whether it stays. Only a guard that ends by itself can (Linux):
// macOS's rules have no lease, and go with the datapath.
func (u *userspace) LeaveExitGuard() bool {
	u.exitMu.Lock()
	defer u.exitMu.Unlock()
	g, ok := u.os.(leavableGuard)
	return ok && g.leaveExitGuard()
}

// Exited counts the packets passed on as an exit node.
func (u *userspace) Exited() uint64 { return u.filter.Exited() }
