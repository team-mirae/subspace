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
	"slices"
	"sync"
	"time"

	"github.com/team-mirae/subspace/client/filter"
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

// filterHook is the device's packet hook: the filter judges what a peer
// sends before it reaches the OS. What this node sends was judged, and
// recorded for its replies, when it was read from the TUN (filteredTUN).
func filterHook(f *filter.Filter) wgdev.Filter {
	return func(_ wireguard.PublicKey, pkt []byte, inbound bool) bool {
		return !inbound || f.Inbound(pkt)
	}
}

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

func (u *userspace) SetEndpoint(peer wireguard.PublicKey, ep netip.AddrPort) error {
	u.dev.SetEndpoint(peer, ep)
	return nil
}

func (u *userspace) SetPeers(peers []Peer) error {
	cfgs := make([]wgdev.PeerConfig, len(peers))
	var want []netip.Prefix
	for i, p := range peers {
		cfgs[i] = wgdev.PeerConfig{PublicKey: p.PublicKey, PSK: p.PSK, Endpoint: p.Endpoint, AllowedIPs: p.AllowedIPs, Keepalive: p.Keepalive, Candidates: p.Candidates}
		for _, a := range p.AllowedIPs {
			if a.Bits() > 0 { // an exit's 0.0.0.0/0 is routed by SetExitRoute
				want = append(want, a)
			}
		}
	}
	u.dev.SetPeers(cfgs)
	return u.routes.add(u.os, u.tun.Name(), peerRoutes, want)
}

// SetMeshRanges adds routes to the TUN; the device drops what it has no
// peer for. On Linux, unreachable routes that outlive the TUN go beneath
// them (routes.backstop).
func (u *userspace) SetMeshRanges(ranges []netip.Prefix) error {
	err := u.routes.add(u.os, u.tun.Name(), rangeRoutes, ranges)
	u.routes.backstop(u.os, ranges, u.log)
	return err
}

func (u *userspace) FailedRoutes() []*RouteError { return u.routes.failures() }

func (u *userspace) RemoveBackstops() error { return u.routes.removeBackstops(u.os) }

func (u *userspace) SetPSK(peer wireguard.PublicKey, psk wireguard.PresharedKey, rekey bool) error {
	u.dev.SetPSK(peer, psk, rekey)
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
	setExit(ifname string, on bool) error
}

// exitRoutes cover all of IPv4 without replacing the default route, and
// all of IPv6, which no exit carries: with an exit on, IPv6 goes into the
// tunnel and is dropped there rather than leaving outside it.
var exitRoutes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"),
	netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"),
}

// SetExitClients makes this node an exit for clients (none: no longer
// one): the filter passes their packets to public addresses, and the OS
// forwards and NATs them.
func (u *userspace) SetExitClients(clients []netip.Addr, mesh []netip.Prefix) error {
	u.exitMu.Lock()
	defer u.exitMu.Unlock()
	on := len(clients) > 0
	en, ok := u.os.(exitNet)
	if on && !ok {
		u.filter.SetExit(nil, nil)
		return errors.New("an exit node must be a Linux host")
	}
	if ok && (on || u.exitServe) {
		if err := en.setExit(u.tun.Name(), on); err != nil {
			u.filter.SetExit(nil, nil)
			u.exitServe = false
			return err
		}
	}
	u.exitServe = on
	u.filter.SetExit(clients, mesh)
	return nil
}

// SetExitRoute sends all traffic into the tunnel (on), where the exit
// peer's 0.0.0.0/0 takes IPv4, or stops doing so. The daemon's own
// sockets must already bypass the tunnel (package bypass). An IPv6 route
// that can't be added is reported, not fatal.
func (u *userspace) SetExitRoute(on bool) error {
	u.exitMu.Lock()
	defer u.exitMu.Unlock()
	var errs []error
	if !on {
		for _, p := range u.exitRouted {
			if err := u.os.deleteRoute(u.tun.Name(), p); err != nil {
				errs = append(errs, fmt.Errorf("removing the exit route %v: %w", p, err))
			}
		}
		u.exitRouted = nil
		return errors.Join(errs...)
	}
	for _, p := range exitRoutes {
		if slices.Contains(u.exitRouted, p) {
			continue
		}
		if err := u.os.addRoute(u.tun.Name(), p); err != nil {
			if p.Addr().Is4() {
				return fmt.Errorf("adding the exit route %v: %w", p, err)
			}
			errs = append(errs, fmt.Errorf("adding %v (IPv6 is not kept off the other interfaces): %w", p, err))
			continue
		}
		u.exitRouted = append(u.exitRouted, p)
	}
	return errors.Join(errs...)
}

// Exited counts the packets passed on as an exit node.
func (u *userspace) Exited() uint64 { return u.filter.Exited() }
