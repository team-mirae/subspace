// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"log/slog"
	"net"
	"net/netip"
	"os"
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

	mu     sync.Mutex
	routes map[netip.Prefix]bool
}

// flowFileMaxAge is how old a saved flow table may be to be taken over: a
// restart takes a second or two; anything older is another run's.
const flowFileMaxAge = 2 * time.Minute

// osNet configures addresses and routes on an interface (netlink on Linux,
// ifconfig/route on macOS).
type osNet interface {
	setAddress(ifname string, ip netip.Addr) error
	addRoute(ifname string, p netip.Prefix) error
	delRoute(ifname string, p netip.Prefix) error
	up(ifname string) error
	close(ifname string)
}

func newUserspace(o Options, osn osNet) (*userspace, error) {
	t, err := tun.Open(o.Interface)
	if err != nil {
		return nil, err
	}
	f := filter.New()
	if o.FlowFile != "" {
		if b, err := os.ReadFile(o.FlowFile); err == nil {
			os.Remove(o.FlowFile)
			if n := f.Restore(b, flowFileMaxAge); n > 0 && o.Log != nil {
				o.Log.Info("carried over the filter's connections from the previous run", "flows", n)
			}
		}
	}
	hook := func(_ wireguard.PublicKey, pkt []byte, inbound bool) bool {
		if inbound {
			return f.Inbound(pkt)
		}
		f.Outbound(pkt)
		return true
	}
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.IPv6Unspecified(), o.Port)))
	if err != nil {
		t.Close()
		return nil, err
	}
	var conn wgdev.PacketConn = udp
	if o.WrapConn != nil {
		conn = o.WrapConn(udp)
	}
	dev, err := wgdev.NewWithConn(o.Private, conn, t, hook, o.Log)
	if err != nil {
		conn.Close()
		t.Close()
		return nil, err
	}
	u := &userspace{dev: dev, tun: t, filter: f, flows: o.FlowFile, os: osn, log: o.Log, routes: map[netip.Prefix]bool{}}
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

func (u *userspace) SetEndpoint(peer wireguard.PublicKey, ep netip.AddrPort) error {
	u.dev.SetEndpoint(peer, ep)
	return nil
}

func (u *userspace) SetPeers(peers []Peer) error {
	cfgs := make([]wgdev.PeerConfig, len(peers))
	want := map[netip.Prefix]bool{}
	for i, p := range peers {
		cfgs[i] = wgdev.PeerConfig{PublicKey: p.PublicKey, PSK: p.PSK, Endpoint: p.Endpoint, AllowedIPs: p.AllowedIPs, Keepalive: p.Keepalive}
		for _, a := range p.AllowedIPs {
			want[a] = true
		}
	}
	u.dev.SetPeers(cfgs)
	return u.syncRoutes(want)
}

func (u *userspace) syncRoutes(want map[netip.Prefix]bool) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	var firstErr error
	for p := range want {
		if !u.routes[p] {
			if err := u.os.addRoute(u.tun.Name(), p); err != nil && firstErr == nil {
				firstErr = err
			} else {
				u.routes[p] = true
			}
		}
	}
	for p := range u.routes {
		if !want[p] {
			u.os.delRoute(u.tun.Name(), p)
			delete(u.routes, p)
		}
	}
	return firstErr
}

func (u *userspace) SetPSK(peer wireguard.PublicKey, psk wireguard.PresharedKey, rekey bool) error {
	u.dev.SetPSK(peer, psk, rekey)
	return nil
}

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
	if u.flows != "" {
		if err := os.WriteFile(u.flows, u.filter.Save(), 0o600); err != nil && u.log != nil {
			u.log.Warn("saving the filter's connections for the next run", "err", err)
		}
	}
	u.os.close(name)
	return nil
}
