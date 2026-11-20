// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package datapath

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"syscall"

	"github.com/team-mirae/subspace/client/netlink"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/wireguard"
)

// TableName is subspace's own nftables table; no other table is touched.
const TableName = "subspace"

// Open picks kernel WireGuard when available, else the userspace device.
func Open(o Options) (Datapath, error) {
	if o.Interface == "" {
		o.Interface = "subspace0"
	}
	if o.Port == 0 {
		o.Port = DefaultPort
	}
	nl, err := netlink.Open()
	if err != nil {
		return nil, err
	}
	if !o.ForceUserspace && netlink.Supported().OK() {
		k, err := newKernel(nl, o)
		if err == nil {
			return k, nil
		}
		o.Log.Warn("kernel WireGuard unavailable; using the userspace datapath", "err", err)
	}
	return newUserspace(o, &linuxNet{nl: nl})
}

// ---- address/route configuration via rtnetlink (both datapaths) ----

type linuxNet struct{ nl *netlink.Client }

func (l *linuxNet) setAddress(ifname string, ip netip.Addr) error {
	bits := 32
	if ip.Is6() {
		bits = 128
	}
	return l.nl.AddAddress(ifname, netip.PrefixFrom(ip, bits))
}

func (l *linuxNet) addRoute(ifname string, p netip.Prefix) error {
	return l.nl.AddRoute(ifname, netlink.Route{Dst: p})
}

func (l *linuxNet) delRoute(ifname string, p netip.Prefix) error {
	return l.nl.DeleteRoute(ifname, netlink.Route{Dst: p})
}

func (l *linuxNet) up(ifname string) error {
	if err := l.nl.SetLinkMTU(ifname, 1420); err != nil {
		return err
	}
	return l.nl.SetLinkUp(ifname, true)
}

func (l *linuxNet) close(string) { l.nl.Close() }

// ---- kernel WireGuard + nftables ----

type kernel struct {
	nl   *netlink.Client
	net  *linuxNet
	name string
	port uint16

	mu     sync.Mutex
	routes map[netip.Prefix]bool
}

func newKernel(nl *netlink.Client, o Options) (*kernel, error) {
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
	k := &kernel{nl: nl, net: &linuxNet{nl: nl}, name: o.Interface, port: o.Port, routes: map[netip.Prefix]bool{}}
	if err := k.net.up(o.Interface); err != nil {
		k.Close()
		return nil, err
	}
	// Until the first map arrives, nothing new is admitted.
	if err := k.SetInbound(nil); err != nil {
		k.Close()
		return nil, fmt.Errorf("nftables: %w", err)
	}
	return k, nil
}

func (k *kernel) Kind() string      { return "kernel" }
func (k *kernel) Interface() string { return k.name }
func (k *kernel) Port() uint16      { return k.port }

func (k *kernel) SetAddress(ip netip.Addr) error { return k.net.setAddress(k.name, ip) }

func (k *kernel) SetPeers(peers []Peer) error {
	cfg := netlink.DeviceConfig{ReplacePeers: true}
	want := map[netip.Prefix]bool{}
	for _, p := range peers {
		psk := netlink.Key(p.PSK)
		pc := netlink.PeerConfig{PublicKey: netlink.Key(p.PublicKey), PresharedKey: &psk, Endpoint: p.Endpoint,
			ReplaceAllowedIPs: true, AllowedIPs: p.AllowedIPs}
		cfg.Peers = append(cfg.Peers, pc)
		for _, a := range p.AllowedIPs {
			want[a] = true
		}
	}
	if err := k.nl.ConfigureDevice(k.name, cfg); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for p := range want {
		if !k.routes[p] {
			if err := k.net.addRoute(k.name, p); err != nil {
				return err
			}
			k.routes[p] = true
		}
	}
	for p := range k.routes {
		if !want[p] {
			k.net.delRoute(k.name, p)
			delete(k.routes, p)
		}
	}
	return nil
}

// SetPSK updates only this peer's PSK; the kernel uses it from the next
// handshake (at most RekeyAfterTime later while traffic flows).
func (k *kernel) SetPSK(peer wireguard.PublicKey, psk wireguard.PresharedKey, _ bool) error {
	return k.nl.SetPresharedKey(k.name, netlink.Key(peer), netlink.Key(psk))
}

func (k *kernel) SetInbound(rules []api.InboundRule) error {
	spec := netlink.TableSpec{Interface: k.name}
	for i, r := range rules {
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
	return k.nl.ApplyTable(TableName, spec)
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

func (k *kernel) Close() error {
	k.nl.DeleteTable(TableName)
	k.nl.DeleteLink(k.name)
	k.nl.Close()
	return nil
}
