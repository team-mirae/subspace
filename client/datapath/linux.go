// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package datapath

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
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
	log  *slog.Logger

	mu     sync.Mutex
	routes map[netip.Prefix]bool

	// The inbound policy's inputs (fmu): rules, the node's own address,
	// and every source prefix ever configured for a peer in this session
	// (conntrack entries from those are re-judged on policy changes).
	fmu     sync.Mutex
	rules   []api.InboundRule
	local   netip.Addr
	sources map[netip.Prefix]bool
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
	k := &kernel{nl: nl, net: &linuxNet{nl: nl}, name: o.Interface, port: o.Port, log: o.Log, routes: map[netip.Prefix]bool{},
		sources: map[netip.Prefix]bool{}}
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

func (k *kernel) SetEndpoint(peer wireguard.PublicKey, ep netip.AddrPort) error {
	return k.nl.ConfigureDevice(k.name, netlink.DeviceConfig{Peers: []netlink.PeerConfig{
		{PublicKey: netlink.Key(peer), UpdateOnly: true, Endpoint: ep}}})
}

// SetPeers updates the kernel peer set by difference: peers that are gone
// are removed, existing peers are updated in place (their live sessions
// survive), and an existing peer's endpoint is only overwritten when it has
// no recent handshake, so endpoints learned by roaming (e.g. behind NAT)
// aren't clobbered by the map's guess.
func (k *kernel) SetPeers(peers []Peer) error {
	cur := map[netlink.Key]netlink.Peer{}
	if d, err := k.nl.Device(k.name); err == nil {
		for _, p := range d.Peers {
			cur[p.PublicKey] = p
		}
	}
	cfg := netlink.DeviceConfig{}
	want := map[netip.Prefix]bool{}
	keep := map[netlink.Key]bool{}
	for _, p := range peers {
		key := netlink.Key(p.PublicKey)
		keep[key] = true
		psk := netlink.Key(p.PSK)
		ka := p.Keepalive
		pc := netlink.PeerConfig{PublicKey: key, PresharedKey: &psk, PersistentKeepalive: &ka,
			ReplaceAllowedIPs: true, AllowedIPs: p.AllowedIPs}
		if old, exists := cur[key]; !exists || old.LastHandshake.IsZero() || time.Since(old.LastHandshake) > 3*time.Minute || !old.Endpoint.IsValid() {
			pc.Endpoint = p.Endpoint
		}
		cfg.Peers = append(cfg.Peers, pc)
		for _, a := range p.AllowedIPs {
			want[a] = true
		}
	}
	for key := range cur {
		if !keep[key] {
			cfg.Peers = append(cfg.Peers, netlink.PeerConfig{PublicKey: key, Remove: true})
		}
	}
	if len(cfg.Peers) > 0 {
		if err := k.nl.ConfigureDevice(k.name, cfg); err != nil {
			return err
		}
	}
	k.fmu.Lock()
	for p := range want {
		k.sources[p] = true
	}
	k.fmu.Unlock()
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

// SetInbound replaces the nftables policy and, if the rules changed, cuts
// the connections peers opened that the new rules no longer allow:
// otherwise conntrack's "established" would keep them passing.
func (k *kernel) SetInbound(rules []api.InboundRule) error {
	k.fmu.Lock()
	defer k.fmu.Unlock()
	changed := !reflect.DeepEqual(k.rules, rules)
	k.rules = rules
	if err := k.applyLocked(); err != nil {
		return err
	}
	if changed && k.local.IsValid() {
		return k.flushLocked(func(f netlink.Flow) bool {
			return f.Dst.Addr() == k.local && !filter.Allows(rules, f.Proto, f.Src.Addr(), f.Dst.Port())
		})
	}
	return nil
}

// flushLocked deletes conntrack entries opened from a mesh source (a
// prefix some peer has had) that match. k.fmu is held.
func (k *kernel) flushLocked(match func(netlink.Flow) bool) error {
	n, err := k.nl.DeleteConntrack(func(f netlink.Flow) bool {
		src := f.Src.Addr()
		if src == k.local {
			return false
		}
		for p := range k.sources {
			if p.Contains(src) {
				return match(f)
			}
		}
		return false
	})
	if n > 0 && k.log != nil {
		k.log.Info("cut connections the inbound policy no longer allows", "count", n)
	}
	if err != nil {
		return fmt.Errorf("conntrack: %w", err)
	}
	return nil
}

// applyLocked installs the nftables policy for k.rules and k.local. k.fmu
// is held.
func (k *kernel) applyLocked() error {
	spec := netlink.TableSpec{Interface: k.name}
	if k.local.IsValid() {
		spec.Local = []netip.Addr{k.local}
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
