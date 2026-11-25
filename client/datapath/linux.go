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
	return newUserspace(o, &linuxNet{nl: nl, guard: true, log: o.Log})
}

// ---- address/route configuration via rtnetlink (both datapaths) ----

type linuxNet struct {
	nl *netlink.Client
	// guard (userspace datapath): keep the mesh address unreachable from
	// other interfaces with a small nftables table. The userspace filter
	// only sees what comes through the TUN; Linux would answer for the
	// address on any interface. (The kernel datapath's table has the same
	// rule.) Best effort: without nf_tables there is only a warning.
	guard bool
	log   *slog.Logger
}

func (l *linuxNet) setAddress(ifname string, ip netip.Addr) error {
	bits := 32
	if ip.Is6() {
		bits = 128
	}
	if err := l.nl.AddAddress(ifname, netip.PrefixFrom(ip, bits)); err != nil {
		return err
	}
	if l.guard {
		spec := netlink.TableSpec{Interface: ifname, Local: []netip.Addr{ip}, GuardOnly: true}
		if err := l.nl.ApplyTable(TableName, spec); err != nil && l.log != nil {
			l.log.Warn("could not shield the mesh address from other interfaces (nftables); hosts on the same link as another interface can reach it unfiltered", "err", err)
		}
	}
	return nil
}

func (l *linuxNet) addRoute(ifname string, p netip.Prefix) error {
	return l.nl.AddRoute(ifname, netlink.Route{Dst: p})
}

func (l *linuxNet) up(ifname string) error {
	if err := l.nl.SetLinkMTU(ifname, 1420); err != nil {
		return err
	}
	return l.nl.SetLinkUp(ifname, true)
}

func (l *linuxNet) close(string) {
	if l.guard {
		l.nl.DeleteTable(TableName)
	}
	l.nl.Close()
}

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
	var want []netip.Prefix
	keep := map[netlink.Key]bool{}
	for _, p := range peers {
		key := netlink.Key(p.PublicKey)
		keep[key] = true
		psk := netlink.Key(p.PSK)
		ka := p.Keepalive
		pc := netlink.PeerConfig{PublicKey: key, PresharedKey: &psk, PersistentKeepalive: &ka,
			ReplaceAllowedIPs: true, AllowedIPs: p.AllowedIPs}
		// An endpoint the kernel can't take (one with a zone) is left out:
		// the peer is configured without one.
		if old, exists := cur[key]; (!exists || old.LastHandshake.IsZero() || time.Since(old.LastHandshake) > 3*time.Minute || !old.Endpoint.IsValid()) &&
			p.Endpoint.Addr().Zone() == "" && !p.Endpoint.Addr().IsUnspecified() {
			pc.Endpoint = p.Endpoint
		}
		cfg.Peers = append(cfg.Peers, pc)
		want = append(want, p.AllowedIPs...)
	}
	for key := range cur {
		if !keep[key] {
			cfg.Peers = append(cfg.Peers, netlink.PeerConfig{PublicKey: key, Remove: true})
		}
	}
	var firstErr error
	if len(cfg.Peers) > 0 {
		if err := k.nl.ConfigureDevice(k.name, cfg); err != nil {
			// One peer the kernel refuses must not keep every other change
			// from applying (finding #30: removals of revoked peers stopped
			// there). Apply them one by one and go on.
			firstErr = err
			for _, pc := range cfg.Peers {
				if err := k.nl.ConfigureDevice(k.name, netlink.DeviceConfig{Peers: []netlink.PeerConfig{pc}}); err != nil && k.log != nil {
					k.log.Warn("configure peer", "peer", wireguard.PublicKey(pc.PublicKey).String(), "remove", pc.Remove, "err", err)
				}
			}
		}
	}
	k.fmu.Lock()
	for _, p := range want {
		k.sources[p] = true
	}
	k.fmu.Unlock()
	if err := k.SetMeshRanges(want); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// SetMeshRanges adds routes to the WireGuard interface; the kernel refuses
// packets to an address no peer has (ENOKEY).
func (k *kernel) SetMeshRanges(ranges []netip.Prefix) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return addRoutes(k.net, k.name, k.routes, ranges)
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

// flushLocked cuts the connections opened from a mesh source (a prefix some
// peer has had) that match: their conntrack entries are marked, and the
// table drops marked entries in both directions (netlink.TableSpec). If the
// kernel can't mark (no conntrack marks), they are deleted instead, which
// cuts them only until this node's next packet on them. k.fmu is held.
func (k *kernel) flushLocked(match func(netlink.Flow) bool) error {
	sel := func(f netlink.Flow) bool {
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
	}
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
	// The link first: with the table gone and the link still up, peers
	// would have a moment with no policy at all.
	k.nl.DeleteLink(k.name)
	k.nl.DeleteTable(TableName)
	k.nl.Close()
	return nil
}
