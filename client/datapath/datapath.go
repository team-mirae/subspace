// SPDX-License-Identifier: BSD-2-Clause

// Package datapath configures the node's tunnel: kernel WireGuard with
// nftables on Linux, or the userspace WireGuard device with its own stateful
// filter on macOS and on Linux without the wireguard module (spec §1a, §2,
// §4). The daemon drives either through the same interface.
package datapath

import (
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/team-mirae/subspace/client/wgdev"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Peer is one configured WireGuard peer.
type Peer struct {
	PublicKey  wireguard.PublicKey
	PSK        wireguard.PresharedKey
	Endpoint   netip.AddrPort
	AllowedIPs []netip.Prefix
	// Keepalive keeps NAT mappings open (0 = off).
	Keepalive time.Duration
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
	// others from changing (#30); the first error is returned.
	SetPeers(peers []Peer) error
	// SetMeshRanges routes the mesh's address ranges to the interface until
	// Close, for the same reason: no mesh address is reached any other way.
	SetMeshRanges(ranges []netip.Prefix) error
	// SetEndpoint points one peer at an endpoint (path selection: a direct
	// address, or the relay path's virtual/loopback endpoint) without
	// touching its sessions.
	SetEndpoint(peer wireguard.PublicKey, ep netip.AddrPort) error
	// SetPSK rotates one peer's pre-shared key; rekey asks for an
	// immediate handshake where the datapath supports it.
	SetPSK(peer wireguard.PublicKey, psk wireguard.PresharedKey, rekey bool) error
	// SetInbound replaces the inbound filter rules. Connections peers
	// opened that the new rules no longer allow are cut.
	SetInbound(rules []api.InboundRule) error
	// Stats reports per-peer state.
	Stats() map[wireguard.PublicKey]Stats
	// Close removes the interface, routes and filter.
	Close() error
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
}

// addRoutes routes to ifname every prefix of want that have doesn't hold
// yet, records it there, and returns the first error.
func addRoutes(osn osNet, ifname string, have map[netip.Prefix]bool, want []netip.Prefix) error {
	var firstErr error
	for _, p := range want {
		if have[p] {
			continue
		}
		if err := osn.addRoute(ifname, p); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		have[p] = true
	}
	return firstErr
}

// DefaultPort is the default WireGuard port; the PQ exchange uses Port+1.
const DefaultPort = 41820
