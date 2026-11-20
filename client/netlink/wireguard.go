// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// WireGuard generic netlink API (linux/wireguard.h).
const (
	wgCmdGetDevice = 0
	wgCmdSetDevice = 1

	wgDeviceFReplacePeers = 1

	wgDeviceAIfindex    = 1
	wgDeviceAIfname     = 2
	wgDeviceAPrivateKey = 3
	wgDeviceAPublicKey  = 4
	wgDeviceAFlags      = 5
	wgDeviceAListenPort = 6
	wgDeviceAFwmark     = 7
	wgDeviceAPeers      = 8

	wgPeerFRemoveMe          = 1
	wgPeerFReplaceAllowedIPs = 2
	wgPeerFUpdateOnly        = 4

	wgPeerAPublicKey           = 1
	wgPeerAPresharedKey        = 2
	wgPeerAFlags               = 3
	wgPeerAEndpoint            = 4
	wgPeerAKeepalive           = 5
	wgPeerALastHandshakeTime   = 6
	wgPeerARxBytes             = 7
	wgPeerATxBytes             = 8
	wgPeerAAllowedIPs          = 9
	wgPeerAProtocolVersion     = 10
	wgAllowedIPAFamily         = 1
	wgAllowedIPAIPAddr         = 2
	wgAllowedIPACidrMask       = 3
	sockaddrIn4Len             = 16
	sockaddrIn6Len             = 28
	maxKeepalive               = 65535 * time.Second
	defaultWireGuardMsgBudget  = 32 << 10
	allowedIPAttrMaxEncodedLen = 4 + 8 + 20 + 8 // nest + family + addr + mask
)

// KeySize is the length of WireGuard keys.
const KeySize = 32

// Key is a WireGuard private, public or preshared key. The zero Key means
// "none" (setting a zero private or preshared key removes it).
type Key [KeySize]byte

// String returns the key in base64, as wg(8) prints it.
func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// IsZero reports whether k is all zeros.
func (k Key) IsZero() bool { return k == Key{} }

// ParseKey decodes a base64 key as printed by wg(8).
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != KeySize {
		return k, errors.New("netlink: invalid WireGuard key")
	}
	copy(k[:], b)
	return k, nil
}

// DeviceConfig changes a WireGuard device. Nil fields are left unchanged.
type DeviceConfig struct {
	PrivateKey   *Key
	ListenPort   *uint16 // 0 picks a random port
	FirewallMark *uint32 // 0 clears the mark
	ReplacePeers bool    // remove every peer not listed in Peers
	Peers        []PeerConfig
}

// PeerConfig adds, changes or removes one peer. Zero fields are left
// unchanged, except where noted.
type PeerConfig struct {
	PublicKey Key
	// Remove deletes the peer; all other fields are ignored.
	Remove bool
	// UpdateOnly changes the peer only if it exists, never creating it.
	UpdateOnly bool
	// PresharedKey replaces the PSK when non-nil (a zero Key removes it).
	PresharedKey *Key
	// Endpoint is set when valid.
	Endpoint netip.AddrPort
	// PersistentKeepalive is set when non-nil (0 disables it); whole
	// seconds, at most 65535 s.
	PersistentKeepalive *time.Duration
	// ReplaceAllowedIPs makes AllowedIPs the complete list; otherwise
	// AllowedIPs are added to the existing ones.
	ReplaceAllowedIPs bool
	AllowedIPs        []netip.Prefix
}

// Device is the state of a WireGuard device as read from the kernel.
type Device struct {
	Name         string
	Index        int
	PrivateKey   Key
	PublicKey    Key
	ListenPort   uint16
	FirewallMark uint32
	Peers        []Peer
}

// Peer is the state of one peer as read from the kernel.
type Peer struct {
	PublicKey           Key
	PresharedKey        Key
	Endpoint            netip.AddrPort // invalid if none
	PersistentKeepalive time.Duration
	LastHandshake       time.Time // zero if never
	RxBytes, TxBytes    uint64
	AllowedIPs          []netip.Prefix
	ProtocolVersion     int
}

func encodeSockaddr(ap netip.AddrPort) []byte {
	a := ap.Addr().Unmap()
	var b []byte
	if a.Is4() {
		b = ne.AppendUint16(b, familyInet4)
		b = binary.BigEndian.AppendUint16(b, ap.Port())
		b = append(b, a.AsSlice()...)
		return append(b, make([]byte, 8)...)
	}
	b = ne.AppendUint16(b, familyInet6)
	b = binary.BigEndian.AppendUint16(b, ap.Port())
	b = binary.BigEndian.AppendUint32(b, 0) // flowinfo
	b = append(b, a.AsSlice()...)
	return ne.AppendUint32(b, 0) // scope id
}

func decodeSockaddr(b []byte) netip.AddrPort {
	if len(b) < 4 {
		return netip.AddrPort{}
	}
	port := binary.BigEndian.Uint16(b[2:])
	switch {
	case ne.Uint16(b) == familyInet4 && len(b) >= sockaddrIn4Len:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), port)
	case ne.Uint16(b) == familyInet6 && len(b) >= sockaddrIn6Len:
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])), port)
	}
	return netip.AddrPort{}
}

func validatePeer(p *PeerConfig) error {
	if p.PublicKey.IsZero() {
		return errors.New("netlink: peer without public key")
	}
	if p.Endpoint.IsValid() && (p.Endpoint.Addr().Zone() != "" || p.Endpoint.Addr().IsUnspecified()) {
		return fmt.Errorf("netlink: invalid endpoint %v", p.Endpoint)
	}
	if k := p.PersistentKeepalive; k != nil && (*k < 0 || *k > maxKeepalive) {
		return fmt.Errorf("netlink: invalid keepalive %v", *k)
	}
	for _, a := range p.AllowedIPs {
		if _, err := validPrefix(a); err != nil {
			return err
		}
	}
	return nil
}

// peerFragments encodes one peer as one or more WGDEVICE_A_PEERS entries,
// each at most budget bytes, splitting its allowed IPs when needed (a
// netlink attribute is limited to 64 KiB). Only the first fragment carries
// the flags and settings; later ones add allowed IPs to the same peer.
func peerFragments(p *PeerConfig, budget int) [][]byte {
	var frags [][]byte
	ips := p.AllowedIPs
	first := true
	for first || len(ips) > 0 {
		e := encoder{}
		n := e.nest(0)
		e.attr(wgPeerAPublicKey, p.PublicKey[:])
		var flags uint32
		if p.UpdateOnly {
			flags |= wgPeerFUpdateOnly
		}
		if first {
			if p.Remove {
				flags |= wgPeerFRemoveMe
			}
			if p.ReplaceAllowedIPs {
				flags |= wgPeerFReplaceAllowedIPs
			}
		}
		if flags != 0 {
			e.u32(wgPeerAFlags, flags)
		}
		if first && !p.Remove {
			if p.PresharedKey != nil {
				e.attr(wgPeerAPresharedKey, p.PresharedKey[:])
			}
			if p.Endpoint.IsValid() {
				e.attr(wgPeerAEndpoint, encodeSockaddr(p.Endpoint))
			}
			if p.PersistentKeepalive != nil {
				e.u16(wgPeerAKeepalive, uint16(*p.PersistentKeepalive/time.Second))
			}
		}
		if !p.Remove && len(ips) > 0 {
			an := e.nest(wgPeerAAllowedIPs)
			for k := 0; len(ips) > 0 && (k == 0 || len(e.b)+allowedIPAttrMaxEncodedLen+8 <= budget); k++ {
				a := ips[0].Masked()
				ips = ips[1:]
				in := e.nest(0)
				e.u16(wgAllowedIPAFamily, uint16(addrFamily(a.Addr())))
				e.attr(wgAllowedIPAIPAddr, a.Addr().AsSlice())
				e.u8(wgAllowedIPACidrMask, uint8(a.Bits()))
				e.end(in)
			}
			e.end(an)
		}
		if p.Remove {
			ips = nil
		}
		e.end(n)
		frags = append(frags, e.b)
		first = false
	}
	return frags
}

// setDeviceRequests builds the WG_CMD_SET_DEVICE messages for cfg. Large
// configurations are split across several messages; the device settings
// and REPLACE_PEERS go in the first.
func setDeviceRequests(family uint16, name string, cfg *DeviceConfig, budget int) []request {
	header := func(first bool) encoder {
		e := encoder{b: genlHeader(wgCmdSetDevice, wgGenlVersion)}
		e.str(wgDeviceAIfname, name)
		if first {
			if cfg.PrivateKey != nil {
				e.attr(wgDeviceAPrivateKey, cfg.PrivateKey[:])
			}
			if cfg.ListenPort != nil {
				e.u16(wgDeviceAListenPort, *cfg.ListenPort)
			}
			if cfg.FirewallMark != nil {
				e.u32(wgDeviceAFwmark, *cfg.FirewallMark)
			}
			if cfg.ReplacePeers {
				e.u32(wgDeviceAFlags, wgDeviceFReplacePeers)
			}
		}
		return e
	}
	var out []request
	op := "configure WireGuard device " + name
	e := header(true)
	peers := -1
	for i := range cfg.Peers {
		for _, f := range peerFragments(&cfg.Peers[i], budget-len(e.b)-8) {
			if peers >= 0 && len(e.b)+len(f) > budget {
				e.end(peers)
				out = append(out, request{typ: family, data: e.b, op: op})
				e = header(false)
				peers = -1
			}
			if peers < 0 {
				peers = e.nest(wgDeviceAPeers)
			}
			e.raw(f)
		}
	}
	if peers >= 0 {
		e.end(peers)
	}
	return append(out, request{typ: family, data: e.b, op: op})
}

// ConfigureDevice applies cfg to the WireGuard device called name. A large
// cfg may need several messages; they are sent in order, so with
// ReplacePeers the peer list is briefly incomplete while they apply.
func (c *Client) ConfigureDevice(name string, cfg DeviceConfig) error {
	if err := validIfname(name); err != nil {
		return err
	}
	for i := range cfg.Peers {
		if err := validatePeer(&cfg.Peers[i]); err != nil {
			return err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, family, err := c.wireguard()
	if err != nil {
		return err
	}
	rs := setDeviceRequests(family, name, &cfg, defaultWireGuardMsgBudget)
	defer func() {
		for _, r := range rs { // wipe key material from the buffers
			clear(r.data)
		}
	}()
	for _, r := range rs {
		if _, err := s.do(r); err != nil {
			return err
		}
	}
	return nil
}

// SetPresharedKey replaces the preshared key of one existing peer and
// touches nothing else (endpoint, allowed IPs, other peers and the
// session state are kept); it is one small message, cheap enough for the
// PQ PSK rotation every ~120 s (docs/spec.md §2). A zero psk removes the
// PSK. If the peer does not exist nothing happens: the kernel ignores
// UPDATE_ONLY peers it does not know, and no peer is created.
func (c *Client) SetPresharedKey(name string, peer, psk Key) error {
	return c.ConfigureDevice(name, DeviceConfig{Peers: []PeerConfig{{PublicKey: peer, UpdateOnly: true, PresharedKey: &psk}}})
}

// RemovePeer removes one peer from the device.
func (c *Client) RemovePeer(name string, peer Key) error {
	return c.ConfigureDevice(name, DeviceConfig{Peers: []PeerConfig{{PublicKey: peer, Remove: true}}})
}

func getDeviceRequest(family uint16, name string) request {
	e := encoder{b: genlHeader(wgCmdGetDevice, wgGenlVersion)}
	e.str(wgDeviceAIfname, name)
	return request{typ: family, data: e.b, op: "read WireGuard device " + name}
}

// parseDevice merges a multipart WG_CMD_GET_DEVICE dump. The kernel may
// split one peer's allowed IPs across messages; such continuations repeat
// the peer's public key and are merged into the previous peer.
func parseDevice(ms []message) (*Device, error) {
	d := &Device{}
	for _, m := range ms {
		if len(m.data) < genlHdrLen {
			continue
		}
		as, err := parseAttrs(m.data[genlHdrLen:])
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			switch a.typ {
			case wgDeviceAIfindex:
				if len(a.data) >= 4 {
					d.Index = int(ne.Uint32(a.data))
				}
			case wgDeviceAIfname:
				d.Name = getStr(map[uint16][]byte{0: a.data}, 0)
			case wgDeviceAPrivateKey:
				copy(d.PrivateKey[:], a.data)
			case wgDeviceAPublicKey:
				copy(d.PublicKey[:], a.data)
			case wgDeviceAListenPort:
				if len(a.data) >= 2 {
					d.ListenPort = ne.Uint16(a.data)
				}
			case wgDeviceAFwmark:
				if len(a.data) >= 4 {
					d.FirewallMark = ne.Uint32(a.data)
				}
			case wgDeviceAPeers:
				if err := parsePeers(d, a.data); err != nil {
					return nil, err
				}
			}
		}
	}
	return d, nil
}

func parsePeers(d *Device, b []byte) error {
	entries, err := parseAttrs(b)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		pm, err := attrMap(ent.data)
		if err != nil {
			return err
		}
		var p Peer
		copy(p.PublicKey[:], pm[wgPeerAPublicKey])
		var ips []netip.Prefix
		if raw, ok := pm[wgPeerAAllowedIPs]; ok {
			list, err := parseAttrs(raw)
			if err != nil {
				return err
			}
			for _, ia := range list {
				im, err := attrMap(ia.data)
				if err != nil {
					return err
				}
				a, ok := netip.AddrFromSlice(im[wgAllowedIPAIPAddr])
				if !ok {
					continue
				}
				ips = append(ips, netip.PrefixFrom(a, int(getU8(im, wgAllowedIPACidrMask))))
			}
		}
		if n := len(d.Peers); n > 0 && d.Peers[n-1].PublicKey == p.PublicKey {
			d.Peers[n-1].AllowedIPs = append(d.Peers[n-1].AllowedIPs, ips...)
			continue
		}
		copy(p.PresharedKey[:], pm[wgPeerAPresharedKey])
		p.Endpoint = decodeSockaddr(pm[wgPeerAEndpoint])
		p.PersistentKeepalive = time.Duration(getU16(pm, wgPeerAKeepalive)) * time.Second
		if ts := pm[wgPeerALastHandshakeTime]; len(ts) >= 16 {
			sec, nsec := int64(ne.Uint64(ts)), int64(ne.Uint64(ts[8:]))
			if sec != 0 || nsec != 0 {
				p.LastHandshake = time.Unix(sec, nsec)
			}
		}
		p.RxBytes = getU64(pm, wgPeerARxBytes)
		p.TxBytes = getU64(pm, wgPeerATxBytes)
		p.ProtocolVersion = int(getU32(pm, wgPeerAProtocolVersion))
		p.AllowedIPs = ips
		d.Peers = append(d.Peers, p)
	}
	return nil
}

// Device reads the WireGuard device called name, including every peer.
// The returned Device holds the private key; callers should not log it.
func (c *Client) Device(name string) (*Device, error) {
	if err := validIfname(name); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, family, err := c.wireguard()
	if err != nil {
		return nil, err
	}
	ms, err := s.dump(getDeviceRequest(family, name))
	if err != nil {
		return nil, err
	}
	d, err := parseDevice(ms)
	for _, m := range ms {
		clear(m.data)
	}
	return d, err
}
