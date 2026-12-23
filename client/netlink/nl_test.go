// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The expected byte layouts below were worked out by hand from
// linux/netlink.h, rtnetlink.h, wireguard.h and nf_tables.h, assuming a
// little-endian host (netlink headers are host order).
func littleEndian(t *testing.T) {
	t.Helper()
	if ne.Uint16([]byte{1, 0}) != 1 {
		t.Skip("expected layouts are for little-endian hosts")
	}
}

func h(s string) []byte {
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		panic(err)
	}
	return b
}

func eqBytes(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Fatalf("%s:\n got  %x\n want %x", what, got, want)
	}
}

func TestAttrEncoding(t *testing.T) {
	littleEndian(t)
	var e encoder
	e.u32(1, 0x01020304)
	e.str(2, "abc")   // 4+4, no padding
	e.str(3, "abcde") // 4+6, 2 bytes padding
	n := e.nest(7)
	e.u8(1, 9)
	e.be16(2, 0x1234)
	e.end(n)
	eqBytes(t, "attrs", e.b, h(`
		08000100 04030201
		08000200 61626300
		0a000300 61626364 65000000
		14000780 05000100 09000000 06000200 12340000`))

	as, err := parseAttrs(e.b)
	if err != nil || len(as) != 4 {
		t.Fatalf("parse: %v %d", err, len(as))
	}
	if as[3].typ != 7 || !as[3].nested || as[2].typ != 3 || string(as[2].data) != "abcde\x00" {
		t.Fatalf("parse: %+v", as)
	}
	inner, _ := attrMap(as[3].data)
	if getU8(inner, 1) != 9 || !bytes.Equal(inner[2], []byte{0x12, 0x34}) {
		t.Fatalf("nested: %v", inner)
	}
	if _, err := parseAttrs(h("0a000100 0000")); err == nil {
		t.Fatal("truncated attribute accepted")
	}
}

func TestNewLinkMessage(t *testing.T) {
	littleEndian(t)
	r := newLinkRequest("wg0", "wireguard")
	r.flags |= flagRequest | flagAck
	eqBytes(t, "RTM_NEWLINK", r.marshal(1, 0), h(`
		3c000000 1000 0506 01000000 00000000
		00 00 0000 00000000 00000000 00000000
		08000300 77673000
		14001280 0e000100 77697265 67756172 64000000`))
}

func TestSetLinkAndAddrMessages(t *testing.T) {
	littleEndian(t)
	eqBytes(t, "set up+mtu", setLinkRequest("wg0", iffUp, iffUp, 1420).data, h(`
		00 00 0000 00000000 01000000 01000000
		08000300 77673000
		08000400 8c050000`))
	eqBytes(t, "add v4 addr", addrRequest(rtmNewAddr, 0, 7, netip.MustParsePrefix("10.96.0.5/16")).data, h(`
		02 10 00 00 07000000
		08000200 0a600005
		08000100 0a600005`))
	eqBytes(t, "v6 route", routeRequest(rtmNewRoute, 0, 7, Route{Dst: netip.MustParsePrefix("fd00:1::/32"), Metric: 5}).data, h(`
		0a 20 00 00 fe 04 00 01 00000000
		14000100 fd000001 00000000 00000000 00000000
		08000400 07000000
		08000600 05000000
		08000f00 fe000000`))
	// Deleting matches any protocol/scope; v4 routes are scope link.
	d := routeRequest(rtmDelRoute, 0, 7, Route{Dst: netip.MustParsePrefix("10.1.0.0/16"), Table: 1000})
	eqBytes(t, "v4 del route hdr", d.data[:12], h("02 10 00 00 fc 00 ff 01 00000000"))
	eqBytes(t, "default route has no RTA_DST", routeRequest(rtmNewRoute, 0, 1, Route{Dst: netip.MustParsePrefix("0.0.0.0/0")}).data[12:16], h("08000400"))
	// An unreachable route: type 7, scope universe, no output interface.
	eqBytes(t, "unreachable route", unreachableRequest(rtmNewRoute, 0, Route{Dst: netip.MustParsePrefix("10.96.0.0/12"), Metric: 9}).data, h(`
		02 0c 00 00 fe 04 00 07 00000000
		08000100 0a600000
		08000600 09000000
		08000f00 fe000000`))
}

func TestParseMessagesAndErrors(t *testing.T) {
	littleEndian(t)
	ack := h("24000000 0200 0001 07000000 00000000  00000000  10000000 1000 0500 07000000 00000000")
	extErr := h(`34000000 0200 0003 08000000 00000000
		efffffff
		20000000 1000 0506 08000000 00000000
		0e000100 62616420 7468696e 67000000`)
	ms, err := parseMessages(append(ack, extErr...))
	if err != nil || len(ms) != 2 {
		t.Fatalf("parseMessages: %v %d", err, len(ms))
	}
	if ms[0].typ != nlmError || ms[0].seq != 7 || ms[1].seq != 8 {
		t.Fatalf("headers: %+v", ms)
	}
	if errno, _, err := parseError(ms[0]); err != nil || errno != 0 {
		t.Fatalf("ack: %v %v", errno, err)
	}
	errno, msg, err := parseError(ms[1])
	if err != nil || errno != syscall.EEXIST || msg != "bad thing" {
		t.Fatalf("ext error: %v %q %v", errno, msg, err)
	}
	e := &Error{Op: "x", Errno: errno, Msg: msg}
	if !errors.Is(e, syscall.EEXIST) || !strings.Contains(e.Error(), "bad thing") {
		t.Fatalf("Error: %v", e)
	}
	// Uncapped error: the original message is echoed in full.
	unc := message{typ: nlmError, flags: flagAckTLVs, data: h(`
		feffffff
		18000000 1000 0500 01000000 00000000 aabbccdd 11223344
		08000100 6f6b0000`)}
	if errno, msg, _ := parseError(unc); errno != syscall.ENOENT || msg != "ok" {
		t.Fatalf("uncapped: %v %q", errno, msg)
	}
	if _, err := parseMessages(h("ff000000 0200 0000 00000000 00000000")); err == nil {
		t.Fatal("bad length accepted")
	}
	if doneError(message{data: h("f9ffffff")}) != syscall.Errno(7) {
		t.Fatal("NLMSG_DONE error")
	}
}

func TestSockaddr(t *testing.T) {
	littleEndian(t)
	v4 := netip.MustParseAddrPort("192.0.2.1:51820")
	eqBytes(t, "sockaddr_in", encodeSockaddr(v4), h("0200 ca6c c0000201 0000000000000000"))
	v6 := netip.MustParseAddrPort("[2001:db8::1]:443")
	eqBytes(t, "sockaddr_in6", encodeSockaddr(v6), h("0a00 01bb 00000000 20010db8000000000000000000000001 00000000"))
	mapped := netip.MustParseAddrPort("[::ffff:192.0.2.1]:51820")
	eqBytes(t, "mapped is sent as v4", encodeSockaddr(mapped), encodeSockaddr(v4))
	for _, ap := range []netip.AddrPort{v4, v6} {
		if got := decodeSockaddr(encodeSockaddr(ap)); got != ap {
			t.Fatalf("roundtrip %v -> %v", ap, got)
		}
	}
	if decodeSockaddr(nil).IsValid() || decodeSockaddr(h("0200 0000")).IsValid() {
		t.Fatal("short sockaddr decoded")
	}
}

func TestPresharedKeyMessage(t *testing.T) {
	littleEndian(t)
	var peer, psk Key
	for i := range peer {
		peer[i], psk[i] = 1, 2
	}
	cfg := DeviceConfig{Peers: []PeerConfig{{PublicKey: peer, UpdateOnly: true, PresharedKey: &psk}}}
	rs := setDeviceRequests(0x15, "wg0", &cfg, defaultWireGuardMsgBudget)
	if len(rs) != 1 || rs[0].typ != 0x15 {
		t.Fatalf("%d requests", len(rs))
	}
	want := h(`01010000
		08000200 77673000
		58000880
		  54000080
		    24000100` + strings.Repeat("01", 32) + `
		    08000300 04000000
		    24000200` + strings.Repeat("02", 32))
	eqBytes(t, "PSK rotation", rs[0].data, want)
}

func TestSetDeviceMessage(t *testing.T) {
	littleEndian(t)
	priv := Key{31: 0x40}
	ka := 25 * time.Second
	cfg := DeviceConfig{
		PrivateKey: &priv, ListenPort: ptrTo(uint16(51820)), FirewallMark: ptrTo(uint32(7)), ReplacePeers: true,
		Peers: []PeerConfig{{
			PublicKey: Key{0: 9}, Endpoint: netip.MustParseAddrPort("192.0.2.1:51820"), PersistentKeepalive: &ka,
			ReplaceAllowedIPs: true, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.96.0.7/16")},
		}, {PublicKey: Key{0: 8}, Remove: true, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}},
	}
	rs := setDeviceRequests(0x15, "wg0", &cfg, defaultWireGuardMsgBudget)
	if len(rs) != 1 {
		t.Fatalf("%d requests", len(rs))
	}
	want := h(`01010000
		08000200 77673000
		24000300` + strings.Repeat("00", 31) + `40
		06000600 6cca0000
		08000700 07000000
		08000500 01000000
		a0000880
		  6c000080
		    24000100 09` + strings.Repeat("00", 31) + `
		    08000300 02000000
		    14000400 0200ca6c c0000201 00000000 00000000
		    06000500 19000000
		    20000980
		      1c000080 06000100 02000000 08000200 0a600000 05000300 10000000
		  30000080
		    24000100 08` + strings.Repeat("00", 31) + `
		    08000300 01000000`)
	eqBytes(t, "SET_DEVICE", rs[0].data, want)
}

func ptrTo[T any](v T) *T { return &v }

// TestSetDeviceSplit checks that a large configuration is split into
// messages under the budget and that, read back with the GET parser
// (the attribute numbering is shared), nothing is lost.
func TestSetDeviceSplit(t *testing.T) {
	var cfg DeviceConfig
	cfg.ReplacePeers = true
	cfg.PrivateKey = &Key{1}
	total := 0
	for i := range 40 {
		p := PeerConfig{PublicKey: Key{0: byte(i + 1)}, ReplaceAllowedIPs: true, Endpoint: netip.MustParseAddrPort("[2001:db8::1]:1")}
		n := 3
		if i == 7 {
			n = 900 // one peer bigger than a message
		}
		for j := range n {
			p.AllowedIPs = append(p.AllowedIPs, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), byte(j >> 8), byte(j)}), 32))
		}
		total += n
		cfg.Peers = append(cfg.Peers, p)
	}
	const budget = 4096
	rs := setDeviceRequests(0x15, "wg0", &cfg, budget)
	if len(rs) < 5 {
		t.Fatalf("only %d messages", len(rs))
	}
	var ms []message
	for i, r := range rs {
		if len(r.data) > budget {
			t.Fatalf("message %d is %d bytes", i, len(r.data))
		}
		am, err := attrMap(r.data[genlHdrLen:])
		if err != nil {
			t.Fatal(err)
		}
		_, hasFlags := am[wgDeviceAFlags]
		_, hasKey := am[wgDeviceAPrivateKey]
		if (i == 0) != hasFlags || (i == 0) != hasKey || getStr(am, wgDeviceAIfname) != "wg0" {
			t.Fatalf("message %d: device attributes misplaced", i)
		}
		ms = append(ms, message{data: r.data})
	}
	d, err := parseDevice(ms)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Peers) != len(cfg.Peers) {
		t.Fatalf("%d peers after split, want %d", len(d.Peers), len(cfg.Peers))
	}
	n := 0
	for i, p := range d.Peers {
		if p.PublicKey != cfg.Peers[i].PublicKey || len(p.AllowedIPs) != len(cfg.Peers[i].AllowedIPs) {
			t.Fatalf("peer %d: %d allowed IPs, want %d", i, len(p.AllowedIPs), len(cfg.Peers[i].AllowedIPs))
		}
		for j := range p.AllowedIPs {
			if p.AllowedIPs[j] != cfg.Peers[i].AllowedIPs[j] {
				t.Fatalf("peer %d ip %d differs", i, j)
			}
		}
		n += len(p.AllowedIPs)
	}
	if n != total {
		t.Fatalf("%d allowed IPs, want %d", n, total)
	}
	// Continuation fragments must not repeat REPLACE_ALLOWEDIPS (it would
	// drop the IPs sent before).
	frags := peerFragments(&cfg.Peers[7], 1024)
	if len(frags) < 2 {
		t.Fatalf("big peer not fragmented")
	}
	for i, f := range frags {
		as, _ := parseAttrs(f)
		pm, _ := attrMap(as[0].data)
		if flags := getU32(pm, wgPeerAFlags); (i == 0) != (flags&wgPeerFReplaceAllowedIPs != 0) {
			t.Fatalf("fragment %d flags %d", i, flags)
		}
		if _, ok := pm[wgPeerAEndpoint]; ok != (i == 0) {
			t.Fatalf("fragment %d endpoint presence", i)
		}
	}
}

func TestParseDeviceDump(t *testing.T) {
	littleEndian(t)
	// Two dump messages; the second continues peer A's allowed IPs.
	m1 := encoder{b: genlHeader(wgCmdGetDevice, 1)}
	m1.u32(wgDeviceAIfindex, 12)
	m1.str(wgDeviceAIfname, "wg0")
	m1.attr(wgDeviceAPublicKey, bytes.Repeat([]byte{5}, 32))
	m1.u16(wgDeviceAListenPort, 51820)
	m1.u32(wgDeviceAFwmark, 0x10)
	ps := m1.nest(wgDeviceAPeers)
	p := m1.nest(0)
	m1.attr(wgPeerAPublicKey, bytes.Repeat([]byte{0xa}, 32))
	m1.attr(wgPeerAEndpoint, encodeSockaddr(netip.MustParseAddrPort("192.0.2.1:9")))
	m1.u16(wgPeerAKeepalive, 25)
	ts := ne.AppendUint64(nil, 1700000000)
	ts = ne.AppendUint64(ts, 500)
	m1.attr(wgPeerALastHandshakeTime, ts)
	m1.attr(wgPeerARxBytes, ne.AppendUint64(nil, 1000))
	m1.attr(wgPeerATxBytes, ne.AppendUint64(nil, 2000))
	m1.u32(wgPeerAProtocolVersion, 1)
	ai := m1.nest(wgPeerAAllowedIPs)
	ip := m1.nest(0)
	m1.u16(wgAllowedIPAFamily, familyInet4)
	m1.attr(wgAllowedIPAIPAddr, []byte{10, 0, 0, 1})
	m1.u8(wgAllowedIPACidrMask, 32)
	m1.end(ip)
	m1.end(ai)
	m1.end(p)
	m1.end(ps)

	m2 := encoder{b: genlHeader(wgCmdGetDevice, 1)}
	m2.u32(wgDeviceAIfindex, 12)
	m2.str(wgDeviceAIfname, "wg0")
	ps = m2.nest(wgDeviceAPeers)
	p = m2.nest(0)
	m2.attr(wgPeerAPublicKey, bytes.Repeat([]byte{0xa}, 32))
	ai = m2.nest(wgPeerAAllowedIPs)
	ip = m2.nest(0)
	m2.u16(wgAllowedIPAFamily, familyInet6)
	m2.attr(wgAllowedIPAIPAddr, netip.MustParseAddr("fd00::").AsSlice())
	m2.u8(wgAllowedIPACidrMask, 64)
	m2.end(ip)
	m2.end(ai)
	m2.end(p)
	p = m2.nest(0)
	m2.attr(wgPeerAPublicKey, bytes.Repeat([]byte{0xb}, 32))
	m2.end(p)
	m2.end(ps)

	d, err := parseDevice([]message{{data: m1.b}, {data: m2.b}})
	if err != nil {
		t.Fatal(err)
	}
	if d.Index != 12 || d.Name != "wg0" || d.ListenPort != 51820 || d.FirewallMark != 0x10 || d.PublicKey[0] != 5 || len(d.Peers) != 2 {
		t.Fatalf("device %+v", d)
	}
	a := d.Peers[0]
	if a.Endpoint.String() != "192.0.2.1:9" || a.PersistentKeepalive != 25*time.Second || a.LastHandshake.Unix() != 1700000000 ||
		a.LastHandshake.Nanosecond() != 500 || a.RxBytes != 1000 || a.TxBytes != 2000 || a.ProtocolVersion != 1 ||
		len(a.AllowedIPs) != 2 || a.AllowedIPs[1].String() != "fd00::/64" {
		t.Fatalf("peer A %+v", a)
	}
	if b := d.Peers[1]; b.PublicKey[0] != 0xb || b.Endpoint.IsValid() || !b.LastHandshake.IsZero() {
		t.Fatalf("peer B %+v", b)
	}
}

func TestKey(t *testing.T) {
	k := Key{0: 1, 31: 2}
	got, err := ParseKey(k.String())
	if err != nil || got != k {
		t.Fatalf("ParseKey(%s) = %v, %v", k, got, err)
	}
	if _, err := ParseKey("AAAA"); err == nil {
		t.Fatal("short key accepted")
	}
	if !(Key{}).IsZero() || k.IsZero() {
		t.Fatal("IsZero")
	}
}

func TestValidation(t *testing.T) {
	for _, n := range []string{"", "a/b", "this-name-is-too-long", "a b", "x:1"} {
		if validIfname(n) == nil {
			t.Errorf("ifname %q accepted", n)
		}
	}
	if validIfname("subspace0") != nil {
		t.Error("subspace0 refused")
	}
	if validatePeer(&PeerConfig{}) == nil {
		t.Error("peer without key accepted")
	}
	long := 70000 * time.Second
	if validatePeer(&PeerConfig{PublicKey: Key{1}, PersistentKeepalive: &long}) == nil {
		t.Error("keepalive overflow accepted")
	}
	c := &Client{} // validation happens before any socket is touched
	if err := c.SetLinkMTU("wg0", 20); err == nil {
		t.Error("tiny MTU accepted")
	}
	if err := c.AddAddress("wg0", netip.Prefix{}); err == nil {
		t.Error("invalid prefix accepted")
	}
}

func TestBatchAndExprLayout(t *testing.T) {
	littleEndian(t)
	begin, end := batchEnds()
	eqBytes(t, "batch begin", begin.marshal(5, 0), h("14000000 1000 0100 05000000 00000000 0000000a"))
	eqBytes(t, "batch end", end.marshal(6, 0), h("14000000 1100 0100 06000000 00000000 0000000a"))

	var e encoder
	(&exprList{&e}).ctState(ctStateEstablished | ctStateRelated)
	eqBytes(t, "ct state established,related", e.b, h(`
		20000180 07000100 63740000
		  14000280 08000100 00000001 08000200 00000000
		44000180 0c000100 62697477 69736500
		  34000280 08000100 00000001 08000200 00000001 08000300 00000004
		    0c000480 08000100 06000000
		    0c000580 08000100 00000000
		2c000180 08000100 636d7000
		  20000280 08000100 00000001 08000200 00000001
		    0c000380 08000100 00000000`))

	e = encoder{}
	(&exprList{&e}).verdict(nftJump, "mesh")
	eqBytes(t, "jump mesh", e.b, h(`
		3c000180 0e000100 696d6d65 64696174 65000000
		  28000280 08000100 00000000
		    1c000280 18000280 08000100 fffffffd 09000200 6d657368 00000000`))
}

func TestIntervals(t *testing.T) {
	pfx := func(ss ...string) []interval {
		var iv []interval
		for _, s := range ss {
			iv = append(iv, prefixInterval(netip.MustParsePrefix(s)))
		}
		return iv
	}
	got := intervalElems(mergeIntervals(pfx("10.97.0.0/16", "10.96.4.0/24", "10.96.0.0/16", "10.253.0.2/32", "10.253.0.3/32", "255.255.255.0/24")))
	want := []setElem{
		{key: []byte{10, 96, 0, 0}}, {key: []byte{10, 98, 0, 0}, end: true}, // /16s merged, /24 absorbed
		{key: []byte{10, 253, 0, 2}}, {key: []byte{10, 253, 0, 4}, end: true}, // adjacent hosts merged
		{key: []byte{255, 255, 255, 0}}, // reaches the top: no end element
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if !bytes.Equal(got[i].key, want[i].key) || got[i].end != want[i].end {
			t.Fatalf("elem %d: %v, want %v", i, got[i], want[i])
		}
	}
	ports := mergeIntervals([]interval{portInterval(PortRange{8000, 8010}), portInterval(PortRange{22, 22}), portInterval(PortRange{8005, 9000})})
	if len(ports) != 2 || !bytes.Equal(ports[1].hi, []byte{0x23, 0x28}) {
		t.Fatalf("ports %v", ports)
	}
	v6 := intervalElems(mergeIntervals(pfx("fd00::/64")))
	if len(v6) != 2 || !bytes.Equal(v6[1].key, netip.MustParseAddr("fd00:0:0:1::").AsSlice()) {
		t.Fatalf("v6 %v", v6)
	}
	if all := intervalElems(mergeIntervals(pfx("0.0.0.0/0"))); len(all) != 1 {
		t.Fatalf("0/0: %v", all)
	}
}

func TestValidateSpec(t *testing.T) {
	good := TableSpec{
		Interface: "subspace0",
		Sets:      []Set{{Name: "core", Family: IPv4, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/16")}}},
		Allow:     []Allow{{Source: "core", Proto: ProtoTCP, Ports: []PortRange{{22, 22}}}, {Proto: ProtoICMP}},
	}
	if err := validateSpec("subspace", &good); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(s *TableSpec) string{
		"bad table name":   func(s *TableSpec) string { return "sub space" },
		"no interface":     func(s *TableSpec) string { s.Interface = ""; return "t" },
		"unknown set":      func(s *TableSpec) string { s.Allow[0].Source = "nope"; return "t" },
		"ports w/o proto":  func(s *TableSpec) string { s.Allow[1].Ports = []PortRange{{1, 2}}; return "t" },
		"icmp types tcp":   func(s *TableSpec) string { s.Allow[0].ICMPTypes = []uint8{8}; return "t" },
		"reversed range":   func(s *TableSpec) string { s.Allow[0].Ports = []PortRange{{9, 2}}; return "t" },
		"family mismatch":  func(s *TableSpec) string { s.Sets[0].Family = IPv6; return "t" },
		"reserved name":    func(s *TableSpec) string { s.Sets[0].Name = "__x"; return "t" },
		"duplicate set":    func(s *TableSpec) string { s.Sets = append(s.Sets, s.Sets[0]); return "t" },
		"missing family":   func(s *TableSpec) string { s.Sets[0].Family = 0; return "t" },
		"digit first name": func(s *TableSpec) string { return "1t" },
		"invalid local":    func(s *TableSpec) string { s.Local = []netip.Addr{{}}; return "t" },
		"4in6 local":       func(s *TableSpec) string { s.Local = []netip.Addr{netip.MustParseAddr("::ffff:10.0.0.1")}; return "t" },
		"invalid peer":     func(s *TableSpec) string { s.Peers = []netip.Addr{{}}; return "t" },
		"4in6 peer":        func(s *TableSpec) string { s.Peers = []netip.Addr{netip.MustParseAddr("::ffff:10.0.0.1")}; return "t" },
		"own set name":     func(s *TableSpec) string { s.Sets[0].Name = "peers4"; return "t" },
		"meter set name":   func(s *TableSpec) string { s.Sets[0].Name = "newsrc6"; return "t" },
		"bridge set name":  func(s *TableSpec) string { s.Sets[0].Name = "hostbridges"; return "t" },
		"bad bridge name":  func(s *TableSpec) string { s.HostBridges = []string{"br/0"}; return "t" },
		"negative limit":   func(s *TableSpec) string { s.PerSourceLimit = -1; return "t" },
		"expiry pre-epoch": func(s *TableSpec) string { s.Expires = time.Unix(-5, 0); return "t" },
	}
	for name, mutate := range bad {
		s := good
		s.Sets = append([]Set(nil), good.Sets...)
		s.Allow = append([]Allow(nil), good.Allow...)
		if validateSpec(mutate(&s), &s) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestApplyTableBatch checks the shape of the compiled batch: the
// replace idiom first, sets before the rules that use them, and the base
// chains jumping to the mesh chain last.
func TestApplyTableBatch(t *testing.T) {
	spec := TableSpec{
		Interface: "subspace0",
		Local:     []netip.Addr{netip.MustParseAddr("10.97.0.2"), netip.MustParseAddr("fd00::2")},
		Peers:     []netip.Addr{netip.MustParseAddr("10.97.0.3"), netip.MustParseAddr("10.97.0.3"), netip.MustParseAddr("fd00::3")},
		Sets:      []Set{{Name: "core", Family: IPv4, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/16")}}},
		Allow:     []Allow{{Source: "core", Proto: ProtoTCP, Ports: []PortRange{{22, 22}, {80, 90}}}},

		HostBridges: []string{"docker0", "br-1", "docker0"},
	}
	ops := func(spec TableSpec) []string {
		var ops []string
		for _, r := range applyTableRequests("subspace", &spec, nil) {
			if r.typ>>8 != nfnlSubsysNFTables {
				t.Fatalf("message type %#x outside nf_tables", r.typ)
			}
			ops = append(ops, r.op)
		}
		return ops
	}
	want := []string{
		"add table inet subspace", "delete table inet subspace", "add table inet subspace",
		"add set hostbridges", "add elements to set hostbridges",
		"add chain guard", "add chain input",
		"add set core", "add elements to set core",
		"add set peers4", "add elements to set peers4", "add set peers6", "add elements to set peers6",
		"add chain mesh", "add chain allow", "add chain output", "add chain forward",
		"add rule: ct mark cut counter drop",
		"add rule: ct state established accept",
		"add rule: ct state related daddr 10.97.0.2 saddr . ct original saddr in peers accept",
		"add rule: ct state related daddr 10.97.0.2 saddr . ct original daddr in peers accept",
		"add rule: ct state related daddr fd00::2 saddr . ct original saddr in peers accept",
		"add rule: ct state related daddr fd00::2 saddr . ct original daddr in peers accept",
		"add rule: ct state related counter drop",
		"add rule: ct state invalid drop",
		"add rule: daddr 10.97.0.2 jump allow", "add rule: daddr fd00::2 jump allow",
		"add rule: counter drop",
		"add set __set%d", "add elements to set __set%d", "add rule: allow 0",
		"add rule: iifname subspace0 jump mesh",
		"add rule: daddr 10.97.0.2 not from subspace0, lo or the host's bridges: drop", "add rule: daddr 10.97.0.2 not from subspace0 or lo: drop",
		"add rule: daddr fd00::2 not from subspace0, lo or the host's bridges: drop", "add rule: daddr fd00::2 not from subspace0 or lo: drop",
		"add rule: oifname subspace0 ct mark cut counter drop",
		"add rule: oifname subspace0 ct state new tcp not syn counter drop",
		"add rule: iifname subspace0 ct mark cut counter drop",
		"add rule: oifname subspace0 ct mark cut counter drop",
		"add rule: oifname subspace0 ct state new tcp not syn counter drop",
		"add rule: iifname subspace0 ct state established accept",
		"add rule: iifname subspace0 ct state related ip saddr . ct original saddr in peers accept",
		"add rule: iifname subspace0 ct state related ip saddr . ct original daddr in peers accept",
		"add rule: iifname subspace0 ct state related ip6 saddr . ct original saddr in peers accept",
		"add rule: iifname subspace0 ct state related ip6 saddr . ct original daddr in peers accept",
		"add rule: iifname subspace0 counter drop",
	}
	if got := ops(spec); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("batch:\n%s", strings.Join(got, "\n"))
	}
	rs := applyTableRequests("subspace", &spec, nil)
	if rs[1].flags != 0 || rs[0].flags != flagCreate {
		t.Fatal("replace idiom flags")
	}
	// A peer address appears once in its set, paired with itself.
	for _, r := range rs {
		if r.op == "add elements to set peers4" {
			pair := append(netip.MustParseAddr("10.97.0.3").AsSlice(), netip.MustParseAddr("10.97.0.3").AsSlice()...)
			if bytes.Count(r.data, pair) != 1 {
				t.Errorf("peers4 elements: %x", r.data)
			}
		}
	}

	// The guard alone: the two chains that drop the node's own addresses on
	// other interfaces, the first of them before anything rewrites a
	// destination.
	guard := spec
	guard.GuardOnly = true
	if got, want := ops(guard), slices.Concat(want[:7], []string{
		"add rule: daddr 10.97.0.2 not from subspace0, lo or the host's bridges: drop", "add rule: daddr 10.97.0.2 not from subspace0 or lo: drop",
		"add rule: daddr fd00::2 not from subspace0, lo or the host's bridges: drop", "add rule: daddr fd00::2 not from subspace0 or lo: drop",
	}); !slices.Equal(got, want) {
		t.Fatalf("the guard's batch:\n%s", strings.Join(got, "\n"))
	}
	for _, r := range rs {
		switch r.op {
		case "add elements to set hostbridges":
			if bytes.Count(r.data, ifnameBytes("docker0")) != 1 || bytes.Count(r.data, ifnameBytes("br-1")) != 1 {
				t.Errorf("hostbridges elements: %x", r.data)
			}
		case "add set hostbridges", "add set core":
			// Interface names are in the host's byte order, which nft(8) is
			// told so that it lists them; addresses are not.
			order := encoder{}
			order.attr(nftaSetUserdata, ne.AppendUint32([]byte{0, 4}, 1))
			if bytes.Contains(r.data, order.b) != (r.op == "add set hostbridges") {
				t.Errorf("%s: %x", r.op, r.data)
			}
		case "add chain guard":
			hook := encoder{}
			hook.be32(nftaHookHooknum, 0)               // prerouting
			hook.be32(nftaHookPrio, uint32(0xfffffe3e)) // -450
			if !bytes.Contains(r.data, hook.b) {
				t.Errorf("the guard chain's hook: %x lacks %x", r.data, hook.b)
			}
		}
	}

	// The per-source limit and the lease add their sets and rules.
	spec.PerSourceLimit = 100
	spec.Expires = time.Unix(2000000000, 0)
	got := strings.Join(ops(spec), "\n")
	for _, w := range []string{
		"add set peers4\nadd elements to set peers4\nadd set newsrc4\nadd set peers6\nadd elements to set peers6\nadd set newsrc6\nadd set lease\nadd elements to set lease\n",
		"add chain forward\nadd rule: meta time past lease counter drop\nadd rule: ct mark cut counter drop\n",
		"add rule: ct state invalid drop\nadd rule: ct state new not confirmed add saddr to newsrc4 ct count over 100 counter drop\n" +
			"add rule: ct state new not confirmed add saddr to newsrc6 ct count over 100 counter drop\nadd rule: daddr 10.97.0.2 jump allow\n",
		"add rule: oifname subspace0 meta time past lease counter drop\nadd rule: oifname subspace0 ct mark cut counter drop\n" +
			"add rule: oifname subspace0 ct state new tcp not syn counter drop\n" +
			"add rule: iifname subspace0 meta time past lease counter drop\nadd rule: oifname subspace0 meta time past lease counter drop\n" +
			"add rule: iifname subspace0 ct mark cut counter drop\nadd rule: oifname subspace0 ct mark cut counter drop\n" +
			"add rule: oifname subspace0 ct state new tcp not syn counter drop\n" +
			"add rule: iifname subspace0 ct state established accept\n",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("batch with a limit and a lease lacks\n%s\nin\n%s", w, got)
		}
	}
	// Applied to a table that is there, the batch touches everything but the
	// sets of counts, and says the same.
	fresh, kept := "", ""
	for _, r := range applyTableRequests("subspace", &spec, nil) {
		fresh += r.op + "\n"
	}
	for _, r := range applyTableRequests("subspace", &spec, []string{"hostbridges", "core", "older", "newsrc4", "peers4", "newsrc6", "lease"}) {
		kept += r.op + "\n"
	}
	const table = "add table inet subspace\n"
	anew, okAnew := strings.CutPrefix(fresh, table+"delete table inet subspace\n"+table)
	kept, okKept := strings.CutPrefix(kept, table+"flush table inet subspace\ndelete set hostbridges\ndelete set core\ndelete set older\ndelete set peers4\ndelete set lease\n")
	if !okAnew || !okKept || anew != kept {
		t.Errorf("made anew:\n%s\nand with the counts kept:\n%s", anew, kept)
	}
	// The lease is the interval from the epoch to its end, in nanoseconds,
	// big endian; the end element is the first instant after it.
	elems := leaseElems(spec.Expires)
	if len(elems) != 2 || !bytes.Equal(elems[0].key, make([]byte, 8)) || elems[0].end ||
		!bytes.Equal(elems[1].key, []byte{0x1b, 0xc1, 0x6d, 0x67, 0x4e, 0xc8, 0x00, 0x01}) || !elems[1].end {
		t.Errorf("lease elements: %+v", elems)
	}
}

// An ICMP Allow admits only the echo request as new, unless it names its
// types, as the userspace filter does: every ICMP type from an allowed
// source used to be accepted (round-7). Each type is its own rule, which
// matches the transport header's first byte.
func TestAllowICMPTypes(t *testing.T) {
	spec := TableSpec{
		Interface: "subspace0",
		Local:     []netip.Addr{netip.MustParseAddr("10.97.0.2")},
		Sets: []Set{{Name: "core", Family: IPv4, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/16")}},
			{Name: "core6", Family: IPv6, Prefixes: []netip.Prefix{netip.MustParsePrefix("fd00::/64")}}},
		Allow: []Allow{
			{Source: "core", Proto: ProtoICMP},
			{Source: "core6", Proto: ProtoICMPv6},
			{Proto: ProtoICMPv6, ICMPTypes: []uint8{128, 135, 136, 135}},
			{Source: "core", Proto: ProtoTCP},
		},
	}
	if err := validateSpec("subspace", &spec); err != nil {
		t.Fatal(err)
	}
	typeMatch := func(typ byte) []byte {
		x := exprList{&encoder{}}
		x.meta(nftMetaL4Proto)
		x.cmp(nftCmpEq, []byte{map[bool]byte{true: ProtoICMP, false: ProtoICMPv6}[typ == 8 || typ == 13]})
		x.payload(nftPayloadTransport, 0, 1)
		x.cmp(nftCmpEq, []byte{typ})
		return x.e.b
	}
	anyType := func() []byte {
		x := exprList{&encoder{}}
		x.payload(nftPayloadTransport, 0, 1)
		return x.e.b
	}()
	want := map[string]byte{
		"add rule: allow 0 icmp type 8":   8,
		"add rule: allow 1 icmp type 128": 128,
		"add rule: allow 2 icmp type 128": 128,
		"add rule: allow 2 icmp type 135": 135,
		"add rule: allow 2 icmp type 136": 136,
	}
	seen := map[string]bool{}
	var allows []string
	for _, r := range applyTableRequests("subspace", &spec, nil) {
		if !strings.HasPrefix(r.op, "add rule: allow ") {
			continue
		}
		allows = append(allows, r.op)
		if typ, ok := want[r.op]; ok {
			seen[r.op] = true
			if !bytes.Contains(r.data, typeMatch(typ)) {
				t.Errorf("%s: no match on ICMP type %d", r.op, typ)
			}
			if bytes.Contains(r.data, typeMatch(13)) {
				t.Errorf("%s: matches the timestamp request", r.op)
			}
		} else if bytes.Contains(r.data, anyType) {
			t.Errorf("%s: matches an ICMP type", r.op)
		}
	}
	if len(seen) != len(want) || len(allows) != len(want)+1 {
		t.Fatalf("allow rules:\n%s", strings.Join(allows, "\n"))
	}
}

// The reply to a generation query: NFT_MSG_NEWGEN with the generation as a
// big-endian attribute, next to the committing process's pid and name.
func TestParseGeneration(t *testing.T) {
	littleEndian(t)
	newGen := message{typ: nfnlSubsysNFTables<<8 | nftMsgNewGen, data: h(`
		00 00 00 2a
		08000100 0001e240
		08000200 000004d2
		08000300 6e667400`)}
	gen, err := parseGeneration([]message{{typ: nfnlSubsysNFTables<<8 | nftMsgNewTable, data: h("01 00 00 00")}, newGen})
	if err != nil || gen != 123456 {
		t.Fatalf("generation %d, %v", gen, err)
	}
	for name, ms := range map[string][]message{
		"no message":        nil,
		"another message":   {{typ: nfnlSubsysNFTables<<8 | nftMsgNewTable, data: newGen.data}},
		"no generation":     {{typ: newGen.typ, data: h("00 00 00 2a 08000200 000004d2")}},
		"short generation":  {{typ: newGen.typ, data: h("00 00 00 2a 06000100 0001 0000")}},
		"header only":       {{typ: newGen.typ, data: h("00 00 00 2a")}},
		"truncated message": {{typ: newGen.typ, data: h("00 00")}},
	} {
		if gen, err := parseGeneration(ms); err == nil {
			t.Errorf("%s: generation %d without an error", name, gen)
		}
	}
	// The request is the one Supported already sends.
	eqBytes(t, "generation query", (&request{typ: getGenRequest().typ, flags: flagRequest | flagAck, data: getGenRequest().data}).marshal(7, 0),
		h("14000000 100a 0500 07000000 00000000 00000000"))
}

// A route dump read for unreachable routes finds them whatever device the
// kernel reports them on (IPv6 ones on lo), and leaves the device routes
// out; read for one interface's routes, the reverse.
func TestParseUnreachableRoutes(t *testing.T) {
	stop4 := Route{Dst: netip.MustParsePrefix("10.251.0.0/16"), Metric: 1<<31 - 1}
	stop6 := Route{Dst: netip.MustParsePrefix("fd00:251::/48"), Metric: 1<<31 - 1}
	dev := Route{Dst: netip.MustParsePrefix("10.251.0.0/16")}
	v6 := unreachableRequest(rtmNewRoute, 0, stop6).data
	e := encoder{b: append([]byte(nil), v6...)}
	e.u32(rtaOif, 1) // as the kernel reports it: on lo
	ms := []message{
		{typ: rtmNewRoute, data: unreachableRequest(rtmNewRoute, 0, stop4).data},
		{typ: rtmNewRoute, data: e.b},
		{typ: rtmNewRoute, data: routeRequest(rtmNewRoute, 0, 7, dev).data},
	}
	got, err := parseRoutesOf(ms, rtnUnreach, -1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != stop4 || got[1] != stop6 {
		t.Fatalf("unreachable routes: %+v", got)
	}
	got, err = parseRoutes(ms, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != dev {
		t.Fatalf("routes through the interface: %+v", got)
	}
}

// The out guard's batch: what leaves by the tunnel, the daemon's marked
// sockets and addresses off the internet pass, in that order, before the
// drop; mesh addresses are dropped before anything lets them out; and the
// forward chain leaves alone what comes out of the tunnel.
func TestOutGuardBatch(t *testing.T) {
	spec := OutGuardSpec{Interface: "subspace0", Mark: 1 << 29, Mesh: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")},
		Local:   []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fe80::/10")},
		Expires: time.Unix(2000000000, 0)}
	if err := spec.validate(); err != nil {
		t.Fatal(err)
	}
	var ops []string
	for _, r := range outGuardRequests("subspace_out", &spec) {
		if r.typ>>8 != nfnlSubsysNFTables {
			t.Fatalf("message type %#x outside nf_tables", r.typ)
		}
		ops = append(ops, r.op)
	}
	got := strings.Join(ops, "\n")
	for _, w := range []string{
		"add set lease\nadd elements to set lease\nadd set mesh4\nadd elements to set mesh4\nadd set local4\nadd elements to set local4\nadd set local6\nadd elements to set local6\n",
		"add chain output\nadd chain forward\n" +
			"add rule: meta time past lease accept\nadd rule: oifname subspace0 accept\nadd rule: oifname lo accept\nadd rule: meta mark daemon accept\n" +
			"add rule: ip daddr @mesh4 counter drop\nadd rule: udp sport 68 dport 67 accept\n" +
			"add rule: ip daddr @local4 accept\nadd rule: ip6 daddr @local6 accept\nadd rule: counter drop\n" +
			"add rule: meta time past lease accept\nadd rule: iifname subspace0 accept\nadd rule: oifname subspace0 accept\n" +
			"add rule: ip daddr @mesh4 counter drop\nadd rule: ip daddr @local4 accept\nadd rule: ip6 daddr @local6 accept\nadd rule: counter drop",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("the batch lacks\n%s\nin\n%s", w, got)
		}
	}
	if strings.Contains(got, "mesh6") {
		t.Errorf("a set for a family the mesh has no range in:\n%s", got)
	}
	for name, bad := range map[string]OutGuardSpec{
		"no mark":       {Interface: "subspace0", Local: spec.Local, Expires: spec.Expires},
		"no lease":      {Interface: "subspace0", Mark: 1, Local: spec.Local},
		"no IPv4 local": {Interface: "subspace0", Mark: 1, Local: []netip.Prefix{netip.MustParsePrefix("fe80::/10")}, Expires: spec.Expires},
		"no interface":  {Mark: 1, Local: spec.Local, Expires: spec.Expires},
	} {
		if bad.validate() == nil {
			t.Errorf("an out guard with %s was accepted", name)
		}
	}
}

// The end of a lease is read back as it was written, which is how a lease can
// be moved by whoever didn't set it (RenewLease wants the old end).
func TestParseLeaseEnd(t *testing.T) {
	end := time.Unix(2000000000, 0)
	b := &nftBuilder{table: "t"}
	b.setElems(nftMsgNewSetElem, setLease, 0, leaseElems(end))
	if len(b.rs) != 1 {
		t.Fatalf("%d messages for one lease", len(b.rs))
	}
	if got, err := parseLeaseEnd([]message{{typ: b.rs[0].typ, data: b.rs[0].data}}); err != nil || !got.Equal(end) {
		t.Fatalf("read back as %v, %v", got, err)
	}
	if got, err := parseLeaseEnd(nil); err == nil {
		t.Fatalf("a table with no lease ends at %v", got)
	}
}

// script is a socket that returns what a test wrote down for each read.
type script []error

func (s *script) Read(b []byte) (int, error) {
	if len(*s) == 0 {
		return 0, os.ErrClosed
	}
	err := (*s)[0]
	*s = (*s)[1:]
	if err != nil {
		return 0, err
	}
	return copy(b, "an event"), nil
}

// Any message is a value, and so is the kernel's word that the socket lost
// some; any other error ends it. A reader that is behind finds one value
// waiting, whatever the number of messages.
func TestForwardEvents(t *testing.T) {
	overrun := &os.PathError{Op: "read", Path: "nf_tables events", Err: syscall.ENOBUFS}
	for _, s := range []script{{nil}, {overrun}, {nil, overrun, nil}} {
		out := make(chan struct{}, 1)
		forwardEvents(&s, out)
		if _, ok := <-out; !ok {
			t.Fatal("no value")
		}
		if _, ok := <-out; ok {
			t.Fatal("more than one value waiting")
		}
	}
	out := make(chan struct{}, 1)
	forwardEvents(&script{&os.PathError{Op: "read", Err: syscall.EIO}, nil}, out)
	if _, ok := <-out; ok {
		t.Fatal("a value after the socket failed")
	}
}
