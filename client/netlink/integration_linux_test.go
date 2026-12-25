// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package netlink

// Integration tests against the running kernel. They need root, the
// wireguard and nf_tables modules, and ip(8), wg(8) and nft(8) for
// cross-checking; run them with NETLINK_ROOT=1 (testdata/docker.sh does
// this in a privileged container). Every object uses a dedicated name
// (nltest*, nlveth*, nlcli, nlpeer, subspace_test) and is removed again.

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	testIf    = "nltest0"
	testIf2   = "nltest1"
	testTable = "subspace_test"
)

func needRoot(t *testing.T) *Client {
	t.Helper()
	if os.Getenv("NETLINK_ROOT") != "1" {
		t.Skip("set NETLINK_ROOT=1 to run kernel integration tests (needs root)")
	}
	c, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func sh(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func shQuiet(args ...string) { _ = exec.Command(args[0], args[1:]...).Run() }

func genKey(t *testing.T) (priv, pub Key) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	copy(priv[:], k.Bytes())
	priv[0] &= 248 // the kernel stores the clamped scalar
	priv[31] = priv[31]&127 | 64
	copy(pub[:], k.PublicKey().Bytes())
	return
}

func randKey(t *testing.T) Key {
	var k Key
	rand.Read(k[:])
	return k
}

func ptr[T any](v T) *T { return &v }

func freshLink(t *testing.T, c *Client, name string) {
	t.Helper()
	shQuiet("ip", "link", "del", name)
	if err := c.CreateWireGuard(name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shQuiet("ip", "link", "del", name) })
}

func TestIntegrationSupported(t *testing.T) {
	needRoot(t)
	s := Supported()
	t.Logf("Supported: %+v", s)
	if !s.OK() {
		t.Fatalf("kernel datapath not supported: wg=%v nft=%v", s.WireGuardErr, s.NFTablesErr)
	}
}

func TestIntegrationLink(t *testing.T) {
	c := needRoot(t)
	freshLink(t, c, testIf)
	if err := c.CreateWireGuard(testIf); !errors.Is(err, syscall.EEXIST) {
		t.Fatalf("second create: %v, want EEXIST", err)
	}
	if err := c.SetLinkMTU(testIf, 1380); err != nil {
		t.Fatal(err)
	}
	if err := c.SetLinkUp(testIf, true); err != nil {
		t.Fatal(err)
	}
	addrs := []netip.Prefix{netip.MustParsePrefix("10.250.0.1/24"), netip.MustParsePrefix("fd00:250::1/64")}
	for _, a := range addrs {
		if err := c.AddAddress(testIf, a); err != nil {
			t.Fatal(err)
		}
		if err := c.AddAddress(testIf, a); err != nil { // idempotent
			t.Fatal(err)
		}
	}
	routes := []Route{
		{Dst: netip.MustParsePrefix("10.251.0.0/16")},
		{Dst: netip.MustParsePrefix("fd00:251::/48"), Metric: 100},
		{Dst: netip.MustParsePrefix("10.252.0.0/16"), Table: 1000},
	}
	for _, r := range routes {
		if err := c.AddRoute(testIf, r); err != nil {
			t.Fatal(err)
		}
	}

	// Cross-check with ip(8).
	var links []struct {
		Ifname   string   `json:"ifname"`
		MTU      int      `json:"mtu"`
		Flags    []string `json:"flags"`
		LinkInfo struct {
			InfoKind string `json:"info_kind"`
		} `json:"linkinfo"`
		AddrInfo []struct {
			Local     string `json:"local"`
			Prefixlen int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	t.Log(sh(t, "ip", "-d", "link", "show", testIf))
	if err := json.Unmarshal([]byte(sh(t, "ip", "-d", "-j", "addr", "show", testIf)), &links); err != nil || len(links) != 1 {
		t.Fatalf("ip -j: %v %d", err, len(links))
	}
	l := links[0]
	if l.MTU != 1380 || l.LinkInfo.InfoKind != "wireguard" || !slices.Contains(l.Flags, "UP") {
		t.Fatalf("ip shows %+v", l)
	}
	var ipAddrs []string
	for _, a := range l.AddrInfo {
		if !strings.HasPrefix(a.Local, "fe80") {
			ipAddrs = append(ipAddrs, fmt.Sprintf("%s/%d", a.Local, a.Prefixlen))
		}
	}
	sort.Strings(ipAddrs)
	if want := []string{"10.250.0.1/24", "fd00:250::1/64"}; !slices.Equal(ipAddrs, want) {
		t.Fatalf("ip addr: %v, want %v", ipAddrs, want)
	}
	r4 := sh(t, "ip", "route", "show", "dev", testIf)
	r6 := sh(t, "ip", "-6", "route", "show", "dev", testIf)
	rt := sh(t, "ip", "route", "show", "table", "1000")
	t.Logf("routes:\n%s%s%s", r4, r6, rt)
	for _, want := range []string{"10.251.0.0/16 proto static scope link"} {
		if !strings.Contains(r4, want) {
			t.Fatalf("ip route lacks %q", want)
		}
	}
	if !strings.Contains(r6, "fd00:251::/48 proto static metric 100") {
		t.Fatalf("ip -6 route lacks fd00:251::/48 metric 100")
	}
	if !strings.Contains(rt, "10.252.0.0/16 dev nltest0 proto static scope link") {
		t.Fatalf("table 1000 lacks route")
	}

	// Read back through our own API.
	got, err := c.LinkByName(testIf)
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != "wireguard" || got.MTU != 1380 || !got.Up || got.Name != testIf {
		t.Fatalf("LinkByName: %+v", got)
	}
	all, err := c.Links()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(all, func(x Link) bool { return x == got }) {
		t.Fatalf("Links lacks %+v", got)
	}
	ours, err := c.Addresses(testIf)
	if err != nil {
		t.Fatal(err)
	}
	ours = slices.DeleteFunc(ours, func(p netip.Prefix) bool { return p.Addr().IsLinkLocalUnicast() })
	if !sameSet(ours, addrs) {
		t.Fatalf("Addresses: %v, want %v", ours, addrs)
	}
	ourRoutes, err := c.Routes(testIf)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range routes {
		if !slices.Contains(ourRoutes, r) {
			t.Fatalf("Routes: %v lacks %v", ourRoutes, r)
		}
	}

	// Delete again.
	for _, r := range routes {
		if err := c.DeleteRoute(testIf, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.DeleteAddress(testIf, addrs[0]); err != nil {
		t.Fatal(err)
	}
	if out := sh(t, "ip", "route", "show", "dev", testIf) + sh(t, "ip", "route", "show", "table", "1000"); strings.Contains(out, "10.25") {
		t.Fatalf("routes left: %s", out)
	}
	if out := sh(t, "ip", "addr", "show", testIf); strings.Contains(out, "10.250.0.1") || !strings.Contains(out, "fd00:250::1") {
		t.Fatalf("addr delete: %s", out)
	}
	if err := c.SetLinkUp(testIf, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.LinkByName(testIf); got.Up {
		t.Fatal("still up")
	}
	if err := c.DeleteLink(testIf); err != nil {
		t.Fatal(err)
	}
	if _, err := c.LinkByName(testIf); !errors.Is(err, syscall.ENODEV) {
		t.Fatalf("after delete: %v, want ENODEV", err)
	}
}

func sameSet[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// wgDump parses `wg show <dev> dump`.
type wgDumpPeer struct {
	pub, psk, endpoint string
	allowed            []string
	handshake          int64
	rx, tx             uint64
	keepalive          string
}

func wgDump(t *testing.T, dev string) (iface []string, peers map[string]wgDumpPeer) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(sh(t, "wg", "show", dev, "dump")), "\n")
	iface = strings.Split(lines[0], "\t")
	peers = map[string]wgDumpPeer{}
	for _, ln := range lines[1:] {
		f := strings.Split(ln, "\t")
		if len(f) != 8 {
			t.Fatalf("bad dump line %q", ln)
		}
		p := wgDumpPeer{pub: f[0], psk: f[1], endpoint: f[2], keepalive: f[7]}
		if f[3] != "(none)" {
			p.allowed = strings.Split(f[3], ",")
			sort.Strings(p.allowed)
		}
		p.handshake, _ = strconv.ParseInt(f[4], 10, 64)
		p.rx, _ = strconv.ParseUint(f[5], 10, 64)
		p.tx, _ = strconv.ParseUint(f[6], 10, 64)
		peers[p.pub] = p
	}
	return
}

func prefixStrings(ps []netip.Prefix) []string {
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	sort.Strings(s)
	return s
}

func TestIntegrationWireGuard(t *testing.T) {
	c := needRoot(t)
	freshLink(t, c, testIf)
	priv, pub := genKey(t)
	_, p1 := genKey(t)
	_, p2 := genKey(t)
	psk1 := randKey(t)
	cfg := DeviceConfig{
		PrivateKey:   &priv,
		ListenPort:   ptr(uint16(51900)),
		FirewallMark: ptr(uint32(0x1234)),
		ReplacePeers: true,
		Peers: []PeerConfig{
			{
				PublicKey:           p1,
				PresharedKey:        &psk1,
				Endpoint:            netip.MustParseAddrPort("192.0.2.10:51820"),
				PersistentKeepalive: ptr(25 * time.Second),
				ReplaceAllowedIPs:   true,
				AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("10.96.0.2/32"), netip.MustParsePrefix("10.97.1.0/24")},
			},
			{
				PublicKey:         p2,
				Endpoint:          netip.MustParseAddrPort("[2001:db8::7]:4500"),
				ReplaceAllowedIPs: true,
				AllowedIPs:        []netip.Prefix{netip.MustParsePrefix("fd00:96::3/128"), netip.MustParsePrefix("10.96.0.3/32")},
			},
		},
	}
	if err := c.ConfigureDevice(testIf, cfg); err != nil {
		t.Fatal(err)
	}
	iface, peers := wgDump(t, testIf)
	if want := []string{priv.String(), pub.String(), "51900", "0x1234"}; !slices.Equal(iface, want) {
		t.Fatalf("wg dump interface %v, want %v", iface, want)
	}
	if len(peers) != 2 {
		t.Fatalf("wg dump has %d peers", len(peers))
	}
	check := func(k Key, psk, ep string, allowed []string, ka string) {
		t.Helper()
		p := peers[k.String()]
		if p.psk != psk || p.endpoint != ep || !slices.Equal(p.allowed, allowed) || p.keepalive != ka {
			t.Fatalf("wg dump peer %s = %+v; want psk %s ep %s allowed %v keepalive %s", k, p, psk, ep, allowed, ka)
		}
	}
	check(p1, psk1.String(), "192.0.2.10:51820", []string{"10.96.0.2/32", "10.97.1.0/24"}, "25")
	check(p2, "(none)", "[2001:db8::7]:4500", []string{"10.96.0.3/32", "fd00:96::3/128"}, "off")

	// Rotate only peer 1's PSK; nothing else may change.
	psk2 := randKey(t)
	if err := c.SetPresharedKey(testIf, p1, psk2); err != nil {
		t.Fatal(err)
	}
	_, peers = wgDump(t, testIf)
	check(p1, psk2.String(), "192.0.2.10:51820", []string{"10.96.0.2/32", "10.97.1.0/24"}, "25")
	check(p2, "(none)", "[2001:db8::7]:4500", []string{"10.96.0.3/32", "fd00:96::3/128"}, "off")
	// Rotating the PSK of an unknown peer must not create it.
	_, ghost := genKey(t)
	if err := c.SetPresharedKey(testIf, ghost, psk2); err != nil {
		t.Fatal(err)
	}
	if _, peers = wgDump(t, testIf); len(peers) != 2 {
		t.Fatalf("SetPresharedKey created a peer")
	}
	// Adding allowed IPs without replace keeps the old ones.
	if err := c.ConfigureDevice(testIf, DeviceConfig{Peers: []PeerConfig{{PublicKey: p2, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.98.0.0/16")}}}}); err != nil {
		t.Fatal(err)
	}
	_, peers = wgDump(t, testIf)
	check(p2, "(none)", "[2001:db8::7]:4500", []string{"10.96.0.3/32", "10.98.0.0/16", "fd00:96::3/128"}, "off")

	if err := c.RemovePeer(testIf, p2); err != nil {
		t.Fatal(err)
	}
	if _, peers = wgDump(t, testIf); len(peers) != 1 || peers[p1.String()].pub == "" {
		t.Fatalf("after RemovePeer: %v", peers)
	}

	// Configure a peer with wg(8) and read everything back with Device.
	_, p3 := genKey(t)
	psk3 := randKey(t)
	pskFile := t.TempDir() + "/psk"
	os.WriteFile(pskFile, []byte(psk3.String()+"\n"), 0o600)
	sh(t, "wg", "set", testIf, "listen-port", "51901", "fwmark", "0x99", "peer", p3.String(),
		"preshared-key", pskFile, "endpoint", "[2001:db8::9]:1234", "persistent-keepalive", "15",
		"allowed-ips", "10.99.0.0/16,fd00:99::/64")
	d, err := c.Device(testIf)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != testIf || d.Index == 0 || d.PrivateKey != priv || d.PublicKey != pub || d.ListenPort != 51901 || d.FirewallMark != 0x99 || len(d.Peers) != 2 {
		t.Fatalf("Device: %+v", d)
	}
	for _, p := range d.Peers {
		switch p.PublicKey {
		case p1:
			if p.PresharedKey != psk2 || p.Endpoint.String() != "192.0.2.10:51820" || p.PersistentKeepalive != 25*time.Second ||
				!slices.Equal(prefixStrings(p.AllowedIPs), []string{"10.96.0.2/32", "10.97.1.0/24"}) || !p.LastHandshake.IsZero() {
				t.Fatalf("peer 1: %+v", p)
			}
		case p3:
			if p.PresharedKey != psk3 || p.Endpoint.String() != "[2001:db8::9]:1234" || p.PersistentKeepalive != 15*time.Second ||
				!slices.Equal(prefixStrings(p.AllowedIPs), []string{"10.99.0.0/16", "fd00:99::/64"}) || p.ProtocolVersion != 1 {
				t.Fatalf("peer 3: %+v", p)
			}
		default:
			t.Fatalf("unexpected peer %v", p.PublicKey)
		}
	}

	// ReplacePeers with an empty list removes every peer; zero keys clear.
	if err := c.ConfigureDevice(testIf, DeviceConfig{ReplacePeers: true, FirewallMark: ptr(uint32(0)), PrivateKey: &Key{}}); err != nil {
		t.Fatal(err)
	}
	iface, peers = wgDump(t, testIf)
	if len(peers) != 0 || iface[0] != "(none)" || iface[3] != "off" {
		t.Fatalf("after replace with nothing: %v %v", iface, peers)
	}
}

// TestIntegrationWireGuardLarge forces multi-message SET_DEVICE requests
// and a multipart GET_DEVICE dump.
func TestIntegrationWireGuardLarge(t *testing.T) {
	c := needRoot(t)
	freshLink(t, c, testIf)
	const npeers, nips = 300, 40
	var cfg DeviceConfig
	cfg.ReplacePeers = true
	want := map[Key][]string{}
	for i := range npeers {
		_, pk := genKey(t)
		pc := PeerConfig{PublicKey: pk, ReplaceAllowedIPs: true, Endpoint: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), uint16(10000+i))}
		for j := range nips {
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), byte(j)}), 32)
			pc.AllowedIPs = append(pc.AllowedIPs, p)
		}
		want[pk] = prefixStrings(pc.AllowedIPs)
		cfg.Peers = append(cfg.Peers, pc)
	}
	// One peer with more allowed IPs than fit in one message.
	_, big := genKey(t)
	bp := PeerConfig{PublicKey: big, ReplaceAllowedIPs: true}
	for j := range 3000 {
		bp.AllowedIPs = append(bp.AllowedIPs, netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 0xfd, 2: 1, 14: byte(j >> 8), 15: byte(j)}), 128))
	}
	want[big] = prefixStrings(bp.AllowedIPs)
	cfg.Peers = append(cfg.Peers, bp)
	if n := len(setDeviceRequests(1, testIf, &cfg, defaultWireGuardMsgBudget)); n < 3 {
		t.Fatalf("expected the config to need several messages, got %d", n)
	} else {
		t.Logf("SET_DEVICE split into %d messages", n)
	}
	if err := c.ConfigureDevice(testIf, cfg); err != nil {
		t.Fatal(err)
	}
	_, peers := wgDump(t, testIf)
	if len(peers) != len(want) {
		t.Fatalf("wg dump: %d peers, want %d", len(peers), len(want))
	}
	for k, w := range want {
		if !slices.Equal(peers[k.String()].allowed, w) {
			t.Fatalf("wg dump: peer %v allowed IPs differ (%d vs %d)", k, len(peers[k.String()].allowed), len(w))
		}
	}
	d, err := c.Device(testIf)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Peers) != len(want) {
		t.Fatalf("Device: %d peers, want %d", len(d.Peers), len(want))
	}
	for _, p := range d.Peers {
		if !slices.Equal(prefixStrings(p.AllowedIPs), want[p.PublicKey]) {
			t.Fatalf("Device: peer %v allowed IPs differ (%d vs %d)", p.PublicKey, len(p.AllowedIPs), len(want[p.PublicKey]))
		}
		if dp := peers[p.PublicKey.String()]; dp.endpoint != endpointString(p.Endpoint) {
			t.Fatalf("Device: endpoint %v vs wg %v", p.Endpoint, dp.endpoint)
		}
	}
}

func endpointString(ap netip.AddrPort) string {
	if !ap.IsValid() {
		return "(none)"
	}
	return ap.String()
}

// TestIntegrationWireGuardHandshake runs a real handshake between two
// kernel interfaces (one moved into a namespace) and checks that Device
// reports the handshake time and byte counters exactly as wg(8) does.
func TestIntegrationWireGuardHandshake(t *testing.T) {
	c := needRoot(t)
	shQuiet("ip", "netns", "del", "nlpeer")
	sh(t, "ip", "netns", "add", "nlpeer")
	t.Cleanup(func() { shQuiet("ip", "netns", "del", "nlpeer") })
	freshLink(t, c, testIf)
	freshLink(t, c, testIf2)
	priv0, pub0 := genKey(t)
	priv1, pub1 := genKey(t)
	psk := randKey(t)
	// Both UDP sockets live in this namespace (created here).
	if err := c.ConfigureDevice(testIf2, DeviceConfig{PrivateKey: &priv1, ListenPort: ptr(uint16(51911)), Peers: []PeerConfig{{
		PublicKey: pub0, PresharedKey: &psk, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.254.0.1/32")},
	}}}); err != nil {
		t.Fatal(err)
	}
	sh(t, "ip", "link", "set", testIf2, "netns", "nlpeer")
	sh(t, "ip", "-n", "nlpeer", "addr", "add", "10.254.0.2/24", "dev", testIf2)
	sh(t, "ip", "-n", "nlpeer", "link", "set", testIf2, "up")
	if err := c.ConfigureDevice(testIf, DeviceConfig{PrivateKey: &priv0, ListenPort: ptr(uint16(51910)), Peers: []PeerConfig{{
		PublicKey: pub1, PresharedKey: &psk, Endpoint: netip.MustParseAddrPort("127.0.0.1:51911"),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.254.0.2/32")},
	}}}); err != nil {
		t.Fatal(err)
	}
	if err := c.AddAddress(testIf, netip.MustParsePrefix("10.254.0.1/24")); err != nil {
		t.Fatal(err)
	}
	if err := c.SetLinkUp(testIf, true); err != nil {
		t.Fatal(err)
	}
	sh(t, "ping", "-c", "3", "-i", "0.2", "-W", "2", "10.254.0.2")
	d, err := c.Device(testIf)
	if err != nil {
		t.Fatal(err)
	}
	_, peers := wgDump(t, testIf)
	if len(d.Peers) != 1 {
		t.Fatalf("Device: %d peers", len(d.Peers))
	}
	p := d.Peers[0]
	w := peers[pub1.String()]
	if p.LastHandshake.IsZero() || time.Since(p.LastHandshake) > time.Minute {
		t.Fatalf("LastHandshake %v", p.LastHandshake)
	}
	if p.LastHandshake.Unix() != w.handshake || p.RxBytes != w.rx || p.TxBytes != w.tx || p.RxBytes == 0 || p.TxBytes == 0 {
		t.Fatalf("Device peer %+v vs wg %+v", p, w)
	}
	t.Logf("handshake %v rx %d tx %d (wg: %d %d %d)", p.LastHandshake, p.RxBytes, p.TxBytes, w.handshake, w.rx, w.tx)
	// PSK rotation on a live session keeps the tunnel working.
	psk2 := randKey(t)
	if err := c.SetPresharedKey(testIf, pub1, psk2); err != nil {
		t.Fatal(err)
	}
	sh(t, "ip", "netns", "exec", "nlpeer", "wg", "set", testIf2, "peer", pub0.String(), "preshared-key", writeKeyFile(t, psk2))
	sh(t, "ping", "-c", "1", "-W", "2", "10.254.0.2")
}

func writeKeyFile(t *testing.T, k Key) string {
	f := t.TempDir() + "/key"
	if err := os.WriteFile(f, []byte(k.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func nftJSON(t *testing.T, table string) []map[string]json.RawMessage {
	t.Helper()
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(sh(t, "nft", "-j", "list", "table", "inet", table)), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Nftables
}

func testSpec(dev string) TableSpec {
	return TableSpec{
		Interface: dev,
		Local:     []netip.Addr{netip.MustParseAddr("10.253.0.1"), netip.MustParseAddr("fd00:253::1")},
		Peers: []netip.Addr{netip.MustParseAddr("10.253.0.2"), netip.MustParseAddr("10.253.0.3"),
			netip.MustParseAddr("fd00:253::2"), netip.MustParseAddr("fd00:253::3")},
		PerSourceLimit: 64,
		HostBridges:    []string{"nlbra", "nlbrb"},
		Expires:        time.Now().Add(time.Hour),
		Sets: []Set{
			{Name: "trusted4", Family: IPv4, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.253.0.2/32"), netip.MustParsePrefix("10.96.0.0/16"), netip.MustParsePrefix("10.97.0.0/16"), netip.MustParsePrefix("10.96.4.0/24")}},
			{Name: "trusted6", Family: IPv6, Prefixes: []netip.Prefix{netip.MustParsePrefix("fd00:253::2/128")}},
		},
		Allow: []Allow{
			{Source: "trusted4", Proto: ProtoTCP, Ports: []PortRange{{7001, 7001}, {8000, 8010}}},
			{Source: "trusted6", Proto: ProtoTCP, Ports: []PortRange{{7001, 7001}}},
			{Source: "trusted4", Proto: ProtoUDP, Ports: []PortRange{{5353, 5353}}},
			{Source: "trusted4", Proto: ProtoICMP}, // echo requests only
			// Echo, and neighbour discovery on the veth test link (a
			// WireGuard interface has none).
			{Proto: ProtoICMPv6, ICMPTypes: []uint8{128, 135, 136}},
		},
	}
}

func TestIntegrationNFTables(t *testing.T) {
	c := needRoot(t)
	shQuiet("nft", "delete", "table", "inet", testTable)
	t.Cleanup(func() { shQuiet("nft", "delete", "table", "inet", testTable) })
	// A foreign table that must survive everything we do.
	shQuiet("nft", "delete", "table", "inet", "nl_other")
	sh(t, "nft", "add table inet nl_other; add chain inet nl_other c { type filter hook input priority 10; policy accept; }; add rule inet nl_other c tcp dport 9 counter accept")
	t.Cleanup(func() { shQuiet("nft", "delete", "table", "inet", "nl_other") })
	otherBefore := sh(t, "nft", "list", "table", "inet", "nl_other")

	if err := c.ApplyTable(testTable, testSpec(testIf)); err != nil {
		t.Fatal(err)
	}
	text := sh(t, "nft", "list", "table", "inet", testTable)
	t.Logf("nft list table:\n%s", text)
	for _, want := range []string{
		"set trusted4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 10.96.0.0/15, 10.253.0.2 }",
		"set trusted6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\telements = { fd00:253::2 }",
		"set peers4 {\n\t\ttype ipv4_addr . ipv4_addr\n\t\telements = { 10.253.0.2 . 10.253.0.2,\n\t\t\t     10.253.0.3 . 10.253.0.3 }",
		"set peers6 {\n\t\ttype ipv6_addr . ipv6_addr\n\t\telements = { fd00:253::2 . fd00:253::2,\n\t\t\t     fd00:253::3 . fd00:253::3 }",
		"set newsrc4 {\n\t\ttype ipv4_addr\n\t\tsize 65536\n\t\tflags dynamic\n",
		"set newsrc6 {\n\t\ttype ipv6_addr\n\t\tsize 65536\n\t\tflags dynamic\n",
		"set hostbridges {\n\t\ttype ifname\n\t\telements = { \"nlbra\",\n\t\t\t     \"nlbrb\" }",
		"chain guard {\n\t\ttype filter hook prerouting priority -450; policy accept;\n" +
			"\t\tip daddr 10.253.0.1 iifname != \"nltest0\" iifname != \"lo\" iifname != @hostbridges counter packets 0 bytes 0 drop\n" +
			"\t\tip6 daddr fd00:253::1 iifname != \"nltest0\" iifname != \"lo\" iifname != @hostbridges counter packets 0 bytes 0 drop\n\t}",
		"chain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tiifname \"nltest0\" jump mesh\n" +
			"\t\tiifname != \"nltest0\" iifname != \"lo\" ip daddr 10.253.0.1 counter packets 0 bytes 0 drop\n" +
			"\t\tiifname != \"nltest0\" iifname != \"lo\" ip6 daddr fd00:253::1 counter packets 0 bytes 0 drop\n\t}",
		"set lease {\n\t\ttype time\n\t\tflags interval\n\t\telements = { \"1970-01-01 ",
		"chain output {\n\t\ttype filter hook output priority filter; policy accept;\n" +
			"\t\toifname \"nltest0\" meta time != @lease counter packets 0 bytes 0 drop\n" +
			"\t\toifname \"nltest0\" ct mark & 0x40000000 != 0x00000000 counter packets 0 bytes 0 drop\n" +
			"\t\toifname \"nltest0\" ct state new tcp flags & (fin | syn | rst | ack) != syn counter packets 0 bytes 0 drop\n\t}",
		"chain mesh {\n\t\tmeta time != @lease counter packets 0 bytes 0 drop\n" +
			"\t\tct mark & 0x40000000 != 0x00000000 counter packets 0 bytes 0 drop\n\t\tct state established accept\n" +
			"\t\tct state related ip daddr 10.253.0.1 ip saddr . ct original ip saddr @peers4 accept\n" +
			"\t\tct state related ip daddr 10.253.0.1 ip saddr . ct original ip daddr @peers4 accept\n" +
			"\t\tct state related ip6 daddr fd00:253::1 ip6 saddr . ct original ip6 saddr @peers6 accept\n" +
			"\t\tct state related ip6 daddr fd00:253::1 ip6 saddr . ct original ip6 daddr @peers6 accept\n" +
			"\t\tct state related counter packets 0 bytes 0 drop\n" +
			"\t\tct state invalid drop\n" +
			"\t\tct state new ct status ! confirmed add @newsrc4 { ip saddr ct count over 64 } counter packets 0 bytes 0 drop\n" +
			"\t\tct state new ct status ! confirmed add @newsrc6 { ip6 saddr ct count over 64 } counter packets 0 bytes 0 drop\n" +
			"\t\tip daddr 10.253.0.1 jump allow\n\t\tip6 daddr fd00:253::1 jump allow\n\t\tcounter packets 0 bytes 0 drop\n\t}",
		"chain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n" +
			"\t\tiifname \"nltest0\" meta time != @lease counter packets 0 bytes 0 drop\n" +
			"\t\toifname \"nltest0\" meta time != @lease counter packets 0 bytes 0 drop\n" +
			"\t\tiifname \"nltest0\" ct mark & 0x40000000 != 0x00000000 counter packets 0 bytes 0 drop\n" +
			"\t\toifname \"nltest0\" ct mark & 0x40000000 != 0x00000000 counter packets 0 bytes 0 drop\n" +
			"\t\toifname \"nltest0\" ct state new tcp flags & (fin | syn | rst | ack) != syn counter packets 0 bytes 0 drop\n" +
			"\t\tiifname \"nltest0\" ct state established accept\n" +
			"\t\tiifname \"nltest0\" ct state related ip saddr . ct original ip saddr @peers4 accept\n" +
			"\t\tiifname \"nltest0\" ct state related ip saddr . ct original ip daddr @peers4 accept\n" +
			"\t\tiifname \"nltest0\" ct state related ip6 saddr . ct original ip6 saddr @peers6 accept\n" +
			"\t\tiifname \"nltest0\" ct state related ip6 saddr . ct original ip6 daddr @peers6 accept\n" +
			"\t\tiifname \"nltest0\" counter packets 0 bytes 0 drop\n\t}",
		"ip saddr @trusted4 tcp dport { 7001, 8000-8010 } accept\n",
		"ip6 saddr @trusted6 tcp dport 7001 accept\n",
		"ip saddr @trusted4 udp dport 5353 accept\n",
		"ip saddr @trusted4 icmp type echo-request accept\n",
		"icmpv6 type echo-request accept\n",
		"icmpv6 type nd-neighbor-solicit accept\n",
		"icmpv6 type nd-neighbor-advert accept\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("nft list lacks %q", want)
		}
	}
	if strings.Contains(text, "established,related") {
		t.Error("ICMP errors are accepted as related without a check on their source")
	}
	// Structured check through nft -j: the exact object inventory.
	objs := nftJSON(t, testTable)
	kinds := map[string]int{}
	for _, o := range objs {
		for k := range o {
			kinds[k]++
		}
	}
	if kinds["table"] != 1 || kinds["chain"] != 6 || kinds["set"] != 8 || kinds["rule"] != 40 {
		t.Fatalf("nft -j inventory %v", kinds)
	}
	tables, err := c.Tables()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(tables, testTable) || !slices.Contains(tables, "nl_other") {
		t.Fatalf("Tables: %v", tables)
	}

	// Set element add/delete.
	extra := []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24")}
	if err := c.AddSetElements(testTable, "trusted4", extra); err != nil {
		t.Fatal(err)
	}
	if out := sh(t, "nft", "list", "set", "inet", testTable, "trusted4"); !strings.Contains(out, "192.168.7.0/24") {
		t.Fatalf("element not added:\n%s", out)
	}
	if err := c.DeleteSetElements(testTable, "trusted4", extra); err != nil {
		t.Fatal(err)
	}
	if out := sh(t, "nft", "list", "set", "inet", testTable, "trusted4"); strings.Contains(out, "192.168.7") {
		t.Fatalf("element not deleted:\n%s", out)
	}
	v6 := []netip.Prefix{netip.MustParsePrefix("fd00:aa::/64"), netip.MustParsePrefix("fd00:bb::1/128")}
	if err := c.AddSetElements(testTable, "trusted6", v6); err != nil {
		t.Fatal(err)
	}
	if out := sh(t, "nft", "list", "set", "inet", testTable, "trusted6"); !strings.Contains(out, "fd00:aa::/64") || !strings.Contains(out, "fd00:bb::1") {
		t.Fatalf("v6 elements not added:\n%s", out)
	}

	// Re-apply a different policy: the whole table is replaced.
	spec2 := TableSpec{Interface: "nltest9", Priority: -5, Sets: []Set{{Name: "only", Family: IPv4, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.1.2.3/32")}}},
		Allow: []Allow{{Source: "only", Proto: ProtoTCP, Ports: []PortRange{{22, 22}}}}}
	if err := c.ApplyTable(testTable, spec2); err != nil {
		t.Fatal(err)
	}
	text = sh(t, "nft", "list", "table", "inet", testTable)
	t.Logf("after re-apply:\n%s", text)
	if strings.Contains(text, "trusted") || strings.Contains(text, "nltest0") || !strings.Contains(text, "iifname \"nltest9\" jump mesh") ||
		!strings.Contains(text, "priority filter - 5") || !strings.Contains(text, "ip saddr @only tcp dport 22 accept") {
		t.Fatalf("re-apply did not replace the table")
	}

	// A failing batch leaves the previous table untouched (atomicity).
	bad := testSpec(testIf)
	bad.Sets[0].Prefixes = nil
	rs := applyTableRequests(testTable, &bad, nil)
	rs = append(rs[:len(rs)-1], request{typ: nfnlSubsysNFTables<<8 | nftMsgNewRule, flags: flagCreate, data: rs[len(rs)-1].data[:20], op: "broken rule"})
	if err := c.nftBatch(rs); err == nil {
		t.Fatal("broken batch accepted")
	} else {
		t.Logf("broken batch refused as expected: %v", err)
	}
	if after := sh(t, "nft", "list", "table", "inet", testTable); after != text {
		t.Fatalf("failed batch changed the table:\n%s", after)
	}

	if err := c.DeleteTable(testTable); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteTable(testTable); err != nil { // idempotent
		t.Fatal(err)
	}
	if out, err := exec.Command("nft", "list", "table", "inet", testTable).CombinedOutput(); err == nil {
		t.Fatalf("table still exists:\n%s", out)
	}
	if otherAfter := sh(t, "nft", "list", "table", "inet", "nl_other"); otherAfter != otherBefore {
		t.Fatalf("foreign table changed:\n%s\nvs\n%s", otherBefore, otherAfter)
	}
}

// TestIntegrationNFTablesFunctional checks the policy with real traffic:
// the test process (this namespace) is the destination node, its veth
// nlveth0 plays the subspace interface, and namespace nlcli holds an
// allowed (…::2) and a disallowed (…::3) source address.
func TestIntegrationNFTablesFunctional(t *testing.T) {
	c := needRoot(t)
	shQuiet("ip", "netns", "del", "nlcli")
	shQuiet("ip", "link", "del", "nlveth0")
	shQuiet("nft", "delete", "table", "inet", testTable)
	sh(t, "ip", "netns", "add", "nlcli")
	t.Cleanup(func() {
		shQuiet("nft", "delete", "table", "inet", testTable)
		shQuiet("ip", "link", "del", "nlveth0")
		shQuiet("ip", "netns", "del", "nlcli")
	})
	sh(t, "ip", "link", "add", "nlveth0", "type", "veth", "peer", "name", "nlveth1", "netns", "nlcli")
	sh(t, "ip", "addr", "add", "10.253.0.1/24", "dev", "nlveth0")
	sh(t, "ip", "addr", "add", "fd00:253::1/64", "dev", "nlveth0", "nodad")
	// Another address of this host, not the mesh address: never reachable.
	sh(t, "ip", "addr", "add", "10.253.0.9/24", "dev", "nlveth0")
	sh(t, "ip", "link", "set", "nlveth0", "up")
	for _, a := range []string{"10.253.0.2/24", "10.253.0.3/24"} {
		sh(t, "ip", "-n", "nlcli", "addr", "add", a, "dev", "nlveth1")
	}
	for _, a := range []string{"fd00:253::2/64", "fd00:253::3/64"} {
		sh(t, "ip", "-n", "nlcli", "addr", "add", a, "dev", "nlveth1", "nodad")
	}
	sh(t, "ip", "-n", "nlcli", "link", "set", "nlveth1", "up")
	sh(t, "ip", "-n", "nlcli", "link", "set", "lo", "up")

	for _, port := range []string{"7001", "7002", "8005"} {
		ln, err := net.Listen("tcp", ":"+port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				conn.Write([]byte("ok"))
				conn.Close()
			}
		}()
	}
	dial := func(src, dst string) bool {
		cmd := exec.Command("ip", "netns", "exec", "nlcli", os.Args[0], "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), "NETLINK_HELPER=dial", "NL_SRC="+src, "NL_DST="+dst)
		return cmd.Run() == nil
	}
	cases := []struct {
		src, dst string
		allowed  bool
	}{
		{"10.253.0.2", "10.253.0.1:7001", true},  // allowed source, allowed port
		{"10.253.0.2", "10.253.0.1:8005", true},  // allowed source, port in range
		{"10.253.0.2", "10.253.0.1:7002", false}, // allowed source, other port
		{"10.253.0.3", "10.253.0.1:7001", false}, // other source
		{"10.253.0.2", "10.253.0.9:7001", false}, // allowed source and port, not the mesh address
		{"fd00:253::2", "[fd00:253::1]:7001", true},
		{"fd00:253::2", "[fd00:253::1]:8005", false}, // range only allowed for v4
		{"fd00:253::3", "[fd00:253::1]:7001", false},
	}
	// Without our table everything connects, so failures below are ours.
	for _, tc := range cases {
		if !dial(tc.src, tc.dst) {
			t.Fatalf("baseline: %s -> %s failed without any table", tc.src, tc.dst)
		}
	}
	// ICMP: an allowed source may ping, and have nothing else answered
	// (round-7: a timestamp request was).
	icmp := func(src, dst string, typ int) bool {
		cmd := exec.Command("ip", "netns", "exec", "nlcli", os.Args[0], "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), "NETLINK_HELPER=icmp", "NL_SRC="+src, "NL_DST="+dst, "NL_TYPE="+strconv.Itoa(typ))
		return cmd.Run() == nil
	}
	icmpCases := []struct {
		src     string
		typ     int
		allowed bool
	}{
		{"10.253.0.2", 8, true},   // echo request from an allowed source
		{"10.253.0.2", 13, false}, // timestamp request from an allowed source
		{"10.253.0.3", 8, false},  // echo request from another source
	}
	for _, tc := range icmpCases {
		if !icmp(tc.src, "10.253.0.1", tc.typ) {
			t.Fatalf("baseline: ICMP type %d from %s not answered without any table", tc.typ, tc.src)
		}
	}
	if err := c.ApplyTable(testTable, testSpec("nlveth0")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		if got := dial(tc.src, tc.dst); got != tc.allowed {
			t.Errorf("%s -> %s: connected=%v, want %v", tc.src, tc.dst, got, tc.allowed)
		}
	}
	for _, tc := range icmpCases {
		if got := icmp(tc.src, "10.253.0.1", tc.typ); got != tc.allowed {
			t.Errorf("ICMP type %d from %s: answered=%v, want %v", tc.typ, tc.src, got, tc.allowed)
		}
	}

	// Established: a connection this node opens gets its replies back,
	// although nothing allows new connections from that address/port.
	for _, addr := range []string{"10.253.0.3:7003", "[fd00:253::3]:7003"} {
		helper := exec.Command("ip", "netns", "exec", "nlcli", os.Args[0], "-test.run=^TestHelperProcess$")
		helper.Env = append(os.Environ(), "NETLINK_HELPER=listen", "NL_ADDR="+addr)
		out, _ := helper.StdoutPipe()
		if err := helper.Start(); err != nil {
			t.Fatal(err)
		}
		if line, _ := bufio.NewReader(out).ReadString('\n'); line != "ready\n" {
			t.Fatalf("helper: %q", line)
		}
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Errorf("outbound connection to %s blocked: %v", addr, err)
		} else {
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			b, _ := io.ReadAll(conn)
			conn.Close()
			if string(b) != "hello" {
				t.Errorf("outbound to %s: read %q", addr, b)
			}
		}
		helper.Process.Kill()
		helper.Wait()
	}
	// Conntrack: the allowed connections above left entries (TIME_WAIT);
	// DeleteConntrack finds and removes exactly the matching ones.
	src := netip.MustParseAddr("10.253.0.2")
	match := func(f Flow) bool { return f.Proto == ProtoTCP && f.Src.Addr() == src && f.Dst.Port() == 7001 }
	n, err := c.DeleteConntrack(match)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Error("DeleteConntrack found no entry for the allowed connection")
	}
	if n2, err := c.DeleteConntrack(match); err != nil || n2 != 0 {
		t.Errorf("second DeleteConntrack: %d, %v (want 0: already deleted)", n2, err)
	}
	t.Logf("deleted %d conntrack entries", n)

	counters := sh(t, "nft", "list", "chain", "inet", testTable, "mesh")
	t.Logf("mesh chain after traffic:\n%s", counters)
	// The chain's last rule is the drop for what nothing allowed.
	lines := strings.Split(strings.TrimSpace(counters), "\n")
	if last := lines[len(lines)-3]; !strings.Contains(last, "counter packets") || strings.Contains(last, "counter packets 0 ") {
		t.Errorf("drop counter did not count the blocked attempts: %q", last)
	}

	if err := c.DeleteTable(testTable); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		if !dial(tc.src, tc.dst) {
			t.Errorf("after DeleteTable: %s -> %s still blocked", tc.src, tc.dst)
		}
	}
}

// TestHelperProcess is run in another namespace by the functional test.
func TestHelperProcess(t *testing.T) {
	switch os.Getenv("NETLINK_HELPER") {
	case "dial":
		d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(os.Getenv("NL_SRC"))}}
		conn, err := d.Dial("tcp", os.Getenv("NL_DST"))
		if err != nil {
			os.Exit(1)
		}
		conn.SetDeadline(time.Now().Add(time.Second))
		b, _ := io.ReadAll(conn)
		if string(b) != "ok" {
			os.Exit(1)
		}
		os.Exit(0)
	case "icmp":
		// Sends one ICMP request (echo 8 or timestamp 13) and waits a
		// second for its reply (type 0 or 14).
		typ, _ := strconv.Atoi(os.Getenv("NL_TYPE"))
		conn, err := net.ListenPacket("ip4:icmp", os.Getenv("NL_SRC"))
		if err != nil {
			os.Exit(2)
		}
		msg := []byte{byte(typ), 0, 0, 0, 0x12, 0x34, 0, 1}
		if typ == 13 {
			msg = append(msg, make([]byte, 12)...) // originate, receive, transmit
		}
		var sum uint32
		for i := 0; i < len(msg); i += 2 {
			sum += uint32(msg[i])<<8 | uint32(msg[i+1])
		}
		for sum > 0xffff {
			sum = sum>>16 + sum&0xffff
		}
		msg[2], msg[3] = byte(^sum>>8), byte(^sum)
		dst := &net.IPAddr{IP: net.ParseIP(os.Getenv("NL_DST"))}
		if _, err := conn.WriteTo(msg, dst); err != nil {
			os.Exit(2)
		}
		want := byte(0)
		if typ == 13 {
			want = 14
		}
		conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				os.Exit(1)
			}
			if n >= 8 && buf[0] == want && buf[4] == 0x12 && buf[5] == 0x34 && from.(*net.IPAddr).IP.Equal(dst.IP) {
				os.Exit(0)
			}
		}
	case "stream":
		// Keeps sending on one connection (TCP or UDP) until killed.
		network := os.Getenv("NL_NET")
		var la net.Addr = &net.TCPAddr{IP: net.ParseIP(os.Getenv("NL_SRC"))}
		if network == "udp" {
			la = &net.UDPAddr{IP: net.ParseIP(os.Getenv("NL_SRC"))}
		}
		d := net.Dialer{Timeout: time.Second, LocalAddr: la}
		conn, err := d.Dial(network, os.Getenv("NL_DST"))
		if err != nil {
			os.Exit(1)
		}
		go io.Copy(io.Discard, conn)
		for {
			conn.Write([]byte("x"))
			time.Sleep(50 * time.Millisecond)
		}
	case "listen":
		ln, err := net.Listen("tcp", os.Getenv("NL_ADDR"))
		if err != nil {
			fmt.Println("listen:", err)
			os.Exit(1)
		}
		fmt.Println("ready")
		for {
			conn, err := ln.Accept()
			if err != nil {
				os.Exit(1)
			}
			say := os.Getenv("NL_SAY")
			if say == "" {
				say = "hello"
			}
			conn.Write([]byte(say))
			conn.Close()
		}
	default:
		t.Skip("helper process only")
	}
}

// A connection cut by a policy change stays cut: its conntrack entry is
// marked, and the table drops marked entries both ways. (Deleting the
// entry instead cut it only until the server's own next packet, which
// conntrack took for a new connection opened by this node, whose
// "replies" then passed.) And the mesh address answers only on the mesh
// interface and to the host itself, not on another interface's link.
func TestIntegrationNFTablesCutAndGuard(t *testing.T) {
	c := needRoot(t)
	for _, ns := range []string{"nlcli", "nlund"} {
		shQuiet("ip", "netns", "del", ns)
	}
	shQuiet("ip", "link", "del", "nlveth0")
	shQuiet("ip", "link", "del", "nlunder0")
	shQuiet("nft", "delete", "table", "inet", testTable)
	t.Cleanup(func() {
		shQuiet("nft", "delete", "table", "inet", testTable)
		shQuiet("ip", "link", "del", "nlveth0")
		shQuiet("ip", "link", "del", "nlunder0")
		shQuiet("ip", "netns", "del", "nlcli")
		shQuiet("ip", "netns", "del", "nlund")
	})
	// nlveth0 plays the subspace interface (peer 10.253.0.2 in nlcli);
	// nlunder0 is another interface of this host, with a neighbour
	// (10.254.0.2 in nlund) that routes the mesh address at it.
	sh(t, "ip", "netns", "add", "nlcli")
	sh(t, "ip", "netns", "add", "nlund")
	sh(t, "ip", "link", "add", "nlveth0", "type", "veth", "peer", "name", "nlveth1", "netns", "nlcli")
	sh(t, "ip", "addr", "add", "10.253.0.1/24", "dev", "nlveth0")
	sh(t, "ip", "link", "set", "nlveth0", "up")
	sh(t, "ip", "-n", "nlcli", "addr", "add", "10.253.0.2/24", "dev", "nlveth1")
	sh(t, "ip", "-n", "nlcli", "link", "set", "nlveth1", "up")
	sh(t, "ip", "link", "add", "nlunder0", "type", "veth", "peer", "name", "nlunder1", "netns", "nlund")
	sh(t, "ip", "addr", "add", "10.254.0.1/24", "dev", "nlunder0")
	sh(t, "ip", "link", "set", "nlunder0", "up")
	sh(t, "ip", "-n", "nlund", "addr", "add", "10.254.0.2/24", "dev", "nlunder1")
	sh(t, "ip", "-n", "nlund", "link", "set", "nlunder1", "up")
	sh(t, "ip", "-n", "nlund", "route", "add", "10.253.0.1/32", "via", "10.254.0.1")

	// One-shot listener (answers "ok") for the guard checks.
	ln, err := net.Listen("tcp", ":7001")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Write([]byte("ok"))
			conn.Close()
		}
	}()
	dial := func(ns, src, dst string) bool {
		cmd := exec.Command("ip", "netns", "exec", ns, os.Args[0], "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), "NETLINK_HELPER=dial", "NL_SRC="+src, "NL_DST="+dst)
		return cmd.Run() == nil
	}
	local := func() bool {
		conn, err := net.DialTimeout("tcp", "10.253.0.1:7001", time.Second)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}
	if !dial("nlund", "10.254.0.2", "10.253.0.1:7001") {
		t.Fatal("baseline: the mesh address isn't reachable from the other interface's link without any table (the guard check would prove nothing)")
	}
	// The userspace datapath's table: the guard and nothing else.
	guard := testSpec("nlveth0")
	guard.GuardOnly = true
	if err := c.ApplyTable(testTable, guard); err != nil {
		t.Fatal(err)
	}
	if dial("nlund", "10.254.0.2", "10.253.0.1:7001") {
		t.Error("guard only: the mesh address is reachable from another interface's link")
	}
	if !dial("nlcli", "10.253.0.2", "10.253.0.1:7001") || !local() {
		t.Error("guard only: the mesh interface or the host itself is blocked")
	}
	if out := sh(t, "nft", "list", "table", "inet", testTable); strings.Contains(out, "chain mesh") || strings.Contains(out, "hook output") {
		t.Errorf("guard only: the table has more than the guard:\n%s", out)
	}
	if err := c.ApplyTable(testTable, testSpec("nlveth0")); err != nil {
		t.Fatal(err)
	}
	if dial("nlund", "10.254.0.2", "10.253.0.1:7001") {
		t.Error("the mesh address is reachable from another interface's link")
	}
	if !dial("nlcli", "10.253.0.2", "10.253.0.1:7001") {
		t.Error("an allowed mesh peer can't connect")
	}
	if !local() {
		t.Error("the host itself can't reach its mesh address")
	}

	// Long-lived flows from the allowed peer; the server end keeps sending
	// too, as a server retransmitting or sending keepalives would.
	var tcpGot, udpGot atomic.Int64
	sl, err := net.Listen("tcp", ":8006")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sl.Close() })
	go func() {
		for {
			conn, err := sl.Accept()
			if err != nil {
				return
			}
			go func() {
				for {
					if _, err := conn.Write([]byte("y")); err != nil {
						return
					}
					time.Sleep(50 * time.Millisecond)
				}
			}()
			go func() {
				b := make([]byte, 64)
				for {
					n, err := conn.Read(b)
					if err != nil {
						return
					}
					tcpGot.Add(int64(n))
				}
			}()
		}
	}()
	uc, err := net.ListenUDP("udp", &net.UDPAddr{Port: 5353})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { uc.Close() })
	var peer atomic.Pointer[net.UDPAddr]
	go func() {
		b := make([]byte, 64)
		for {
			_, from, err := uc.ReadFromUDP(b)
			if err != nil {
				return
			}
			peer.Store(from)
			udpGot.Add(1)
		}
	}()
	go func() {
		for {
			if p := peer.Load(); p != nil {
				if _, err := uc.WriteToUDP([]byte("y"), p); err != nil {
					return
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	for _, tc := range []struct {
		network string
		proto   uint8
		port    uint16
		got     *atomic.Int64
	}{{"tcp", ProtoTCP, 8006, &tcpGot}, {"udp", ProtoUDP, 5353, &udpGot}} {
		helper := exec.Command("ip", "netns", "exec", "nlcli", os.Args[0], "-test.run=^TestHelperProcess$")
		helper.Env = append(os.Environ(), "NETLINK_HELPER=stream", "NL_NET="+tc.network, "NL_SRC=10.253.0.2", fmt.Sprintf("NL_DST=10.253.0.1:%d", tc.port))
		if err := helper.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { helper.Process.Kill(); helper.Wait() })
		deadline := time.Now().Add(3 * time.Second)
		for tc.got.Load() < 5 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if tc.got.Load() < 5 {
			t.Fatalf("%s: the allowed flow never got going", tc.network)
		}
		src := netip.MustParseAddr("10.253.0.2")
		flow := func(f Flow) bool { return f.Proto == tc.proto && f.Src.Addr() == src && f.Dst.Port() == tc.port }
		n, err := c.MarkConntrack(flow, CutMark)
		if err != nil || n != 1 {
			t.Fatalf("%s: MarkConntrack marked %d entries, %v (want 1)", tc.network, n, err)
		}
		if n, err := c.MarkConntrack(flow, CutMark); err != nil || n != 0 {
			t.Fatalf("%s: MarkConntrack marked %d entries that had the mark, %v (want 0)", tc.network, n, err)
		}
		time.Sleep(300 * time.Millisecond) // packets already past the filter
		before := tc.got.Load()
		time.Sleep(1500 * time.Millisecond) // both ends keep sending meanwhile
		if after := tc.got.Load(); after != before {
			t.Errorf("%s: a cut connection still delivered (%d more) although only the server's own packets could have reopened it", tc.network, after-before)
		}
		// The mark comes off, off that entry alone: it goes on.
		n, err = c.UnmarkConntrack(func(f Flow) bool { return f.Src.Addr() == src }, CutMark)
		if err != nil || n != 1 {
			t.Fatalf("%s: UnmarkConntrack changed %d entries, %v (want 1)", tc.network, n, err)
		}
		before = tc.got.Load()
		for deadline := time.Now().Add(15 * time.Second); tc.got.Load() == before && time.Now().Before(deadline); { // (TCP waits before it tries again)
			time.Sleep(50 * time.Millisecond)
		}
		if tc.got.Load() == before {
			t.Errorf("%s: with the mark off nothing is delivered", tc.network)
		}
	}
	// A new connection from the same peer is judged afresh.
	if !dial("nlcli", "10.253.0.2", "10.253.0.1:7001") {
		t.Error("after a cut, the peer can't open a new allowed connection")
	}
	out := sh(t, "nft", "list", "table", "inet", testTable)
	if !strings.Contains(out, "ct mark") || !strings.Contains(out, "hook output") {
		t.Errorf("nft doesn't show the cut rules:\n%s", out)
	}
	t.Logf("table after the cuts:\n%s", out)
}

// The ruleset generation moves by exactly one with each commit, ours or
// anyone else's, and not otherwise: the kernel datapath relies on it to
// skip re-applying a table that is still as it left it.
func TestIntegrationGeneration(t *testing.T) {
	c := needRoot(t)
	shQuiet("nft", "delete", "table", "inet", testTable)
	t.Cleanup(func() { shQuiet("nft", "delete", "table", "inet", testTable) })
	shQuiet("nft", "delete", "table", "inet", "nl_gen")
	t.Cleanup(func() { shQuiet("nft", "delete", "table", "inet", "nl_gen") })
	gen := func() uint32 {
		t.Helper()
		g, err := c.Generation()
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	g0 := gen()
	if g := gen(); g != g0 {
		t.Fatalf("generation moved without a commit: %d -> %d", g0, g)
	}
	if err := c.ApplyTable(testTable, testSpec(testIf)); err != nil {
		t.Fatal(err)
	}
	g1 := gen()
	if g1 != g0+1 {
		t.Fatalf("one ApplyTable moved the generation from %d to %d", g0, g1)
	}
	// Another program's commit, to another table.
	sh(t, "nft", "add", "table", "inet", "nl_gen")
	g2 := gen()
	if g2 == g1 {
		t.Fatal("generation unchanged after another program's commit")
	}
	// A flush by someone else is seen the same way.
	sh(t, "nft", "delete", "table", "inet", testTable)
	if g := gen(); g == g2 {
		t.Fatal("generation unchanged after our table was deleted")
	}
}

// RulesetChanges tells of every commit, another program's and this
// Client's, and the generation read on the word has moved; nothing is said
// while nothing is committed, more than the socket takes is still told, and
// Close closes the channel.
func TestIntegrationRulesetChanges(t *testing.T) {
	c := needRoot(t)
	shQuiet("nft", "delete", "table", "inet", "nl_gen")
	t.Cleanup(func() { shQuiet("nft", "delete", "table", "inet", "nl_gen") })
	w, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	changes, err := w.RulesetChanges()
	if err != nil {
		t.Fatal(err)
	}
	quietFor := func(d time.Duration) {
		t.Helper()
		select {
		case <-changes:
			t.Fatal("told of a commit nobody made")
		case <-time.After(d):
		}
	}
	quietFor(300 * time.Millisecond)
	was, err := c.Generation()
	if err != nil {
		t.Fatal(err)
	}
	moved := func(what string) {
		t.Helper()
		select {
		case _, ok := <-changes:
			if !ok {
				t.Fatalf("%s: the channel is closed", what)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: not told", what)
		}
		g, err := c.Generation()
		if err != nil {
			t.Fatal(err)
		}
		if g == was {
			t.Fatalf("%s: told before the generation moved", what)
		}
		was = g
		time.Sleep(50 * time.Millisecond) // a commit is announced in several messages
		for len(changes) > 0 {
			<-changes
		}
	}
	sh(t, "nft", "add", "table", "inet", "nl_gen")
	moved("nft add table")
	if err := w.ApplyTable(testTable, testSpec(testIf)); err != nil {
		t.Fatal(err)
	}
	moved("ApplyTable")
	sh(t, "nft", "delete", "table", "inet", testTable)
	moved("nft delete table")
	quietFor(200 * time.Millisecond)

	// Far more than the socket's buffer takes, in one commit.
	var b strings.Builder
	b.WriteString("table inet nl_gen {\n\tset s {\n\t\ttype ipv4_addr\n\t\telements = { ")
	for i := range 60000 {
		fmt.Fprintf(&b, "10.%d.%d.%d, ", i>>16, i>>8&255, i&255)
	}
	b.WriteString("}\n\t}\n}\n")
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(b.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft -f: %v: %s", err, out)
	}
	moved("a set of 60000 addresses")
	time.Sleep(300 * time.Millisecond)
	for len(changes) > 0 {
		<-changes
	}
	sh(t, "nft", "delete", "table", "inet", "nl_gen")
	moved("nft delete table, after that")

	w.Close()
	select {
	case _, ok := <-changes:
		for ok {
			_, ok = <-changes
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the channel is open after Close")
	}
	if _, err := w.RulesetChanges(); err == nil {
		t.Fatal("RulesetChanges after Close")
	}
}

// LinkChanges tells of an interface that comes, is made a port of a bridge,
// and goes; Links read on the word shows it; nothing is said in between.
func TestIntegrationLinkChanges(t *testing.T) {
	c := needRoot(t)
	drop := func() { shQuiet("ip", "link", "del", "nlbr0"); shQuiet("ip", "link", "del", "nlveth0") }
	drop()
	t.Cleanup(drop)
	w, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	changes, err := w.LinkChanges()
	if err != nil {
		t.Fatal(err)
	}
	seen := func(what string, is func([]Link) bool) {
		t.Helper()
		for {
			select {
			case _, ok := <-changes:
				if !ok {
					t.Fatalf("%s: the channel is closed", what)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: not told", what)
			}
			links, err := c.Links()
			if err != nil {
				t.Fatal(err)
			}
			if is(links) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond) // one change is announced in several messages
		for len(changes) > 0 {
			<-changes
		}
		select {
		case <-changes:
			t.Fatalf("after %s: told of a change nobody made", what)
		case <-time.After(300 * time.Millisecond):
		}
	}
	find := func(links []Link, name string) *Link {
		for i := range links {
			if links[i].Name == name {
				return &links[i]
			}
		}
		return nil
	}
	sh(t, "ip", "link", "add", "nlbr0", "type", "bridge")
	seen("a new bridge", func(l []Link) bool { return find(l, "nlbr0") != nil })
	sh(t, "ip", "link", "add", "nlveth0", "type", "veth", "peer", "name", "nlveth1")
	seen("a new pair", func(l []Link) bool { return find(l, "nlveth0") != nil && find(l, "nlveth1") != nil })
	sh(t, "ip", "link", "set", "nlveth0", "master", "nlbr0")
	seen("a port of the bridge", func(l []Link) bool { return find(l, "nlveth0").Master == find(l, "nlbr0").Index })
	sh(t, "ip", "link", "set", "nlveth0", "nomaster")
	seen("no port any more", func(l []Link) bool { return find(l, "nlveth0").Master == 0 })
	sh(t, "ip", "link", "del", "nlbr0")
	seen("the bridge gone", func(l []Link) bool { return find(l, "nlbr0") == nil })
	w.Close()
	select {
	case _, ok := <-changes:
		for ok {
			_, ok = <-changes
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the channel is open after Close")
	}
}

// The exit node's table loads into the kernel as nft(8) reads it back: the
// input rule for the mesh address, the clients' set held to by the forward
// accept and the masquerade, the destinations never forwarded to, and the
// drop of rewritten destinations. Replacing and deleting it leave other
// tables alone.
func TestIntegrationExitTable(t *testing.T) {
	c := needRoot(t)
	const table = "subspace_exit_test"
	shQuiet("nft", "delete", "table", "inet", table)
	t.Cleanup(func() { shQuiet("nft", "delete", "table", "inet", table) })
	shQuiet("nft", "delete", "table", "inet", "nl_other")
	sh(t, "nft", "add table inet nl_other; add chain inet nl_other c { type filter hook forward priority 10; policy accept; }; add rule inet nl_other c tcp dport 9 counter accept")
	t.Cleanup(func() { shQuiet("nft", "delete", "table", "inet", "nl_other") })
	otherBefore := sh(t, "nft", "list", "table", "inet", "nl_other")

	spec := ExitSpec{Interface: testIf, Local: netip.MustParseAddr("10.253.0.1"),
		Clients: []netip.Addr{netip.MustParseAddr("10.253.0.2"), netip.MustParseAddr("10.253.0.9")},
		Blocked: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3")}}
	if err := c.ApplyExitTable(table, spec); err != nil {
		t.Fatal(err)
	}
	text := sh(t, "nft", "list", "table", "inet", table)
	t.Logf("nft list table:\n%s", text)
	for _, want := range []string{
		"set clients {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 10.253.0.2, 10.253.0.9 }",
		"set blocked {\n\t\ttype ipv4_addr\n\t\tflags interval\n",
		"10.0.0.0/8", "192.168.0.0/16", "224.0.0.0/3",
		"type filter hook input priority filter; policy accept;",
		"iifname \"nltest0\" ip daddr != 10.253.0.1 counter packets 0 bytes 0 drop",
		"iifname \"nltest0\" meta nfproto ipv6 counter packets 0 bytes 0 drop",
		"type filter hook forward priority filter; policy accept;",
		"iifname \"nltest0\" oifname \"nltest0\" counter packets 0 bytes 0 drop",
		"iifname \"nltest0\" ip daddr @blocked counter packets 0 bytes 0 drop",
		"iifname \"nltest0\" ct status dnat counter packets 0 bytes 0 drop",
		"iifname \"nltest0\" ct state invalid counter packets 0 bytes 0 drop",
		"iifname \"nltest0\" ip saddr @clients accept",
		"iifname \"nltest0\" counter packets 0 bytes 0 drop",
		"oifname \"nltest0\" ct state established,related accept",
		"oifname \"nltest0\" counter packets 0 bytes 0 drop",
		"type nat hook postrouting priority",
		"iifname \"nltest0\" ip saddr @clients masquerade",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the table lacks\n%s", want)
		}
	}
	// Another client list replaces the table whole.
	spec.Clients = spec.Clients[:1]
	if err := c.ApplyExitTable(table, spec); err != nil {
		t.Fatal(err)
	}
	if text := sh(t, "nft", "list", "table", "inet", table); strings.Contains(text, "10.253.0.9") || strings.Count(text, "masquerade") != 1 {
		t.Errorf("after replacing:\n%s", text)
	}
	if err := c.DeleteTable(table); err != nil {
		t.Fatal(err)
	}
	if names, err := c.Tables(); err != nil || slices.Contains(names, table) {
		t.Errorf("after deleting: %v, %v", names, err)
	}
	if after := sh(t, "nft", "list", "table", "inet", "nl_other"); after != otherBefore {
		t.Errorf("another table changed:\n%s", after)
	}
}

// The exit table's rule for the host's other networks, against the running
// kernel (round 11): with forwarding on, one network reaches another
// through the host; with both interfaces among the table's others it no
// longer does; and a table without others leaves the host forwarding as it
// did.
func TestIntegrationExitTableOthers(t *testing.T) {
	c := needRoot(t)
	const table = "subspace_exit_oth"
	clean := func() {
		shQuiet("nft", "delete", "table", "inet", table)
		shQuiet("ip", "link", "del", "nloa0")
		shQuiet("ip", "link", "del", "nlob0")
		shQuiet("ip", "netns", "del", "nloa")
		shQuiet("ip", "netns", "del", "nlob")
	}
	clean()
	t.Cleanup(clean)
	const fwd = "/proc/sys/net/ipv4/ip_forward"
	was, err := os.ReadFile(fwd)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fwd, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.WriteFile(fwd, was, 0o644) })
	for _, n := range []struct{ ns, host, peer, net string }{{"nloa", "nloa0", "nloa1", "10.250.1"}, {"nlob", "nlob0", "nlob1", "10.250.2"}} {
		sh(t, "ip", "netns", "add", n.ns)
		sh(t, "ip", "link", "add", n.host, "type", "veth", "peer", "name", n.peer, "netns", n.ns)
		sh(t, "ip", "addr", "add", n.net+".1/24", "dev", n.host)
		sh(t, "ip", "link", "set", n.host, "up")
		sh(t, "ip", "-n", n.ns, "addr", "add", n.net+".2/24", "dev", n.peer)
		sh(t, "ip", "-n", n.ns, "link", "set", n.peer, "up")
		sh(t, "ip", "-n", n.ns, "link", "set", "lo", "up")
		sh(t, "ip", "-n", n.ns, "route", "add", "default", "via", n.net+".1")
	}
	across := func() bool {
		return exec.Command("ip", "netns", "exec", "nloa", "ping", "-c", "1", "-W", "1", "10.250.2.2").Run() == nil
	}
	if !across() {
		t.Fatal("the host doesn't forward between the two networks to begin with")
	}
	spec := ExitSpec{Interface: testIf, Local: netip.MustParseAddr("10.253.0.1"), Clients: []netip.Addr{netip.MustParseAddr("10.253.0.2")},
		Blocked: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Others: []string{"nloa0", "nlob0"}}
	if err := c.ApplyExitTable(table, spec); err != nil {
		t.Fatal(err)
	}
	text := sh(t, "nft", "list", "table", "inet", table)
	t.Logf("nft list table:\n%s", text)
	if !strings.Contains(text, "oifname \""+testIf+"\" counter packets 0 bytes 0 drop\n\t\tiifname @others oifname @others counter") {
		t.Errorf("nft list lacks the rule for the other interfaces")
	}
	if !strings.Contains(text, "\"nloa0\"") || !strings.Contains(text, "\"nlob0\"") {
		t.Errorf("nft doesn't list the names of the other interfaces")
	}
	if across() {
		t.Error("with both interfaces among the others, one network still reaches the other through the host")
	}
	// Only one of the two is the host's own business: still forwarded.
	spec.Others = []string{"nloa0"}
	if err := c.ApplyExitTable(table, spec); err != nil {
		t.Fatal(err)
	}
	if !across() {
		t.Error("an interface that is not among the others is kept from forwarding")
	}
	spec.Others = nil
	if err := c.ApplyExitTable(table, spec); err != nil {
		t.Fatal(err)
	}
	if !across() {
		t.Error("a table without others stops the host's own forwarding")
	}
}

// The out guard against the running kernel (round 11): with routes that
// take a public address and a mesh address out by another interface than
// the tunnel, as a DHCP server or a router advertisement can hand a node,
// a socket's packets there are refused, while the daemon's marked socket,
// the tunnel itself and addresses off the internet pass; and once the
// lease is over everything passes again.
func TestIntegrationOutGuard(t *testing.T) {
	c := needRoot(t)
	const tun, lan, table, mark = "nlogtun", "nloglan", "subspace_ogtest", 1 << 29
	for _, l := range []string{tun, lan} {
		shQuiet("ip", "link", "del", l)
		sh(t, "ip", "link", "add", l, "type", "dummy")
		t.Cleanup(func() { shQuiet("ip", "link", "del", l) })
		sh(t, "ip", "link", "set", l, "up")
	}
	sh(t, "ip", "addr", "add", "10.253.9.1/32", "dev", tun)
	sh(t, "ip", "addr", "add", "192.0.2.1/24", "dev", lan)
	sh(t, "ip", "route", "add", "198.51.100.0/24", "dev", tun) // what goes to the exit
	sh(t, "ip", "route", "add", "203.0.113.0/24", "dev", lan)  // a route the network handed over
	sh(t, "ip", "route", "add", "10.96.0.0/12", "dev", lan)    // and one for the mesh's range
	sh(t, "ip", "route", "add", "172.16.5.0/24", "dev", lan)   // the LAN next door
	t.Cleanup(func() { c.DeleteTable(table) })
	spec := OutGuardSpec{Interface: tun, Mark: mark, Mesh: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")},
		Local: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
			netip.MustParsePrefix("224.0.0.0/3"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8")},
		Expires: time.Now().Add(time.Hour).Truncate(time.Second)}
	if err := c.ApplyOutGuard(table, spec); err != nil {
		t.Fatal(err)
	}
	t.Logf("nft list table:\n%s", sh(t, "nft", "list", "table", "inet", table))
	send := func(dst string, marked bool) error {
		conn, err := net.Dial("udp4", dst)
		if err != nil {
			return err
		}
		defer conn.Close()
		if marked {
			rc, _ := conn.(*net.UDPConn).SyscallConn()
			var serr error
			rc.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark) })
			if serr != nil {
				t.Fatalf("SO_MARK: %v", serr)
			}
		}
		_, err = conn.Write([]byte("x"))
		return err
	}
	for _, tc := range []struct {
		what   string
		dst    string
		marked bool
		passes bool
	}{
		{"a public address through the tunnel", "198.51.100.5:9", false, true},
		{"a public address by the route the network handed over", "203.0.113.5:9", false, false},
		{"the same from the daemon's marked socket", "203.0.113.5:9", true, true},
		{"a mesh address beside the tunnel", "10.96.0.9:9", false, false},
		{"the LAN next door", "172.16.5.5:9", false, true},
		{"loopback", "127.0.0.1:9", false, true},
	} {
		err := send(tc.dst, tc.marked)
		if tc.passes && err != nil {
			t.Errorf("%s: refused (%v)", tc.what, err)
		}
		if !tc.passes && !errors.Is(err, syscall.EPERM) {
			t.Errorf("%s: sent (%v), want it refused", tc.what, err)
		}
	}
	// The lease moves on while the daemon lives, also for whoever has to read
	// its end from the kernel...
	if end, err := c.LeaseEnd(table); err != nil || !end.Equal(spec.Expires) {
		t.Fatalf("the lease reads as ending at %v, %v; want %v", end, err, spec.Expires)
	}
	if end, err := c.LeaseEnd(table + "x"); err == nil {
		t.Fatalf("the lease of no table ends at %v", end)
	}
	later := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	if err := c.RenewLease(table, spec.Expires, later); err != nil {
		t.Fatalf("renewing the guard's lease: %v", err)
	}
	if err := send("203.0.113.5:9", false); !errors.Is(err, syscall.EPERM) {
		t.Errorf("after a renewal the guard passes a public address beside the tunnel (%v)", err)
	}
	// ...and once it is over (the daemon died), the table passes everything.
	if err := c.RenewLease(table, later, time.Now().Add(-time.Minute).Truncate(time.Second)); err != nil {
		t.Fatalf("ending the lease: %v", err)
	}
	if err := send("203.0.113.5:9", false); err != nil {
		t.Errorf("with the lease over the guard still refuses: %v", err)
	}
	if err := c.ApplyOutGuard(table, OutGuardSpec{Interface: tun, Mark: mark, Local: spec.Local}); err == nil {
		t.Error("a guard without a lease was installed")
	}
}
