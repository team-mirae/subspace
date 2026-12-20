// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/wgdev"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/wireguard"
)

// idleTUN is a TUN on which only what a test sends arrives: reads block
// until then, or until it is closed.
type idleTUN struct {
	once   sync.Once
	closed chan struct{}
	send   chan []byte
}

func newIdleTUN() *idleTUN { return &idleTUN{closed: make(chan struct{}), send: make(chan []byte)} }
func (i *idleTUN) Read(p []byte) (int, error) {
	select {
	case pkt := <-i.send:
		return copy(p, pkt), nil
	case <-i.closed:
		return 0, io.EOF
	}
}
func (i *idleTUN) Write(p []byte) (int, error) { return len(p), nil }
func (i *idleTUN) Close() error                { i.once.Do(func() { close(i.closed) }); return nil }
func (i *idleTUN) Name() string                { return "tun-test" }

// countingConn counts what the device sends on its socket.
type countingConn struct {
	*net.UDPConn
	sent atomic.Int32
}

func (c *countingConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	c.sent.Add(1)
	return len(b), nil // nothing leaves the test
}

// End to end through the WireGuard device: a packet this node sends on a
// connection the rules stopped allowing never reaches the device (finding
// #61), so nothing is sent for it, not even a handshake to carry it. The
// next packet, on a connection of this node's own, starts one at once.
func TestUserspaceSendsNothingOnARevokedFlow(t *testing.T) {
	const syn, ack = 0x02, 0x10
	priv, _ := wireguard.GeneratePrivateKey(nil)
	peerPriv, _ := wireguard.GeneratePrivateKey(nil)
	self, remote := netip.MustParseAddr("10.96.0.5"), netip.MustParseAddr("10.96.0.9")
	var conn *countingConn
	var hook wgdev.Filter
	tunDev := newIdleTUN()
	u, err := newUserspaceOn(Options{Private: priv, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		WrapConn: func(c *net.UDPConn) wgdev.PacketConn { conn = &countingConn{UDPConn: c}; return conn },
		NewDevice: func(priv wireguard.PrivateKey, c wgdev.PacketConn, tun wgdev.TUN, filter wgdev.Filter, log *slog.Logger) (*wgdev.Device, error) {
			hook = filter
			return wgdev.NewWithConn(priv, c, tun, filter, log)
		}}, &fakeNet{}, tunDev)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	allow := []api.InboundRule{{Peer: "client", Sources: []netip.Prefix{netip.PrefixFrom(remote, 32)},
		Ports: []model.PortRange{{Proto: "tcp", From: 5432, To: 5432}}}}
	u.SetAddress(self)
	u.SetInbound(allow)
	if err := u.SetPeers([]Peer{{PublicKey: peerPriv.Public(), Endpoint: netip.MustParseAddrPort("127.0.0.1:9"),
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(remote, 32)}}}); err != nil {
		t.Fatal(err)
	}
	// The peer opened a connection (as the device's hook saw it), and then
	// lost the right to.
	if !hook(peerPriv.Public(), tcpPacket(remote, self, 40000, 5432, syn), true) {
		t.Fatal("an allowed connection was refused")
	}
	u.SetInbound(nil)

	// The server's answers on that connection: read from the TUN, dropped.
	for range 3 {
		tunDev.send <- tcpPacket(self, remote, 5432, 40000, ack)
	}
	time.Sleep(300 * time.Millisecond)
	if n := conn.sent.Load(); n != 0 {
		t.Fatalf("the device sent %d datagrams for packets on a revoked connection", n)
	}
	// A connection this node opens to the same peer goes out: the device
	// starts a handshake to carry it. (Which also shows that the silence
	// above was the filter's doing.)
	tunDev.send <- tcpPacket(self, remote, 50000, 443, syn)
	deadline := time.Now().Add(5 * time.Second)
	for conn.sent.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if conn.sent.Load() == 0 {
		t.Fatal("the device sent nothing for a packet it should carry")
	}
}

// The userspace datapath as the daemon gets it, on a TUN that needs no
// root: the device reads through the filter (finding #61), the daemon's
// own device constructor is used when given, and route and guard failures
// are there to be asked for (#111, #62).
func TestUserspaceDatapath(t *testing.T) {
	priv, err := wireguard.GeneratePrivateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mesh := netip.MustParsePrefix("10.96.0.0/12")
	exists := errors.New("route: writing to routing socket: File exists")
	osn := &fakeNet{fail: map[netip.Prefix]error{mesh: exists}, guard: errors.New("IP forwarding is on")}
	flows := filepath.Join(t.TempDir(), "flows.json")
	var gotTUN wgdev.TUN
	var hooked wgdev.Filter
	o := Options{Private: priv, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), FlowFile: flows,
		NewDevice: func(priv wireguard.PrivateKey, conn wgdev.PacketConn, tun wgdev.TUN, filter wgdev.Filter, log *slog.Logger) (*wgdev.Device, error) {
			gotTUN, hooked = tun, filter
			return wgdev.NewWithConn(priv, conn, tun, filter, log)
		}}
	u, err := newUserspaceOn(o, osn, newIdleTUN())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := gotTUN.(filteredTUN); !ok || hooked == nil {
		t.Fatalf("the device was not given the filtered TUN and the hook: %T", gotTUN)
	}
	if u.Kind() != "userspace" || u.Interface() != "tun-test" || u.Port() == 0 {
		t.Fatalf("%s %s %d", u.Kind(), u.Interface(), u.Port())
	}
	self := netip.MustParseAddr("10.96.0.5")
	if err := u.SetAddress(self); err != nil || osn.addr != self {
		t.Fatalf("address: %v", err)
	}
	// The guard's state is the OS side's.
	if err := GuardErr(u); err == nil || err.Error() != "IP forwarding is on" {
		t.Fatalf("guard: %v", err)
	}
	// A peer's route is added; the mesh range's can't be, and says so.
	if err := u.SetPeers([]Peer{peer(9, "203.0.113.9:41820")}); err != nil {
		t.Fatal(err)
	}
	var re *RouteError
	if err := u.SetMeshRanges([]netip.Prefix{mesh}); !errors.As(err, &re) || re.Prefix != mesh || re.Interface != "tun-test" {
		t.Fatalf("mesh range that can't be routed: %v", err)
	}
	if failed := FailedRoutes(u); len(failed) != 1 || failed[0].Prefix != mesh {
		t.Fatalf("failed routes %v", failed)
	}
	osn.fail = nil
	if err := u.SetMeshRanges([]netip.Prefix{mesh}); err != nil || len(FailedRoutes(u)) != 0 {
		t.Fatalf("after the conflict went: %v %v", err, FailedRoutes(u))
	}
	if len(osn.added) != 2 {
		t.Fatalf("routes added: %v", osn.added)
	}
	// Close removes the interface and leaves the filter's flows for the
	// next process.
	if err := u.Close(); err != nil {
		t.Fatal(err)
	}
	if !osn.closed {
		t.Fatal("the OS side was not closed")
	}
	if b, err := os.ReadFile(flows); err != nil || len(b) == 0 {
		t.Fatalf("flow file: %q, %v", b, err)
	}

	// A device that can't be made closes what was opened.
	tunDev := newIdleTUN()
	o.NewDevice = func(wireguard.PrivateKey, wgdev.PacketConn, wgdev.TUN, wgdev.Filter, *slog.Logger) (*wgdev.Device, error) {
		return nil, errors.New("no device")
	}
	if _, err := newUserspaceOn(o, &fakeNet{}, tunDev); err == nil {
		t.Fatal("no error from a failed device")
	}
	select {
	case <-tunDev.closed:
	default:
		t.Fatal("the TUN was left open")
	}
}

// A peer given an all-zero PSK runs with a random one, not with none:
// WireGuard reads zero as no PSK, which would leave the tunnel classical.
// A handshake made with no PSK fails.
func TestUserspaceNeverRunsWithoutAPSK(t *testing.T) {
	priv, _ := wireguard.GeneratePrivateKey(nil)
	u, err := newUserspaceOn(Options{Private: priv, Log: quiet()}, &fakeNet{}, newIdleTUN())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	remote := netip.MustParseAddr("10.96.0.9")
	for _, set := range []string{"SetPeers", "SetPSK"} {
		// A new peer each time: the device waits a while before it answers
		// a peer's next initiation.
		peerPriv, _ := wireguard.GeneratePrivateKey(nil)
		local, _ := wireguard.NewLocal(peerPriv)
		if err := u.SetPeers([]Peer{{PublicKey: peerPriv.Public(), Endpoint: sock.LocalAddr().(*net.UDPAddr).AddrPort(),
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(remote, 32)}}}); err != nil {
			t.Fatal(err)
		}
		if set == "SetPSK" {
			u.SetPSK(peerPriv.Public(), wireguard.PresharedKey{1}, false)
			u.SetPSK(peerPriv.Public(), wireguard.PresharedKey{}, false)
		}
		hp := local.NewPeer(priv.Public())
		init, err := hp.CreateInitiation(7)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sock.WriteToUDPAddrPort(init, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), u.Port())); err != nil {
			t.Fatal(err)
		}
		sock.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 1500)
		n, err := sock.Read(buf)
		if err != nil {
			t.Fatalf("%s: no response to the initiation: %v", set, err)
		}
		if _, err := hp.ConsumeResponse(buf[:n]); err == nil {
			t.Fatalf("%s: a handshake with no PSK completed", set)
		}
	}
}
