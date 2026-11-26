// SPDX-License-Identifier: BSD-2-Clause

package relay

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/client/wgdev"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

// pipeTUN is a TUN in memory: the test writes the host's packets into in
// and reads what the tunnel delivers from out.
type pipeTUN struct {
	in, out chan []byte
	done    chan struct{}
}

func newPipe() *pipeTUN {
	return &pipeTUN{in: make(chan []byte, 256), out: make(chan []byte, 256), done: make(chan struct{})}
}

func (p *pipeTUN) Read(b []byte) (int, error) {
	select {
	case pkt := <-p.in:
		return copy(b, pkt), nil
	case <-p.done:
		return 0, net.ErrClosed
	}
}

func (p *pipeTUN) Write(b []byte) (int, error) {
	select {
	case p.out <- append([]byte(nil), b...):
	default:
	}
	return len(b), nil
}

func (p *pipeTUN) Close() error {
	select {
	case <-p.done:
	default:
		close(p.done)
	}
	return nil
}

// wgNode is a userspace node as the daemon builds one: a WireGuard device
// on a relaynet.Sock, a relay manager and a path selector.
type wgNode struct {
	id    *node // for ticket bundles
	ip    netip.Addr
	addr  netip.AddrPort // where its socket is reached directly
	tun   *pipeTUN
	dev   *wgdev.Device
	paths *relaynet.Paths
	mgr   *relaynet.Manager
}

func (m *mesh) wgNode(name string, ip string) *wgNode {
	priv, err := wireguard.GeneratePrivateKey(rand.Reader)
	if err != nil {
		m.t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		m.t.Fatal(err)
	}
	n := &wgNode{id: &node{id: name, key: relaynet.Key(priv.Public())}, ip: netip.MustParseAddr(ip), tun: newPipe(),
		addr: udp.LocalAddr().(*net.UDPAddr).AddrPort()}
	sock := relaynet.NewSock(udp, priv)
	cert := m.cert(name, "core", name+".core.mesh.test")
	n.mgr, err = relaynet.New(relaynet.Config{Self: n.id.key, Roots: m.pool, SendUDP: sock.SendUDP,
		Cert:   func() (*tls.Certificate, error) { return cert, nil },
		IsPeer: func(k relaynet.Key) bool { return n.paths.Has(k) },
		Deliver: func(src relaynet.Key, ch byte, payload []byte) {
			if ch == relayproto.ChannelWG {
				sock.Deliver(src, payload)
			}
		}})
	if err != nil {
		m.t.Fatal(err)
	}
	n.paths = relaynet.NewPaths(n.mgr, func(k relaynet.Key) netip.AddrPort { return n.paths.Virtual(k, relaynet.VirtualWGPort) })
	sock.SetRelay(n.mgr, n.paths)
	n.dev, err = wgdev.NewWithConn(priv, sock, n.tun, nil, nil)
	if err != nil {
		m.t.Fatal(err)
	}
	m.t.Cleanup(func() { n.dev.Close(); n.mgr.Close() })
	return n
}

// peer configures other as n's only peer, relayed to begin with, with the
// given direct candidates.
func (n *wgNode) peer(m *mesh, other *wgNode, psk wireguard.PresharedKey, cands ...netip.AddrPort) {
	n.paths.SetPeers(map[relaynet.Key][]netip.AddrPort{other.id.key: cands})
	n.dev.SetPeers([]wgdev.PeerConfig{{PublicKey: wireguard.PublicKey(other.id.key), PSK: psk,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(other.ip, 32)}, Endpoint: n.paths.Virtual(other.id.key, relaynet.VirtualWGPort)}})
	n.mgr.Update([]api.Relay{m.info}, m.bundle(n.id, "", other.id))
}

// endpoint is where n's WireGuard sends to its peer now.
func (n *wgNode) endpoint() netip.AddrPort {
	for _, s := range n.dev.Stats() {
		return s.Endpoint
	}
	return netip.AddrPort{}
}

// evaluate is the daemon's path loop, four times a second; traffic says
// whether it passes the datapath's byte counters on (a v0.5.8 daemon) or
// only endpoint and handshake time (as before).
func (n *wgNode) evaluate(stop <-chan struct{}, traffic bool) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		stats := map[relaynet.Key]relaynet.PeerStats{}
		for _, s := range n.dev.Stats() {
			st := relaynet.PeerStats{Endpoint: s.Endpoint, LastHandshake: s.LastHandshake}
			if traffic {
				st.RxBytes, st.TxBytes = s.RxBytes, s.TxBytes
			}
			stats[relaynet.Key(s.PublicKey)] = st
		}
		for k, ep := range n.paths.Evaluate(stats, time.Now()) {
			n.dev.SetEndpoint(wireguard.PublicKey(k), ep)
		}
	}
}

// ipv4 is a minimal IPv4 packet carrying seq.
func ipv4(src, dst netip.Addr, seq uint32) []byte {
	p := make([]byte, 24)
	p[0], p[8], p[9] = 0x45, 64, 253
	binary.BigEndian.PutUint16(p[2:], 24)
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint32(p[20:], seq)
	return p
}

// Two nodes that can only find each other through the relay at first; then
// one of them learns a direct address of the other. Its datagrams go there
// as well as to the relay for a moment, the other side's WireGuard roams to
// where they come from, and both ends are direct without a punch probe (the
// peer plays a node that can't answer one: it has no candidate and never
// probes) and without losing a packet for the try (P3).
func TestRelayedPairGoesDirect(t *testing.T) {
	t.Parallel()
	t.Run("traffic stats", func(t *testing.T) { relayedPairGoesDirect(t, true) })
	t.Run("handshake only", func(t *testing.T) { relayedPairGoesDirect(t, false) })
}

func relayedPairGoesDirect(t *testing.T, traffic bool) {
	m := newMesh(t)
	a, b := m.wgNode("wg-a", "10.96.0.1"), m.wgNode("wg-b", "10.96.0.2")
	var psk wireguard.PresharedKey
	rand.Read(psk[:])
	// A dead address stands for candidates that don't work from here.
	dead := netip.MustParseAddrPort("127.0.0.1:9")
	a.peer(m, b, psk, dead)
	b.peer(m, a, psk)
	stop := make(chan struct{})
	defer close(stop)
	go a.evaluate(stop, traffic)
	go b.evaluate(stop, traffic)

	// b echoes what it gets; a sends a numbered packet every 20 ms and
	// counts the echoes.
	go func() {
		for {
			select {
			case <-stop:
				return
			case p := <-b.tun.out:
				b.tun.in <- ipv4(b.ip, a.ip, binary.BigEndian.Uint32(p[20:]))
			}
		}
	}()
	var sent, echoed atomic.Uint32
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-a.tun.out:
				echoed.Add(1)
			}
		}
	}()
	go func() {
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				a.tun.in <- ipv4(a.ip, b.ip, sent.Add(1))
			}
		}
	}()

	waitFor(t, "packets through the relay", func() bool { return echoed.Load() > 20 })
	if ea, eb := a.endpoint(), b.endpoint(); !relaynet.IsVirtual(ea) || !relaynet.IsVirtual(eb) {
		t.Fatalf("before a direct address is known: a sends to %v, b to %v; want the relay for both", ea, eb)
	}
	if m.egress() == 0 {
		t.Fatal("nothing went through the relay")
	}

	// From here on every packet must arrive: note where the count stands.
	time.Sleep(200 * time.Millisecond)
	base := sent.Load() - echoed.Load() // in flight, or lost while the session came up
	a.paths.SetPeers(map[relaynet.Key][]netip.AddrPort{b.id.key: {b.addr}})
	waitFor(t, "both ends to go direct", func() bool { return a.endpoint() == b.addr && b.endpoint() == a.addr })
	// It stays direct, the relay carries nothing more, and nothing was
	// lost on the way.
	time.Sleep(time.Second)
	before := m.egress()
	time.Sleep(time.Second)
	if a.endpoint() != b.addr || b.endpoint() != a.addr {
		t.Fatalf("fell back: a sends to %v, b to %v", a.endpoint(), b.endpoint())
	}
	if after := m.egress(); after != before {
		t.Fatalf("the relay still carries the pair: %d bytes in a second", after-before)
	}
	if lost := int(sent.Load()-echoed.Load()) - int(base); lost > 2 { // at most what is in flight right now
		t.Fatalf("%d packets lost while going direct (%d sent, %d echoed)", lost, sent.Load(), echoed.Load())
	}
	if info := a.paths.Info(b.id.key, relaynet.PeerStats{Endpoint: a.endpoint(), LastHandshake: time.Now()}, time.Now()); info.Mode != relaynet.ModeDirect {
		t.Fatalf("path info after the switch: %+v", info)
	}
}
