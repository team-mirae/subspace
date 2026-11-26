// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// memNet is a datagram network in memory, for devices that run on a fake
// clock (testing/synctest): nothing in it blocks on the OS.
type memNet struct {
	mu    sync.Mutex
	conns map[netip.AddrPort]*memConn
	// via, if set, decides what happens to a datagram: where it arrives
	// and from what address (a relay delivers under the sender's relay
	// address), or that it is lost (ok false).
	via func(from, to netip.AddrPort, b []byte) (newFrom, newTo netip.AddrPort, ok bool)
	// sent counts what each address sent, by kind (see kindOf).
	sent map[netip.AddrPort]map[string]int
	// log is every datagram sent, in order.
	log []memEvent
}

type memEvent struct {
	at       time.Time
	from, to netip.AddrPort
	kind     string
	size     int
}

type memPacket struct {
	b    []byte
	from netip.AddrPort
}

type memConn struct {
	net  *memNet
	addr netip.AddrPort
	in   chan memPacket
	done chan struct{}
	once sync.Once
	// failing makes every read fail at once, as a dead socket's would
	// (see fail).
	failing atomic.Bool
	poke    chan struct{}
	reads   atomic.Int64
	// down makes every write fail, as with no route to anywhere.
	down atomic.Bool
}

func newMemNet() *memNet {
	return &memNet{conns: map[netip.AddrPort]*memConn{}, sent: map[netip.AddrPort]map[string]int{}}
}

func (n *memNet) listen(addr string) *memConn {
	c := &memConn{net: n, addr: netip.MustParseAddrPort(addr), in: make(chan memPacket, 4096), done: make(chan struct{}), poke: make(chan struct{}, 1)}
	n.mu.Lock()
	n.conns[c.addr] = c
	n.mu.Unlock()
	return c
}

// kindOf names a WireGuard datagram.
func kindOf(b []byte) string {
	switch {
	case len(b) == wireguard.MessageInitiationSize && b[0] == wireguard.MessageInitiationType:
		return "initiation"
	case len(b) == wireguard.MessageResponseSize && b[0] == wireguard.MessageResponseType:
		return "response"
	case len(b) == wireguard.MessageCookieReplySize && b[0] == wireguard.MessageCookieReplyType:
		return "cookie"
	case len(b) == wireguard.MessageTransportMinSize && b[0] == wireguard.MessageTransportType:
		return "keepalive"
	case len(b) > wireguard.MessageTransportMinSize && b[0] == wireguard.MessageTransportType:
		return "data"
	}
	return "other"
}

func (n *memNet) deliver(from, to netip.AddrPort, b []byte) {
	b = append([]byte(nil), b...)
	n.mu.Lock()
	if n.sent[from] == nil {
		n.sent[from] = map[string]int{}
	}
	n.sent[from][kindOf(b)]++
	n.log = append(n.log, memEvent{time.Now(), from, to, kindOf(b), len(b)})
	via := n.via
	n.mu.Unlock()
	if via != nil {
		var ok bool
		if from, to, ok = via(from, to, b); !ok {
			return
		}
	}
	n.mu.Lock()
	c := n.conns[to]
	n.mu.Unlock()
	if c == nil {
		return
	}
	select {
	case c.in <- memPacket{b, from}:
	default:
	}
}

// count is how many datagrams of a kind addr has sent.
func (n *memNet) count(c *memConn, kind string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.sent[c.addr][kind]
}

func (n *memNet) reset() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent = map[netip.AddrPort]map[string]int{}
	n.log = nil
}

var errDeadSocket = errors.New("socket is dead")

func (c *memConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	c.reads.Add(1)
	for {
		if c.failing.Load() {
			return 0, netip.AddrPort{}, errDeadSocket
		}
		select {
		case p := <-c.in:
			return copy(b, p.b), p.from, nil
		case <-c.done:
			return 0, netip.AddrPort{}, net.ErrClosed
		case <-c.poke:
		}
	}
}

// fail makes the socket's reads fail (or work again).
func (c *memConn) fail(on bool) {
	c.failing.Store(on)
	select {
	case c.poke <- struct{}{}:
	default:
	}
}

func (c *memConn) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	if c.down.Load() {
		return 0, errors.New("network is unreachable")
	}
	c.net.deliver(c.addr, to, b)
	return len(b), nil
}

func (c *memConn) LocalAddr() net.Addr { return net.UDPAddrFromAddrPort(c.addr) }

func (c *memConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

// memTUN is a TUN in memory. Like pipeTUN, with reads that can be made to
// fail and a count of them.
type memTUN struct {
	in, out chan []byte
	done    chan struct{}
	once    sync.Once
	failing atomic.Bool
	poke    chan struct{}
	reads   atomic.Int64
}

func newMemTUN() *memTUN {
	return &memTUN{in: make(chan []byte, 1024), out: make(chan []byte, 1024), done: make(chan struct{}), poke: make(chan struct{}, 1)}
}

func (t *memTUN) Read(b []byte) (int, error) {
	t.reads.Add(1)
	for {
		if t.failing.Load() {
			return 0, errors.New("tun is dead")
		}
		select {
		case pkt := <-t.in:
			return copy(b, pkt), nil
		case <-t.done:
			return 0, errors.New("closed")
		case <-t.poke:
		}
	}
}

// fail makes the TUN's reads fail (or work again).
func (t *memTUN) fail(on bool) {
	t.failing.Store(on)
	select {
	case t.poke <- struct{}{}:
	default:
	}
}

func (t *memTUN) Write(b []byte) (int, error) {
	select {
	case t.out <- append([]byte(nil), b...):
	default:
	}
	return len(b), nil
}

func (t *memTUN) Close() error {
	t.once.Do(func() { close(t.done) })
	return nil
}

// got returns the next packet the device delivered to the OS, or nil if
// there is none.
func (t *memTUN) got() []byte {
	select {
	case p := <-t.out:
		return p
	default:
		return nil
	}
}

// node is one device on a memNet.
type node struct {
	dev  *Device
	conn *memConn
	tun  *memTUN
	key  wireguard.PrivateKey
	ip   netip.Addr
}

func (n *memNet) node(t *testing.T, addr string, ip netip.Addr, o Options) *node {
	return n.nodeWithClock(t, addr, ip, o, time.Now)
}

// noJitter makes a handshake's retries come exactly RekeyTimeout apart.
func noJitter(time.Duration) time.Duration { return 0 }

// nodeWithClock is node with the device's clock given. Retries have no
// random part unless o says so: the tests count them.
func (n *memNet) nodeWithClock(t *testing.T, addr string, ip netip.Addr, o Options, now func() time.Time) *node {
	t.Helper()
	if o.jitter == nil {
		o.jitter = noJitter
	}
	k, _ := wireguard.GeneratePrivateKey(nil)
	nd := &node{conn: n.listen(addr), tun: newMemTUN(), key: k, ip: ip}
	var err error
	if nd.dev, err = newDevice(k, nd.conn, nd.tun, o, now); err != nil {
		t.Fatal(err)
	}
	return nd
}

// peerOf is nd as a peer of another device.
func (nd *node) peerOf(psk wireguard.PresharedKey, withEndpoint bool) PeerConfig {
	c := PeerConfig{PublicKey: nd.key.Public(), PSK: psk, AllowedIPs: []netip.Prefix{netip.PrefixFrom(nd.ip, 32)}}
	if withEndpoint {
		c.Endpoint = nd.conn.addr
	}
	return c
}

// memPair is two devices that know each other; a knows where b is, and b
// learns a's address from its first packet.
func memPair(t *testing.T, n *memNet, oa, ob Options) (a, b *node) {
	t.Helper()
	a = n.node(t, "192.0.2.1:41820", ipA, oa)
	b = n.node(t, "192.0.2.2:41820", ipB, ob)
	psk := wireguard.PresharedKey{7}
	a.dev.SetPeers([]PeerConfig{b.peerOf(psk, true)})
	b.dev.SetPeers([]PeerConfig{a.peerOf(psk, false)})
	return a, b
}

// session returns the device's current session with a peer.
func (nd *node) session(peer *node) *wireguard.Keypair {
	p := nd.dev.peer(peer.key.Public())
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.current
}
