// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"bytes"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// The operations of an input (FuzzDeviceDatagrams).
const (
	dopMateSends   = iota // the peer's OS sends a packet through the tunnel
	dopDeviceSends        // the device's OS does
	dopDeliver            // a datagram that is under way arrives (again, if it has before)
	dopElsewhere          // the same, from another address than it was sent from
	dopAltered            // the same with a bit turned, cut short or made longer
	dopRaw                // any bytes arrive at the device from an outsider's address
	dopStranger           // a handshake initiation from a key the device doesn't know, with a good mac1
	dopWait               // time passes
	dops
)

var deviceWaits = [8]time.Duration{time.Millisecond, 100 * time.Millisecond, time.Second, wireguard.RekeyTimeout + time.Second, 2 * wireguard.KeepaliveTimeout,
	wireguard.RekeyAfterTime, wireguard.RejectAfterTime + time.Second, 10 * time.Minute}

type underWay struct {
	from, to netip.AddrPort
	b        []byte
	taken    bool // the device took it, as it is, when it arrived
}

// took is what shows that a device took a datagram from its peer: the bytes
// it counts as received, and when it last made a session.
func took(nd *node) (rx uint64, shook time.Time) {
	for _, s := range nd.dev.Stats() {
		rx, shook = s.RxBytes, s.LastHandshake
	}
	return rx, shook
}

// playDevice is one input of FuzzDeviceDatagrams: a device with one peer, and
// someone between the two who sees every datagram and decides what arrives,
// when, from where and in what shape. It returns how many packets reached
// the two TUNs.
func playDevice(t *testing.T, input []byte) (delivered int) {
	if len(input) > 300 {
		return 0
	}
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		mate, dev := memPair(t, n, Options{}, Options{})
		defer mate.dev.Close()
		defer dev.dev.Close()
		var mu sync.Mutex
		var way []*underWay
		n.mu.Lock()
		n.via = func(from, to netip.AddrPort, b []byte) (netip.AddrPort, netip.AddrPort, bool) {
			mu.Lock()
			way = append(way, &underWay{from: from, to: to, b: b})
			mu.Unlock()
			return from, to, false
		}
		n.mu.Unlock()
		outsider := netip.MustParseAddrPort("203.0.113.5:999")
		strangerKey, _ := wireguard.GeneratePrivateKey(nil)
		strangerLocal, _ := wireguard.NewLocal(strangerKey)
		stranger := strangerLocal.NewPeer(dev.key.Public())
		// What each OS sent, and how often it came out at the other end.
		sent := map[string]int{}
		next := func() byte {
			if len(input) == 0 {
				return 0
			}
			b := input[0]
			input = input[1:]
			return b
		}
		arrive := func(c *memConn, b []byte, from netip.AddrPort) {
			select {
			case c.in <- memPacket{bytes.Clone(b), from}:
			default:
			}
		}
		pick := func() *underWay {
			mu.Lock()
			defer mu.Unlock()
			if len(way) == 0 {
				return nil
			}
			return way[int(next())%len(way)]
		}
		count := func() int { mu.Lock(); defer mu.Unlock(); return len(way) }
		// settle lets both devices work off what arrived, and checks what
		// came out of the tunnel: only what went in at the other end, once.
		// quiet: nothing may come out at all.
		settle := func(what string, quiet bool) {
			t.Helper()
			synctest.Wait()
			for _, nd := range []*node{mate, dev} {
				for p := nd.tun.got(); p != nil; p = nd.tun.got() {
					k := string(p)
					if c, ok := sent[k]; !ok {
						t.Fatalf("%s: a packet came out of the tunnel that never went in: %x", what, p)
					} else if c == 0 {
						t.Fatalf("%s: a packet came out of the tunnel a second time: %x", what, p)
					}
					if quiet {
						t.Fatalf("%s: a packet came out of the tunnel: %x", what, p)
					}
					sent[k]--
					delivered++
				}
			}
		}
		serial := 0
		for op := 0; len(input) > 0 && op < 40; op++ {
			kind := next() % dops
			switch kind {
			case dopMateSends, dopDeviceSends:
				from, to := mate, dev
				if kind == dopDeviceSends {
					from, to = dev, mate
				}
				serial++
				pkt := udpPacket(from.ip, to.ip, append([]byte{byte(serial), byte(serial >> 8)}, bytes.Repeat([]byte{next()}, int(next())%200)...))
				sent[string(pkt)]++
				from.tun.in <- pkt
				settle("a packet goes in", false)
			case dopDeliver, dopElsewhere:
				w := pick()
				if w == nil {
					continue
				}
				// Where it arrives: where it was sent, or at the device
				// whoever it was for (its own datagrams among them).
				c, from := n.conns[w.to], w.from
				if next()&1 != 0 || c == nil {
					c = dev.conn
				}
				if kind == dopElsewhere {
					from = outsider
				}
				// A datagram the device has no reason to take: one it took
				// before, or its own.
				stale := w.taken || w.from == dev.conn.addr
				before := count()
				rx, shook := took(dev)
				arrive(c, w.b, from)
				settle("a datagram arrives", false)
				if c != dev.conn {
					continue
				}
				if stale {
					answers(t, &mu, way[before:count()], dev.conn.addr, from, len(w.b), "a datagram the device took before, or its own,")
					continue
				}
				// Whether the device took it: it counted a transport
				// message, made a session of a response, or answered an
				// initiation.
				rx2, shook2 := took(dev)
				w.taken = rx2 != rx || shook2 != shook
				mu.Lock()
				for _, a := range way[before:] {
					w.taken = w.taken || a.from == dev.conn.addr && len(a.b) == wireguard.MessageResponseSize && a.b[0] == wireguard.MessageResponseType
				}
				mu.Unlock()
			case dopAltered:
				w := pick()
				if w == nil {
					continue
				}
				b := bytes.Clone(w.b)
				switch how, at := next(), int(next()); how % 3 {
				case 0:
					b[at%len(b)] ^= 1 << (how >> 2 % 8)
				case 1:
					b = b[:at%len(b)]
				default:
					b = append(b, bytes.Repeat([]byte{how}, 1+at%32)...)
				}
				before := count()
				arrive(dev.conn, b, w.from)
				settle("an altered datagram arrives", true)
				answers(t, &mu, way[before:count()], dev.conn.addr, w.from, len(b), "an altered datagram")
			case dopRaw:
				b := make([]byte, int(next())%200)
				for i := range b {
					b[i] = next()
				}
				if len(b) > 0 && next()&1 != 0 {
					b[0] = 1 + b[0]%4 // one of WireGuard's message types
				}
				before := count()
				arrive(dev.conn, b, outsider)
				settle("an outsider's datagram arrives", true)
				answers(t, &mu, way[before:count()], dev.conn.addr, outsider, len(b), "an outsider's datagram")
			case dopStranger:
				msg, err := stranger.CreateInitiation(uint32(next()) + 1)
				if err != nil {
					t.Fatal(err)
				}
				before := count()
				arrive(dev.conn, msg, outsider)
				settle("a stranger's initiation arrives", true)
				answers(t, &mu, way[before:count()], dev.conn.addr, outsider, len(msg), "a stranger's initiation")
			case dopWait:
				time.Sleep(deviceWaits[next()%8])
				settle("time passes", false)
			}
		}
	})
	return delivered
}

// answers checks what the device sent after a datagram of n bytes arrived
// from src that it had no reason to take: at most one datagram, to src, no
// longer than what came.
func answers(t *testing.T, mu *sync.Mutex, sent []*underWay, device, src netip.AddrPort, n int, what string) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	answers := 0
	for _, w := range sent {
		if w.from != device {
			continue
		}
		if answers++; answers > 1 || w.to != src || len(w.b) > n {
			t.Fatalf("%s of %d bytes from %v drew %d datagrams from the device, one of %d bytes to %v", what, n, src, answers, len(w.b), w.to)
		}
	}
}

// FuzzDeviceDatagrams gives a userspace WireGuard device (Device) with one
// peer to someone who stands between the two: every datagram either sends is
// held, and the input says which arrive, in what order, how often, from what
// address and in what shape, what else arrives from an outsider (any bytes,
// initiations from a key the device doesn't know), and how time passes. What
// must hold:
//
//   - no panic, and the devices close;
//   - what comes out of a tunnel is, byte for byte, a packet that went in at
//     the other end, and comes out once at most;
//   - a datagram that was altered, an outsider's bytes and a stranger's
//     initiation bring nothing out of the tunnel;
//   - they, a datagram the device took before and one of its own sent back to
//     it draw at most one datagram from the device, to where they came from,
//     and no longer than themselves.
func FuzzDeviceDatagrams(f *testing.F) {
	for _, s := range deviceSeeds {
		f.Add(s.input)
	}
	f.Fuzz(func(t *testing.T, input []byte) { playDevice(t, input) })
}

var deviceSeeds = []struct {
	what      string
	input     []byte
	delivered int
}{
	{"a packet each way", []byte{
		dopMateSends, 'a', 20, // the peer's OS sends: an initiation is under way (0)
		dopDeliver, 0, 0, // it arrives: the response is under way (1)
		dopDeliver, 1, 0, // and arrives: the packet is under way (2)
		dopDeliver, 2, 0,
		dopDeviceSends, 'b', 30, // (3)
		dopDeliver, 3, 0}, 2},
	{"the same with everything twice, altered, from elsewhere and sent back, and an outsider", []byte{
		dopMateSends, 'a', 20,
		dopAltered, 0, 0, 9, dopAltered, 0, 1, 50, dopAltered, 0, 2, 3,
		dopDeliver, 0, 0, dopDeliver, 0, 0,
		dopRaw, 5, 1, 2, 3, 4, 5, 1, dopStranger, 7,
		dopDeliver, 1, 1, dopDeliver, 1, 0, dopDeliver, 1, 0, dopAltered, 2, 4, 20,
		dopDeliver, 2, 0, dopElsewhere, 2, 0, dopDeliver, 2, 0,
		dopWait, 4, dopWait, 6}, 1},
	{"nothing", nil, 0},
}

// The harness itself: the seeds deliver what they are meant to.
func TestDeviceDatagramsHarness(t *testing.T) {
	for _, s := range deviceSeeds {
		if got := playDevice(t, s.input); got != s.delivered {
			t.Errorf("%s: %d packets came out of the tunnels, want %d", s.what, got, s.delivered)
		}
	}
}
