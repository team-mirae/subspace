// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// Datagrams from someone who has no part in a session: of odd sizes, forged
// with the session's index, and copies of the session's own packets. None
// is taken for the peer's: its endpoint stays where it is, nothing reaches
// the OS, no keepalive is owed, and the session goes on. (What other
// implementations got wrong here: an empty datagram, one larger than the
// buffer, an empty message without a tag, an unknown index, and acting on a
// packet before the check that it is no replay.)
func TestStrangersDatagramsChangeNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newMemNet()
		var copied [][]byte // the session's packets to b
		tap := func(from, to netip.AddrPort, m []byte) (netip.AddrPort, netip.AddrPort, bool) {
			if k := kindOf(m); k == "data" || k == "keepalive" {
				copied = append(copied, bytes.Clone(m))
			}
			return from, to, true
		}
		n.via = tap
		a, b := established(t, n, Options{}, Options{})
		defer a.dev.Close()
		defer b.dev.Close()
		time.Sleep(wireguard.KeepaliveTimeout + time.Second) // b's keepalive is out
		synctest.Wait()
		s := b.session(a)
		p := b.dev.peer(a.key.Public())
		look := func() (ep netip.AddrPort, rx uint64, owed bool) {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.endpoint, p.rx, !p.unanswered.IsZero()
		}
		ep, rx, owed := look()
		if s == nil || ep != a.conn.addr || owed || len(copied) == 0 {
			t.Fatalf("to begin with: endpoint %v, keepalive owed %v, %d packets seen", ep, owed, len(copied))
		}

		stranger := n.listen("203.0.113.66:4000")
		send := func(m []byte) { stranger.WriteToUDPAddrPort(m, b.conn.addr) }
		for _, idx := range []uint32{s.LocalIndex, s.LocalIndex + 1, 0} {
			for typ := range 6 {
				for _, size := range []int{0, 1, 3, 4, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 91, 92, 93, 147, 148, 149, 1500, 9000, maxPacketSize} {
					m := make([]byte, size)
					if size > 0 {
						m[0] = byte(typ)
					}
					if size >= 8 {
						binary.LittleEndian.PutUint32(m[4:], idx)
					}
					send(m)
					if size > 16 { // with a counter far ahead
						binary.LittleEndian.PutUint64(m[8:], 1<<40)
						send(m)
					}
				}
			}
		}
		for _, m := range copied {
			send(m)
			m[len(m)-1] ^= 1
			send(m)
		}
		synctest.Wait()
		if got := b.tun.got(); got != nil {
			t.Errorf("a stranger's datagram reached the OS: %x", got)
		}
		if e, r, o := look(); e != ep || r != rx || o {
			t.Errorf("afterwards: endpoint %v, %d bytes received (before: %v, %d), keepalive owed %v", e, r, ep, rx, o)
		}
		if got := n.count(b.conn, "response"); got != 1 {
			t.Errorf("b sent %d responses, want the one to a", got)
		}
		if b.session(a) != s {
			t.Error("the session was replaced")
		}
		for i, x := range []struct{ from, to *node }{{a, b}, {b, a}} {
			pkt := udpPacket(x.from.ip, x.to.ip, []byte{byte(i), 'o', 'n'})
			x.from.tun.in <- pkt
			synctest.Wait()
			if got := x.to.tun.got(); !bytes.Equal(got, pkt) {
				t.Errorf("direction %d: the session's own packet afterwards: %x", i, got)
			}
		}
	})
}
