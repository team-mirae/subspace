// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/relaynet"
)

// A test of a route through the tunnel (relaynet.Through): a TCP connection
// between the two nodes' mesh addresses, while both are pinned to the route. It
// goes the way of any program's traffic, through both network interfaces, with
// acknowledgements coming back: what a route carries in datagrams one way says
// little of that where each packet costs a system call.
//
// The connection is to a port that is open for the asking peer alone, for as
// long as the test, whatever the rules say of ports: the peer may open
// connections here (links.mayTest), and what it sends on this one is counted
// and thrown away. It begins with the salt of the answer, which went to the
// peer on the route under test.
type tunnelTests struct{ s *session }

const (
	// tunnelSettle is how long both ends have to move to the route.
	tunnelSettle = 150 * time.Millisecond
	// tunnelAccept is how long the asked node waits for the connection.
	tunnelAccept = 3 * time.Second
	tunnelChunk  = 256 << 10
)

var errTunnelTest = errors.New("no connection through the tunnel on this route")

// peerAddr is a peer's mesh address, and mine this node's.
func (t tunnelTests) addrs(peer relaynet.Key) (peerAddr, mine netip.Addr, err error) {
	s := t.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.netmap != nil {
		mine = s.netmap.Self.MeshIP4
		for _, p := range s.netmap.Peers {
			if [relaynetKeyLen]byte(peer) == keyOf(p.WGPublicKey) {
				peerAddr = p.MeshIP4
			}
		}
	}
	if !peerAddr.IsValid() || !mine.IsValid() {
		return peerAddr, mine, errTunnelTest
	}
	return peerAddr, mine, nil
}

const relaynetKeyLen = len(relaynet.Key{})

func keyOf(b []byte) (k [relaynetKeyLen]byte) {
	copy(k[:], b)
	return k
}

// pin holds the peer to the route until the returned function is called, or
// for at the most.
func (t tunnelTests) pin(peer relaynet.Key, route netip.AddrPort, most time.Duration) (unpin func()) {
	s := t.s
	s.paths.Pin(peer, route, time.Now().Add(most))
	poke(s.pathPoke)
	return func() {
		s.paths.Unpin(peer)
		poke(s.pathPoke)
	}
}

// Serve implements relaynet.Through.
func (t tunnelTests) Serve(ctx context.Context, peer relaynet.Key, from netip.AddrPort, down bool, dur time.Duration, limit, salt uint64) (uint16, func() uint64, error) {
	remote, mine, err := t.addrs(peer)
	if err != nil {
		return 0, nil, err
	}
	l, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(mine, 0)))
	if err != nil {
		return 0, nil, err
	}
	at := l.Addr().(*net.TCPAddr).AddrPort()
	at = netip.AddrPortFrom(at.Addr().Unmap(), at.Port())
	most := tunnelAccept + dur + 2*time.Second
	if !datapath.SetPinhole(t.s.dp, remote, at, time.Now().Add(most)) {
		l.Close()
		return 0, nil, errTunnelTest
	}
	unpin := t.pin(peer, from, most)
	return at.Port(), func() (sent uint64) {
		defer unpin()
		defer datapath.SetPinhole(t.s.dp, netip.Addr{}, netip.AddrPort{}, time.Time{})
		defer l.Close()
		stop := context.AfterFunc(ctx, func() { l.Close() })
		defer stop()
		l.SetDeadline(time.Now().Add(tunnelAccept))
		for {
			c, err := l.AcceptTCP()
			if err != nil {
				return 0
			}
			a, _ := netip.AddrFromSlice(c.RemoteAddr().(*net.TCPAddr).IP)
			c.SetDeadline(time.Now().Add(time.Second))
			var hello [8]byte
			if _, err := io.ReadFull(c, hello[:]); err != nil || a.Unmap() != remote || binary.BigEndian.Uint64(hello[:]) != salt {
				c.Close()
				continue
			}
			l.Close() // one connection
			end := context.AfterFunc(ctx, func() { c.Close() })
			defer end()
			defer c.Close()
			c.SetDeadline(time.Now().Add(dur + 2*time.Second))
			if down {
				return tunnelSend(c, dur, limit)
			}
			rate, _ := tunnelReceive(c)
			c.Write(binary.BigEndian.AppendUint64(nil, uint64(rate)))
			return 0
		}
	}, nil
}

// Run implements relaynet.Through.
func (t tunnelTests) Run(ctx context.Context, peer relaynet.Key, to netip.AddrPort, down bool, dur time.Duration, limit uint64, port uint16, salt uint64) (bps float64, sent uint64, err error) {
	remote, mine, err := t.addrs(peer)
	if err != nil {
		return 0, 0, err
	}
	unpin := t.pin(peer, to, dur+tunnelAccept+2*time.Second)
	defer unpin()
	select {
	case <-time.After(tunnelSettle):
	case <-ctx.Done():
		return 0, 0, ctx.Err()
	}
	d := net.Dialer{Timeout: tunnelAccept - tunnelSettle, LocalAddr: &net.TCPAddr{IP: mine.AsSlice()}}
	conn, err := d.DialContext(ctx, "tcp4", netip.AddrPortFrom(remote, port).String())
	if err != nil {
		if ctx.Err() != nil {
			return 0, 0, ctx.Err()
		}
		return 0, 0, errTunnelTest
	}
	c := conn.(*net.TCPConn)
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	c.SetDeadline(time.Now().Add(dur + 2*time.Second))
	if _, err := c.Write(binary.BigEndian.AppendUint64(nil, salt)); err != nil {
		return 0, 0, errTunnelTest
	}
	if down {
		bps, sent = tunnelReceive(c)
	} else {
		sent = tunnelSend(c, dur, limit)
		var rate [8]byte
		if _, err := io.ReadFull(c, rate[:]); err != nil {
			return 0, sent, relaynet.ErrPathStopped
		}
		bps = float64(binary.BigEndian.Uint64(rate[:]))
	}
	switch {
	case ctx.Err() != nil:
		return 0, sent, ctx.Err()
	case bps <= 0:
		return 0, sent, relaynet.ErrPathStopped
	}
	return bps, sent, nil
}

// tunnelSend sends for dur, or up to limit bytes, and says that it is done.
func tunnelSend(c *net.TCPConn, dur time.Duration, limit uint64) (sent uint64) {
	b := make([]byte, tunnelChunk)
	for end := time.Now().Add(dur); time.Now().Before(end) && sent < limit; {
		n, err := c.Write(b[:min(uint64(len(b)), limit-sent)])
		sent += uint64(n)
		if err != nil {
			return sent
		}
	}
	c.CloseWrite()
	return sent
}

// tunnelReceive takes what comes until the other end is done, and returns the
// rate of it in bits a second, without the first part, in which TCP finds its
// pace (relaynet.TestRate).
func tunnelReceive(c *net.TCPConn) (bps float64, got uint64) {
	b := make([]byte, tunnelChunk)
	var begun, noted time.Time
	var marks []relaynet.TestMark
	for {
		n, err := c.Read(b)
		now := time.Now()
		if n > 0 {
			if begun.IsZero() {
				begun = now
			}
			got += uint64(n)
			if now.Sub(noted) >= 10*time.Millisecond {
				noted = now
				marks = append(marks, relaynet.TestMark{At: now.Sub(begun), Bytes: got})
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return 0, got // cut short
			}
			return relaynet.TestRate(marks), got
		}
	}
}

var _ relaynet.Through = tunnelTests{}
