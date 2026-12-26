// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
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
	// tunnelDrain is how long after its time what is still under way may arrive.
	tunnelDrain = 500 * time.Millisecond
	// tunnelMore is how long the connection may take besides.
	tunnelMore  = 2 * time.Second
	tunnelChunk = 256 << 10
)

var errTunnelTest = errors.New("no connection through the tunnel on this route")

// addrs are a peer's mesh address and this node's.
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
func (t tunnelTests) Serve(ctx context.Context, peer relaynet.Key, from netip.AddrPort, down bool, dur time.Duration, limit, salt uint64) (uint16, func(bool) uint64, error) {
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
	most := tunnelAccept + dur + 2*tunnelMore
	// (Longer than most, for run begins later; it closes it.)
	if !datapath.SetPinhole(t.s.dp, remote, at, time.Now().Add(2*most)) {
		l.Close()
		return 0, nil, errTunnelTest
	}
	return at.Port(), func(proved bool) uint64 {
		defer datapath.SetPinhole(t.s.dp, netip.Addr{}, netip.AddrPort{}, time.Time{})
		defer l.Close()
		if !proved {
			return 0
		}
		defer t.pin(peer, from, most)()
		return tunnelServe(ctx, l, remote, salt, down, dur, limit)
	}, nil
}

// tunnelServe takes the connection of a test on l, from remote and beginning
// with salt, and does the asked node's part on it. It returns what was sent.
func tunnelServe(ctx context.Context, l *net.TCPListener, remote netip.Addr, salt uint64, down bool, dur time.Duration, limit uint64) (sent uint64) {
	defer context.AfterFunc(ctx, func() { l.Close() })()
	l.SetDeadline(time.Now().Add(tunnelAccept))
	for {
		c, err := l.AcceptTCP()
		if err != nil {
			return 0
		}
		// (Another peer, whom the rules let open any port, waits for nothing.)
		if a, _ := netip.AddrFromSlice(c.RemoteAddr().(*net.TCPAddr).IP); a.Unmap() != remote {
			c.Close()
			continue
		}
		c.SetDeadline(time.Now().Add(time.Second))
		var hello [8]byte
		if _, err := io.ReadFull(c, hello[:]); err != nil || binary.BigEndian.Uint64(hello[:]) != salt {
			c.Close()
			continue
		}
		l.Close() // one connection
		defer c.Close()
		defer context.AfterFunc(ctx, func() { tunnelCut(c) })()
		c.SetDeadline(time.Now().Add(dur + tunnelMore))
		if down {
			sent = tunnelSend(c, dur, limit)
		} else {
			rate, _ := tunnelReceive(c, dur)
			c.Write(binary.BigEndian.AppendUint64(nil, uint64(rate)))
			c.CloseWrite()
		}
		// The port is shut after this, for what is still under way too: not
		// before the asker has it all and says so (ctx), or hangs up. That it
		// has sent all says nothing of what it was sent.
		c.SetReadDeadline(time.Now().Add(tunnelMore))
		if _, err := io.Copy(io.Discard, c); err == nil && !down {
			select {
			case <-ctx.Done():
			case <-time.After(tunnelMore):
			}
		}
		return sent
	}
}

// tunnelCut ends a connection so that the other end doesn't take it for done.
func tunnelCut(c *net.TCPConn) {
	c.SetLinger(0)
	c.Close()
}

// Run implements relaynet.Through.
func (t tunnelTests) Run(ctx context.Context, peer relaynet.Key, to netip.AddrPort, down bool, dur time.Duration, limit uint64, port uint16, salt uint64) (bps float64, sent uint64, err error) {
	remote, mine, err := t.addrs(peer)
	if err != nil {
		return 0, 0, err
	}
	defer t.pin(peer, to, tunnelAccept+dur+tunnelMore)()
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
	return tunnelAsk(ctx, conn.(*net.TCPConn), salt, down, dur, limit)
}

// tunnelAsk is the asker's part of a test on its connection, which it closes.
func tunnelAsk(ctx context.Context, c *net.TCPConn, salt uint64, down bool, dur time.Duration, limit uint64) (bps float64, sent uint64, err error) {
	// (What a slow route has not taken by then is of no use to anybody.)
	defer tunnelCut(c)
	defer context.AfterFunc(ctx, func() { tunnelCut(c) })()
	c.SetDeadline(time.Now().Add(dur + tunnelMore))
	if _, err := c.Write(binary.BigEndian.AppendUint64(nil, salt)); err != nil {
		return 0, 0, errTunnelTest
	}
	if down {
		bps, sent = tunnelReceive(c, dur)
	} else {
		sent = tunnelSend(c, dur, limit)
		var rate [8]byte
		if _, err := io.ReadFull(c, rate[:]); err == nil {
			bps = float64(binary.BigEndian.Uint64(rate[:]))
		}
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
	end := time.Now().Add(dur)
	c.SetWriteDeadline(end) // on a slow route one write takes longer than that
	for time.Now().Before(end) && sent < limit {
		n, err := c.Write(b[:min(uint64(len(b)), limit-sent)])
		sent += uint64(n)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		} else if err != nil {
			return sent
		}
	}
	c.CloseWrite()
	return sent
}

// tunnelReceive takes what comes until the other end is done, or for dur and
// what tunnelDrain is over it: on a slow route much is still under way then. It
// returns the rate in bits a second, without the first part, in which TCP finds
// its pace (relaynet.TestRate). There is none if it was cut short.
func tunnelReceive(c *net.TCPConn, dur time.Duration) (bps float64, got uint64) {
	b := make([]byte, tunnelChunk)
	var begun, noted, last time.Time
	var marks []relaynet.TestMark
	for {
		n, err := c.Read(b)
		now := time.Now()
		if n > 0 {
			if begun.IsZero() {
				begun = now
				c.SetReadDeadline(begun.Add(dur + tunnelDrain))
			}
			got, last = got+uint64(n), now
			if now.Sub(noted) >= 10*time.Millisecond {
				noted = now
				marks = append(marks, relaynet.TestMark{At: now.Sub(begun), Bytes: got})
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && (!errors.Is(err, os.ErrDeadlineExceeded) || last.Sub(begun) < dur*4/5) {
				return 0, got
			}
			return relaynet.TestRate(marks), got
		}
	}
}

var _ relaynet.Through = tunnelTests{}
