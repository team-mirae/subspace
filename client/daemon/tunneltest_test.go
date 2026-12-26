// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// tcpPair are the two ends of a connection on loopback.
func tcpPair(t *testing.T) (a, b *net.TCPConn) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	d, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); d.Close() })
	return c.(*net.TCPConn), d.(*net.TCPConn)
}

func TestTunnelSendAndReceive(t *testing.T) {
	a, b := tcpPair(t)
	sent := make(chan uint64, 1)
	go func() { sent <- tunnelSend(a, 300*time.Millisecond, 1<<40) }()
	bps, got := tunnelReceive(b, 300*time.Millisecond)
	if n := <-sent; n != got || got == 0 || bps < 1e6 {
		t.Fatalf("sent %d, got %d at %g bit/s", n, got, bps)
	}
}

// No more is sent than may be, whatever the time.
func TestTunnelSendKeepsItsLimit(t *testing.T) {
	a, b := tcpPair(t)
	const limit = tunnelChunk + 1000
	sent := make(chan uint64, 1)
	go func() { sent <- tunnelSend(a, 5*time.Second, limit) }()
	_, got := tunnelReceive(b, 5*time.Second)
	if n := <-sent; n != limit || got != limit {
		t.Fatalf("sent %d, got %d of %d", n, got, limit)
	}
}

// A test that breaks off has no speed.
func TestTunnelReceiveCutShort(t *testing.T) {
	a, b := tcpPair(t)
	a.Write(make([]byte, 100000))
	if bps, _ := tunnelReceive(b, 300*time.Millisecond); bps != 0 {
		t.Fatalf("%g bit/s", bps)
	}
}

// tunnelProxy stands for a route between the two ends of a test: it carries so
// many bytes a second each way (0: all it can), and nothing once shut, as when
// the pinhole is closed.
type tunnelProxy struct {
	rate int
	shut atomic.Bool
}

func (p *tunnelProxy) carry(dst, src net.Conn) {
	b := make([]byte, 4096)
	for {
		n, err := src.Read(b)
		if p.rate > 0 {
			time.Sleep(time.Duration(n) * time.Second / time.Duration(p.rate))
		}
		if p.shut.Load() {
			return
		}
		if n > 0 {
			dst.Write(b[:n])
		}
		if err == io.EOF {
			dst.(*net.TCPConn).CloseWrite()
			return
		} else if err != nil {
			dst.(*net.TCPConn).SetLinger(0)
			dst.Close()
			return
		}
	}
}

// tunnelRun does both parts of a test over p.
func tunnelRun(t *testing.T, ctx context.Context, p *tunnelProxy, down bool, dur time.Duration, before func(at string)) (bps float64, sent, served uint64, err error) {
	t.Helper()
	listen := func() *net.TCPListener {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	l, front := listen(), listen()
	const salt = 77
	done := make(chan uint64, 1)
	ctx, over := context.WithCancel(ctx)
	defer over()
	go func() {
		n := tunnelServe(ctx, l, netip.MustParseAddr("127.0.0.1"), salt, down, dur, 1<<40)
		p.shut.Store(true)
		done <- n
	}()
	if before != nil {
		before(l.Addr().String())
	}
	go func() {
		in, err := front.AcceptTCP()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp4", l.Addr().String())
		if err != nil {
			return
		}
		t.Cleanup(func() { in.Close(); out.Close() })
		for _, c := range []*net.TCPConn{in, out.(*net.TCPConn)} {
			// (Room for several of loopback's segments, or TCP waits for its
			// timers; not much more, for this is what is under way.)
			c.SetReadBuffer(256 << 10)
			c.SetWriteBuffer(256 << 10)
		}
		go p.carry(in, out)
		p.carry(out, in)
	}()
	c, err := net.Dial("tcp4", front.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	bps, sent, err = tunnelAsk(context.Background(), c.(*net.TCPConn), salt, down, dur, 1<<40)
	over() // (what the asker's stop does)
	select {
	case served = <-done:
	case <-time.After(dur + tunnelAccept + 2*tunnelMore):
		t.Fatal("the asked node's part goes on")
	}
	return bps, sent, served, err
}

// The port shuts when the asked node is done, so it may not be before the asker
// has all of it.
func TestTunnelTestEndsWithAll(t *testing.T) {
	for i := range 6 {
		down := i%2 == 1
		bps, _, served, err := tunnelRun(t, context.Background(), &tunnelProxy{rate: 20e6}, down, 300*time.Millisecond, nil)
		if err != nil || bps < 1e6 || down != (served > 0) {
			t.Errorf("down %v: %g bit/s, %d sent, %v", down, bps, served, err)
		}
	}
}

// A slow route has a speed too, though much is under way when the time is up.
func TestTunnelTestOfASlowRoute(t *testing.T) {
	for _, down := range []bool{false, true} {
		t.Run(fmt.Sprint("down ", down), func(t *testing.T) {
			t.Parallel()
			const rate = 1e6 / 8
			bps, _, _, err := tunnelRun(t, context.Background(), &tunnelProxy{rate: rate}, down, 2*time.Second, nil)
			if err != nil || bps < rate*8/3 || bps > rate*8*2 {
				t.Errorf("%g bit/s of %g, %v", bps, rate*8, err)
			}
		})
	}
}

// Called off at the asked node, it is no result; others who connect first don't
// spoil it.
func TestTunnelTestIsCutOrDisturbed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	if bps, _, _, err := tunnelRun(t, ctx, &tunnelProxy{}, true, 2*time.Second, nil); err == nil {
		t.Errorf("cut short: %g bit/s", bps)
	}
	bps, _, _, err := tunnelRun(t, context.Background(), &tunnelProxy{}, false, 300*time.Millisecond, func(at string) {
		c, err := net.Dial("tcp4", at)
		if err != nil {
			t.Fatal(err)
		}
		c.Write(make([]byte, 8)) // no salt
		t.Cleanup(func() { c.Close() })
	})
	if err != nil || bps < 1e6 {
		t.Errorf("after a stranger: %g bit/s, %v", bps, err)
	}
}
