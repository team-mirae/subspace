// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net"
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
	bps, got := tunnelReceive(b)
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
	_, got := tunnelReceive(b)
	if n := <-sent; n != limit || got != limit {
		t.Fatalf("sent %d, got %d of %d", n, got, limit)
	}
}

// A test that breaks off has no speed.
func TestTunnelReceiveCutShort(t *testing.T) {
	a, b := tcpPair(t)
	a.Write(make([]byte, 100000))
	b.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if bps, _ := tunnelReceive(b); bps != 0 {
		t.Fatalf("%g bit/s", bps)
	}
}
