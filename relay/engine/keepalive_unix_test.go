// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin || linux

package engine

import (
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// keepAliveOf reads a TCP connection's keep-alive settings back from the
// system.
func keepAliveOf(t testing.TB, c net.Conn) net.KeepAliveConfig {
	t.Helper()
	tc, ok := c.(*net.TCPConn)
	if !ok {
		t.Fatalf("%T is not a TCP connection", c)
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	idle, intvl, cnt := 4, 5, 6 // Linux: TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT
	if runtime.GOOS == "darwin" {
		idle, intvl, cnt = 0x10, 0x101, 0x102 // TCP_KEEPALIVE, TCP_KEEPINTVL, TCP_KEEPCNT
	}
	var out net.KeepAliveConfig
	get := func(fd uintptr, level, opt int) int {
		v, err := syscall.GetsockoptInt(int(fd), level, opt)
		if err != nil {
			t.Fatalf("getsockopt %d/%d: %v", level, opt, err)
		}
		return v
	}
	if err := raw.Control(func(fd uintptr) {
		out.Enable = get(fd, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE) != 0
		out.Idle = time.Duration(get(fd, syscall.IPPROTO_TCP, idle)) * time.Second
		out.Interval = time.Duration(get(fd, syscall.IPPROTO_TCP, intvl)) * time.Second
		out.Count = get(fd, syscall.IPPROTO_TCP, cnt)
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// Connections the relay accepts probe an idle peer every 45 s (4 probes),
// not every 15 s as Go does by default: every idle node holds one per
// relay (W4).
func TestAcceptedConnectionKeepAlive(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fl := &flaky{Listener: ln}
	go h.r.ServeTLS(fl)
	h.tlsAddr = ln.Addr().String()
	h.register(h.node("node-a"))
	fl.mu.Lock()
	c := fl.conns[0]
	fl.mu.Unlock()
	if got := keepAliveOf(t, c); got != relayproto.TCPKeepAlive {
		t.Fatalf("keep-alive of an accepted connection: %+v, want %+v", got, relayproto.TCPKeepAlive)
	}
	if ka := relayproto.TCPKeepAlive; !ka.Enable || ka.Idle != 45*time.Second || ka.Interval != 45*time.Second || ka.Count != 4 {
		t.Fatalf("relayproto.TCPKeepAlive is %+v", ka)
	}
}
