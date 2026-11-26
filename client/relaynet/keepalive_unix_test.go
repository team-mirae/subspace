// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin || linux

package relaynet

import (
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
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

// A node's TLS connection to a relay probes every 45 s when idle, not
// every 15 s (W4).
func TestRelayConnectionKeepAlive(t *testing.T) {
	ca := newTestCA(t)
	fr := startTestRelay(t, ca, true)
	m := newTestManager(t, ca)
	var dst Key
	m.Update([]api.Relay{fr.info("r")}, tickets("", time.Now(), time.Now().Add(time.Hour), dst))
	waitFor(t, "registration", registered(m, "r"))
	r := m.get("r")
	r.mu.Lock()
	conn := r.conn
	r.mu.Unlock()
	if ka := keepAliveOf(t, conn.NetConn()); ka != relayproto.TCPKeepAlive {
		t.Fatalf("keep-alive of the relay connection: %+v, want %+v", ka, relayproto.TCPKeepAlive)
	}
}
