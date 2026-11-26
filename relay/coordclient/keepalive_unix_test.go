// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin || linux

package coordclient

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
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

// The relay's connection to the coordinator probes every 45 s, not every
// 15 s (W4); also after Reconnect.
func TestCoordinatorConnectionKeepAlive(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(api.RelaySyncResponse{Enabled: true})
	}))
	srv.TLS = &tls.Config{}
	srv.StartTLS()
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	c, err := New(srv.URL, caFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, when := range []string{"first connection", "after Reconnect"} {
		var got net.Conn
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { got = i.Conn }})
		if _, err := c.RelaySync(ctx, api.RelaySyncRequest{}); err != nil {
			t.Fatal(err)
		}
		tc, ok := got.(*tls.Conn)
		if !ok {
			t.Fatalf("%s: connection is a %T", when, got)
		}
		if ka := keepAliveOf(t, tc.NetConn()); ka != relayproto.TCPKeepAlive {
			t.Fatalf("%s: keep-alive %+v, want %+v", when, ka, relayproto.TCPKeepAlive)
		}
		c.Reconnect()
	}
}
