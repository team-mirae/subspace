// SPDX-License-Identifier: BSD-2-Clause

package meshdns

import (
	"context"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"github.com/team-mirae/subspace/core/dns"
)

func sockopt(t *testing.T, c syscall.Conn, opt int) int {
	t.Helper()
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var v int
	var serr error
	if err := rc.Control(func(fd uintptr) { v, serr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, opt) }); err != nil || serr != nil {
		t.Fatal(err, serr)
	}
	return v
}

// bindUDP binds a UDP socket on addr with the given socket options set.
func bindUDP(addr string, opts ...int) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			for _, o := range opts {
				syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, o, 1)
			}
		})
	}}
	return lc.ListenPacket(context.Background(), "udp4", addr)
}

// The stub's UDP socket is bound with SO_REUSEADDR and without
// SO_REUSEPORT: it is then not refused its address
// because someone holds the port on the wildcard address, and nobody else
// is given the stub's own address, whatever options they ask for.
func TestStubAddressIsNotShared(t *testing.T) {
	s := stub(t, fast)
	s.mu.RLock()
	u := s.udp[0]
	s.mu.RUnlock()
	if sockopt(t, u, syscall.SO_REUSEADDR) == 0 {
		t.Error("the stub's UDP socket is bound without SO_REUSEADDR: a holder of the wildcard address keeps it from listening")
	}
	if sockopt(t, u, syscall.SO_REUSEPORT) != 0 {
		t.Error("the stub's UDP socket is bound with SO_REUSEPORT: another socket could share its address")
	}
	addr := s.Addr().String()
	for name, opts := range map[string][]int{
		"no options":                nil,
		"SO_REUSEADDR":              {syscall.SO_REUSEADDR},
		"SO_REUSEPORT":              {syscall.SO_REUSEPORT},
		"SO_REUSEADDR|SO_REUSEPORT": {syscall.SO_REUSEADDR, syscall.SO_REUSEPORT},
	} {
		if c, err := bindUDP(addr, opts...); err == nil {
			c.Close()
			t.Errorf("a second socket (%s) was bound to the stub's address %s", name, addr)
		}
	}
	if got, rc, _ := ask(t, s, "db.core.mesh.test"); rc != dns.RcodeSuccess || got != "10.96.0.7" {
		t.Fatalf("the stub after the attempts: %q %d", got, rc)
	}
}

// With the port held on the wildcard address by a socket bound before it,
// the stub still listens on 127.0.0.1, and the queries sent there are its
// own. The test binds the wildcard address, which the others never do (on
// macOS the firewall may ask about it), so it runs only when asked to:
//
//	SUBSPACE_TEST_WILDCARD_BIND=1 go test -run TestStubListensBesideAWildcardHolder ./client/meshdns/
func TestStubListensBesideAWildcardHolder(t *testing.T) {
	if os.Getenv("SUBSPACE_TEST_WILDCARD_BIND") == "" {
		t.Skip("binds the wildcard address: set SUBSPACE_TEST_WILDCARD_BIND=1 to run")
	}
	var s *Server
	for range 8 { // (the port must be free on TCP as well)
		squat, err := bindUDP("0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		defer squat.Close()
		port := squat.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		if s, err = listen(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port), nil, fast); err == nil {
			break
		}
		t.Logf("port %d: %v", port, err)
	}
	if s == nil {
		t.Fatal("the stub could not listen beside a holder of the wildcard address")
	}
	defer s.Close()
	s.Update(testMapForStub())
	for range 20 {
		if got, rc, _ := ask(t, s, "db.core.mesh.test"); rc != dns.RcodeSuccess || got != "10.96.0.7" {
			t.Fatalf("a query to the stub's address: %q %d", got, rc)
		}
	}
}
