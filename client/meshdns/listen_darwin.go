// SPDX-License-Identifier: BSD-2-Clause

package meshdns

import (
	"context"
	"net"
	"net/netip"
	"syscall"
)

// listenUDP opens the stub's UDP socket on addr.
//
// macOS lets any user bind a port on the wildcard address, the ports below
// 1024 too, and a socket bound without options is then refused the same
// port on 127.0.0.1: whoever held 0.0.0.0:53530 while the daemon was not
// running (across an update, a crash, down and up) kept the stub from ever
// listening, and the mesh from having names. With SO_REUSEADDR the bind
// looks only for a socket on this very address, so the stub listens beside
// the wildcard's holder, and the datagrams for 127.0.0.1 are the stub's
// (the more specific address). Another socket on the stub's own address is
// refused as before: that would take SO_REUSEPORT on both, which the stub
// never sets. (TCP listeners have SO_REUSEADDR from the net package.)
func listenUDP(addr netip.AddrPort) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	c, err := lc.ListenPacket(context.Background(), "udp", addr.String())
	if err != nil {
		return nil, err
	}
	return c.(*net.UDPConn), nil
}
