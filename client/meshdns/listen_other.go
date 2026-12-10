// SPDX-License-Identifier: BSD-2-Clause

//go:build !darwin

package meshdns

import (
	"net"
	"net/netip"
)

// listenUDP opens the stub's UDP socket on addr. Without SO_REUSEADDR: on
// Linux two UDP sockets that both set it share an address, and the stub's
// is a privileged port there (see listen_darwin.go for macOS).
func listenUDP(addr netip.AddrPort) (*net.UDPConn, error) {
	return net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
}
