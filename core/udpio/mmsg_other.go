// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux || !(amd64 || arm64)

package udpio

import (
	"net"
	"net/netip"
)

type sysReader struct{}

func newSysReader(*net.UDPConn, int) *sysReader { return nil }

func (*sysReader) read(func([]byte, netip.AddrPort)) error { panic("udpio: no batches here") }

type sysWriter struct{}

func newSysWriter(*net.UDPConn) *sysWriter { return nil }

func (*sysWriter) send([]Datagram) { panic("udpio: no batches here") }
