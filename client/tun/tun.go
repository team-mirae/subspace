// SPDX-License-Identifier: BSD-2-Clause

// Package tun opens the OS packet interface for the userspace datapath
// (docs/spec.md §1a): utun on macOS (a PF_SYSTEM control socket, needs root,
// no Network Extension entitlement) and /dev/net/tun on Linux (the fallback
// when kernel WireGuard is unavailable). Read and Write move one raw IP
// packet each, with no protocol-information header.
package tun

import "errors"

// Device is an open TUN interface. Read is for one goroutine at a time;
// Write may be called from several. Neither keeps p after it returns.
type Device interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Close() error
	Name() string
}

// ErrNotSupported is returned on platforms without a TUN implementation.
var ErrNotSupported = errors.New("tun: not supported on this platform")
