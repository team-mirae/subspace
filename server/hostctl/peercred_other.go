// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux && !darwin

package hostctl

import (
	"errors"
	"net"
)

// peerUID has no implementation here: hyperspace runs on Linux (and on
// macOS for development). Commands over the socket are then audited as an
// unknown caller, never as whoever the client says it is.
func peerUID(net.Conn) (int, error) {
	return -1, errors.New("peer credentials are not available on this platform")
}
