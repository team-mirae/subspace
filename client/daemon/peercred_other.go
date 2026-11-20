// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux && !darwin

package daemon

import (
	"errors"
	"net"
)

// peerUID is unsupported here, so every caller is treated as unprivileged.
func peerUID(net.Conn) (int, error) { return -1, errors.New("peer credentials unsupported") }
