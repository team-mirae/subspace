// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux && !darwin

package datapath

import "net/netip"

// RemoveLeftovers has nothing to do here: the userspace datapath's utun
// device goes with its process, and there are no backstop routes.
func RemoveLeftovers([]netip.Prefix) ([]string, error) { return nil, nil }
