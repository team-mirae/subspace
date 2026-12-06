// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux && !darwin

package datapath

// RemoveLeftovers has nothing to do here: the userspace datapath's utun
// device goes with its process, and there are no backstop routes.
func RemoveLeftovers(bool) ([]string, error) { return nil, nil }
