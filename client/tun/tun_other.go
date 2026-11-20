// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux && !darwin

package tun

// Open is not supported on this platform.
func Open(string) (Device, error) { return nil, ErrNotSupported }
