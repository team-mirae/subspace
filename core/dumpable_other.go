// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux

package core

// Undumpable does nothing outside Linux: on macOS the daemons run as root,
// which other users can't attach to.
func Undumpable() error { return nil }
