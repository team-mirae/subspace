// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux && !darwin

package daemon

func wiredInterface(string) bool { return false }
