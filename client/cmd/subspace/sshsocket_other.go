// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux && !darwin

package main

// sshSocketListener: no socket activation of sshd is known here.
func sshSocketListener() string { return "" }
