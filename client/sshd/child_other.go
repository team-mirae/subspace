// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux

package sshd

import "syscall"

// childAttr has nothing to set: only Linux has a signal for the end of the
// parent. launchd ends what is left of a daemon's process group itself.
func childAttr() *syscall.SysProcAttr { return nil }
