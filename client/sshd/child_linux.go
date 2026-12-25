// SPDX-License-Identifier: BSD-2-Clause

package sshd

import "syscall"

// childAttr makes an sshd that is the daemon's child end with it, however the
// daemon ends: the kernel sends the child SIGTERM when the thread that started
// it is gone (startLocked keeps that thread). sshd then stops listening. Its
// open sessions stay: they are processes of their own, and the kernel clears
// the setting in what a process forks.
func childAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM} }
