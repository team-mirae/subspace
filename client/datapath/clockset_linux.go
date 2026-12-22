// SPDX-License-Identifier: BSD-2-Clause

package datapath

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

// systemClockChanges returns a channel that delivers a value when the wall
// clock jumps: it was set, or the machine wakes from a sleep, which the clock
// the process's timers run on doesn't count. It is closed when done is, or if
// the kernel's word can't be had any longer; an error says why it can't be
// had at all.
//
// The kernel says so to a timer on that clock that asked to be cancelled
// (timerfd_settime(2), TFD_TIMER_CANCEL_ON_SET). The timer itself is set to
// a time that doesn't matter: should it come, that is one value more.
func systemClockChanges(done <-chan struct{}) (<-chan struct{}, error) {
	const (
		clockRealtime = 0
		flags         = 1 | 2     // TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET
		farOff        = 1<<31 - 1 // 2038: the last second a 32-bit system's call takes
	)
	fd, _, e := syscall.Syscall(syscall.SYS_TIMERFD_CREATE, clockRealtime, syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != 0 {
		return nil, os.NewSyscallError("timerfd_create", e)
	}
	timer := struct{ interval, value syscall.Timespec }{value: syscall.Timespec{Sec: farOff}}
	if _, _, e := syscall.Syscall6(syscall.SYS_TIMERFD_SETTIME, fd, flags, uintptr(unsafe.Pointer(&timer)), 0, 0, 0); e != 0 {
		syscall.Close(int(fd))
		return nil, os.NewSyscallError("timerfd_settime", e)
	}
	// (Not blocking, so the runtime's poller waits for it and closing the
	// file ends the read below.)
	f := os.NewFile(fd, "clock changes")
	out := make(chan struct{}, 1)
	go func() {
		<-done
		f.Close()
	}()
	go func() {
		defer close(out)
		var b [8]byte
		for {
			// ECANCELED: the clock jumped. The timer stays set, and the next
			// jump is told the same way.
			if _, err := f.Read(b[:]); err != nil && !errors.Is(err, syscall.ECANCELED) {
				return
			}
			poke(out)
		}
	}()
	return out, nil
}
