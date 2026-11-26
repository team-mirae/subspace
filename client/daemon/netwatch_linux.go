// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"errors"
	"os"
	"syscall"
)

// netEvents delivers a value when the kernel announced something that may
// mean another network, until done is closed. Linux says so on a netlink
// socket that joined the groups for links, addresses and IPv4 routes, which
// any process may. (Not IPv6 routes: router advertisements renew those all
// the time, and an IPv6 default route that changes with no address changing
// is found by the caller's timer.) The channel is closed if the socket
// fails, and nil if there is none to be had: the caller then looks on a
// timer alone.
func netEvents(done <-chan struct{}) <-chan struct{} {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil
	}
	// The groups' bits (linux/rtnetlink.h: RTMGRP_LINK, RTMGRP_IPV4_IFADDR,
	// RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR), which package syscall lacks.
	const groups = 0x1 | 0x10 | 0x40 | 0x100
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groups}); err != nil {
		syscall.Close(fd)
		return nil
	}
	// (Non-blocking, so the runtime's poller waits for it and closing the
	// file ends the read below.)
	f := os.NewFile(uintptr(fd), "rtnetlink")
	out := make(chan struct{}, 1)
	go func() {
		<-done
		f.Close()
	}()
	go func() {
		defer close(out)
		buf := make([]byte, 8192)
		for {
			// Whatever arrives was asked for: no need to read what it says.
			if _, err := f.Read(buf); err != nil {
				// The kernel had more to say than the socket's buffer took:
				// something changed, which is all there is to know.
				if !errors.Is(err, syscall.ENOBUFS) {
					return
				}
			}
			poke(out)
		}
	}()
	return out
}
