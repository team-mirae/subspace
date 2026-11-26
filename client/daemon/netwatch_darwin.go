// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"encoding/binary"
	"os"
	"syscall"
)

// netEvents delivers a value when the kernel announced something that may
// mean another network, until done is closed. macOS says so on a routing
// socket, which any process may read. The channel is closed if the socket
// fails, and nil if there is none to be had: the caller then looks on a
// timer alone.
func netEvents(done <-chan struct{}) <-chan struct{} {
	fd, err := syscall.Socket(syscall.AF_ROUTE, syscall.SOCK_RAW, syscall.AF_UNSPEC)
	if err != nil {
		return nil
	}
	syscall.CloseOnExec(fd)
	// Non-blocking, so that the runtime's poller waits for it and closing
	// the file ends the read below.
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil
	}
	f := os.NewFile(uintptr(fd), "route")
	out := make(chan struct{}, 1)
	go func() {
		<-done
		f.Close()
	}()
	go func() {
		defer close(out)
		buf := make([]byte, 4096)
		for {
			n, err := f.Read(buf) // one message per read
			if err != nil {
				return
			}
			if routeMessageMatters(buf[:n]) {
				poke(out)
			}
		}
	}()
	return out
}

// routeMessageMatters reports whether a routing message may mean another
// network: an address came or went, an interface changed, or a route to a
// network did. Routes to single hosts don't count: that is every neighbour
// on the link that comes and goes (ARP, neighbour discovery), all day.
func routeMessageMatters(m []byte) bool {
	// (Every routing message starts with its length, the version and the
	// type; a route's flags follow at offset 8: struct rt_msghdr.)
	if len(m) < 4 {
		return false
	}
	switch m[3] {
	case syscall.RTM_NEWADDR, syscall.RTM_DELADDR, syscall.RTM_IFINFO:
		return true
	case syscall.RTM_ADD, syscall.RTM_DELETE, syscall.RTM_CHANGE:
		return len(m) >= 12 && binary.NativeEndian.Uint32(m[8:])&syscall.RTF_HOST == 0
	}
	return false
}
