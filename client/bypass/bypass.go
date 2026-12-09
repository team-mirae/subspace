// SPDX-License-Identifier: BSD-2-Clause

// Package bypass keeps the daemon's own traffic off the tunnel while an
// exit node carries everything else: with routes for all addresses into
// the mesh interface, the daemon's WireGuard socket, its connections to the
// coordinator and relays, and the key exchange would otherwise be routed
// into the tunnel they make. While on, each of those sockets is pinned to
// the physical interface that has the default route (IP_BOUND_IF on macOS,
// SO_BINDTODEVICE on Linux); off, they follow the routing table as before.
package bypass

import (
	"errors"
	"sync"
	"syscall"
)

// Iface is the interface the daemon's sockets are pinned to.
type Iface struct {
	Name  string
	Index int
}

var (
	mu      sync.Mutex
	on      bool
	current Iface
	tracked = map[syscall.RawConn]bool{}
)

// Active reports whether sockets are pinned, and to what.
func Active() (Iface, bool) {
	mu.Lock()
	defer mu.Unlock()
	return current, on
}

// Set pins (active) every tracked socket and every socket made through
// Control from now on to ifc, or unpins them. It returns what failed.
func Set(active bool, ifc Iface) error {
	mu.Lock()
	defer mu.Unlock()
	on, current = active, ifc
	var errs []error
	for rc := range tracked {
		if err := apply(rc); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Track keeps a long-lived socket (a UDP listener) pinned while bypass is
// on, from now until Untrack.
func Track(c syscall.Conn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	mu.Lock()
	defer mu.Unlock()
	tracked[rc] = true
	if on {
		return apply(rc)
	}
	return nil
}

// Untrack forgets a socket (it is being closed).
func Untrack(c syscall.Conn) {
	rc, err := c.SyscallConn()
	if err != nil {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	delete(tracked, rc)
}

// Control is a net.Dialer / net.ListenConfig Control function: the socket
// is pinned if bypass is on when it is made.
func Control(_, _ string, rc syscall.RawConn) error {
	mu.Lock()
	defer mu.Unlock()
	if !on {
		return nil
	}
	return apply(rc)
}

// apply pins rc to current, or unpins it (mu held).
func apply(rc syscall.RawConn) error {
	var serr error
	err := rc.Control(func(fd uintptr) {
		if on {
			serr = bind(int(fd), current)
		} else {
			serr = unbind(int(fd))
		}
	})
	if err != nil {
		return err
	}
	return serr
}
