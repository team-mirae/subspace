// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package hostctl

import (
	"errors"
	"net"
	"syscall"
	"unsafe"
)

// From <sys/un.h> and <sys/ucred.h>; the stdlib syscall package exports
// neither these nor getpeereid.
const (
	solLocal      = 0 // SOL_LOCAL
	localPeerCred = 1 // LOCAL_PEERCRED
	xucredVersion = 0 // XUCRED_VERSION
)

// xucred is struct xucred: cr_version, cr_uid, cr_ngroups, cr_groups[16].
type xucred struct {
	Version uint32
	UID     uint32
	NGroups int16
	_       int16
	Groups  [16]uint32
}

// peerUID returns the effective uid of the process at the other end of a
// Unix socket connection (LOCAL_PEERCRED: the credentials at connect time).
func peerUID(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, errors.New("not a unix socket")
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return -1, err
	}
	var x xucred
	var serr error
	if err := rc.Control(func(fd uintptr) {
		n := uint32(unsafe.Sizeof(x))
		_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solLocal, localPeerCred,
			uintptr(unsafe.Pointer(&x)), uintptr(unsafe.Pointer(&n)), 0)
		switch {
		case e != 0:
			serr = e
		case n != uint32(unsafe.Sizeof(x)) || x.Version != xucredVersion:
			serr = errors.New("unexpected xucred from LOCAL_PEERCRED")
		}
	}); err != nil {
		return -1, err
	}
	if serr != nil {
		return -1, serr
	}
	return int(x.UID), nil
}
