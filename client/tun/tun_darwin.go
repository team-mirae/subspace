// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"unsafe"
)

// Darwin constants for utun control sockets (sys/kern_control.h,
// net/if_utun.h).
const (
	afSystem        = 32
	sysprotoControl = 2
	afSysControl    = 2
	ctliocginfo     = 0xc0644e03 // _IOWR('N', 3, struct ctl_info)
	utunOptIfname   = 2
	utunControlName = "com.apple.net.utun_control"

	// utun frames each packet with a 4-byte address family (network order).
	utunHeader = 4
)

type ctlInfo struct {
	id   uint32
	name [96]byte
}

type sockaddrCtl struct {
	len      uint8
	family   uint8
	sysaddr  uint16
	id       uint32
	unit     uint32
	reserved [5]uint32
}

type darwinTUN struct {
	f    *os.File
	name string

	// One kept buffer per direction holds the frame (header and packet).
	// Read and Write used to allocate one per packet: 64 KB for every
	// outbound packet, since the device reads into a 65535-byte buffer
	// (findings P6). rbuf belongs to the one reader; wmu guards wbuf, since
	// the device writes from more than one goroutine.
	rbuf []byte
	wmu  sync.Mutex
	wbuf []byte

	// ReadWaiting's: try reads the descriptor once into rbuf[:max], and leaves
	// what came of it in n.
	rc     syscall.RawConn
	try    func(fd uintptr) bool
	max, n int
}

// controlSocket returns a PF_SYSTEM control socket that is closed in any
// program the process starts. macOS has no SOCK_CLOEXEC, so the flag is set
// under the fork lock, as package net does: without it every child (ssh,
// sshd, route, networksetup) inherited the tunnel's descriptor.
func controlSocket() (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := syscall.Socket(afSystem, syscall.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return -1, err
	}
	syscall.CloseOnExec(fd)
	return fd, nil
}

// Open creates a utun interface. name may be "" (next free) or "utunN".
func Open(name string) (Device, error) {
	unit := uint32(0)
	if name != "" {
		var n uint32
		if _, err := fmt.Sscanf(name, "utun%d", &n); err != nil {
			return nil, fmt.Errorf("tun: macOS interface names must be utunN, got %q", name)
		}
		unit = n + 1
	}
	fd, err := controlSocket()
	if err != nil {
		return nil, fmt.Errorf("tun: utun socket (needs root): %w", err)
	}
	var info ctlInfo
	copy(info.name[:], utunControlName)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ctliocginfo, uintptr(unsafe.Pointer(&info))); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("tun: CTLIOCGINFO: %w", e)
	}
	sa := sockaddrCtl{len: uint8(unsafe.Sizeof(sockaddrCtl{})), family: afSystem, sysaddr: afSysControl, id: info.id, unit: unit}
	if _, _, e := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa)); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("tun: connect utun control (needs root): %w", e)
	}
	var buf [32]byte
	l := uint32(len(buf))
	if _, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), sysprotoControl, utunOptIfname,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&l)), 0); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("tun: UTUN_OPT_IFNAME: %w", e)
	}
	n := 0
	for n < int(l) && buf[n] != 0 {
		n++
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return newDarwinTUN(os.NewFile(uintptr(fd), "utun"), string(buf[:n])), nil
}

func newDarwinTUN(f *os.File, name string) *darwinTUN {
	t := &darwinTUN{f: f, name: name}
	t.rc, _ = f.SyscallConn()
	t.try = func(fd uintptr) bool {
		var err error
		if t.n, err = syscall.Read(int(fd), t.rbuf[:t.max]); err != nil {
			t.n = 0
		}
		return true // whatever came of it: this is not to wait
	}
	return t
}

// ReadWaiting is Read if a packet is waiting (wgdev.WaitingTUN). An error is
// left for the next Read to find.
func (t *darwinTUN) ReadWaiting(p []byte) (int, bool) {
	if t.rc == nil {
		return 0, false
	}
	t.max = len(p) + utunHeader
	if len(t.rbuf) < t.max {
		t.rbuf = make([]byte, t.max)
	}
	t.n = 0
	if err := t.rc.Read(t.try); err != nil || t.n < utunHeader {
		return 0, false
	}
	return copy(p, t.rbuf[utunHeader:t.n]), true
}

// Read reads one packet into p. It is for one reader at a time.
func (t *darwinTUN) Read(p []byte) (int, error) {
	if len(t.rbuf) < len(p)+utunHeader {
		t.rbuf = make([]byte, len(p)+utunHeader)
	}
	n, err := t.f.Read(t.rbuf[:len(p)+utunHeader])
	if err != nil {
		return 0, err
	}
	if n < utunHeader {
		return 0, errors.New("tun: short utun read")
	}
	return copy(p, t.rbuf[utunHeader:n]), nil
}

// Write writes one packet. It may be called from several goroutines.
func (t *darwinTUN) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	af := uint32(syscall.AF_INET)
	if p[0]>>4 == 6 {
		af = syscall.AF_INET6
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if len(t.wbuf) < len(p)+utunHeader {
		t.wbuf = make([]byte, len(p)+utunHeader)
	}
	binary.BigEndian.PutUint32(t.wbuf, af)
	copy(t.wbuf[utunHeader:], p)
	n, err := t.f.Write(t.wbuf[:len(p)+utunHeader])
	return max(n-utunHeader, 0), err
}

func (t *darwinTUN) Close() error { return t.f.Close() }
func (t *darwinTUN) Name() string { return t.name }
