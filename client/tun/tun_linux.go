// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package tun

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	iffTUN    = 0x0001
	iffNoPI   = 0x1000
	tunSetIFF = 0x400454ca
)

type linuxTUN struct {
	f    *os.File
	name string

	// For ReadWaiting: the one read it does, into p, and what came of it.
	rc  syscall.RawConn
	try func(fd uintptr) bool
	p   []byte
	n   int
}

// Open creates (or attaches to) a TUN interface named name ("" lets the
// kernel pick tunN).
func Open(name string) (Device, error) {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: open /dev/net/tun: %w", err)
	}
	var ifr [40]byte // struct ifreq: name[16], flags short, padding
	copy(ifr[:15], name)
	*(*uint16)(unsafe.Pointer(&ifr[16])) = iffTUN | iffNoPI
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunSetIFF, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("tun: TUNSETIFF: %w", e)
	}
	n := 0
	for n < 16 && ifr[n] != 0 {
		n++
	}
	// Non-blocking so the runtime poller handles reads and Close unblocks them.
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return newLinuxTUN(fd, string(ifr[:n]))
}

// newLinuxTUN makes a Device of fd, which is non-blocking and gives and
// takes a packet at a time.
func newLinuxTUN(fd int, name string) (*linuxTUN, error) {
	t := &linuxTUN{f: os.NewFile(uintptr(fd), "tun"), name: name}
	var err error
	if t.rc, err = t.f.SyscallConn(); err != nil {
		t.f.Close()
		return nil, err
	}
	t.try = func(fd uintptr) bool {
		t.n, _ = syscall.Read(int(fd), t.p)
		return true // whatever came of it: never wait
	}
	return t, nil
}

func (t *linuxTUN) Read(p []byte) (int, error) { return t.f.Read(p) }

// ReadWaiting reads a packet into p if one is waiting, and returns false at
// once if none is, or if it can't be read: the next Read says why. It is
// for the goroutine that reads.
func (t *linuxTUN) ReadWaiting(p []byte) (int, bool) {
	t.p, t.n = p, 0
	err := t.rc.Read(t.try)
	t.p = nil
	if err != nil || t.n <= 0 {
		return 0, false
	}
	return t.n, true
}

func (t *linuxTUN) Write(p []byte) (int, error) { return t.f.Write(p) }
func (t *linuxTUN) Close() error                { return t.f.Close() }
func (t *linuxTUN) Name() string                { return t.name }
