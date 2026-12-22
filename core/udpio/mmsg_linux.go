// SPDX-License-Identifier: BSD-2-Clause

//go:build amd64 || arm64

package udpio

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

const (
	solUDP     = 17
	udpSegment = 103 // since Linux 4.18
	udpGRO     = 104 // since Linux 5.0

	// readMsgs is how many messages one read takes. With UDP_GRO each may
	// hold 64 datagrams, and then has a buffer for that (pages of it that
	// nothing was ever read into cost nothing).
	readMsgs = 16
	groSize  = 65535

	// readBuffer is the receive buffer a socket is given if it has less,
	// or as much of it as the system allows (net.core.rmem_max; root may
	// go beyond). The usual default holds some 90 full datagrams: bursts
	// from a few senders at once overflow it while the reader is idle.
	readBuffer = 1 << 20

	// writeMsgs is how many datagrams are handed to the kernel at a time,
	// and maxSegments and maxTrain how many of them, and how many bytes,
	// may go as one packet to be cut up: a train. (Both are the kernel's
	// limits, the second less the headers.)
	writeMsgs   = 64
	maxSegments = 64
	maxTrain    = 65000

	// A path that took no train (its MTU is smaller than the datagrams, or
	// its device can't sum checksums) is sent single datagrams for
	// trainRetry. At most maxPlain such paths are remembered.
	trainRetry = time.Minute
	maxPlain   = 256
)

// mmsghdr is struct mmsghdr of the two architectures here: struct msghdr,
// and how many bytes the message had.
type mmsghdr struct {
	hdr syscall.Msghdr
	n   uint32
	_   [4]byte
}

const (
	sizeofInet4 = syscall.SizeofSockaddrInet4
	sizeofInet6 = syscall.SizeofSockaddrInet6
	// A control message: a header (length, level, type) of 16 bytes and
	// the value, padded to 8. Reads leave room for more than the one.
	cmsgHeader = 16
	cmsgSpace  = cmsgHeader + 8
	readCtrl   = 2 * cmsgSpace
)

// works reports whether the socket call nr, given no messages at all, is
// there to be used: an old kernel or a sandbox's filter says otherwise.
func works(rc syscall.RawConn, nr uintptr) bool {
	var e syscall.Errno
	err := rc.Control(func(fd uintptr) {
		_, _, e = syscall.Syscall6(nr, fd, 0, 0, syscall.MSG_DONTWAIT, 0, 0)
	})
	return err == nil && e == 0
}

// ---- reading ----

type sysReader struct {
	c    *net.UDPConn
	rc   syscall.RawConn
	size int // the longest datagram given out
	recv func(fd uintptr) bool

	// Set by recv: how many messages came, or why none did.
	n   int
	err syscall.Errno

	msgs  [readMsgs]mmsghdr
	iovs  [readMsgs]syscall.Iovec
	names [readMsgs]syscall.RawSockaddrInet6 // an IPv4 socket's are the shorter kind
	ctrl  [readMsgs][readCtrl]byte
	buf   []byte
	zones zones
}

func newSysReader(c *net.UDPConn, size int) *sysReader {
	rc, err := c.SyscallConn()
	if err != nil || !works(rc, syscall.SYS_RECVMMSG) {
		return nil
	}
	s := &sysReader{c: c, rc: rc, size: size, n: readMsgs}
	each := size
	rc.Control(func(fd uintptr) {
		growBuffer(int(fd), readBuffer)
		if syscall.SetsockoptInt(int(fd), solUDP, udpGRO, 1) == nil {
			each = max(size, groSize)
		}
	})
	s.buf = make([]byte, readMsgs*each)
	for i := range s.msgs {
		b := s.buf[i*each : (i+1)*each]
		s.iovs[i].Base = &b[0]
		s.iovs[i].SetLen(each)
		h := &s.msgs[i].hdr
		h.Name = (*byte)(unsafe.Pointer(&s.names[i]))
		h.Iov, h.Iovlen = &s.iovs[i], 1
		h.Control = &s.ctrl[i][0]
	}
	s.recv = func(fd uintptr) bool {
		for {
			n, _, e := syscall.Syscall6(syscall.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&s.msgs[0])), readMsgs, syscall.MSG_DONTWAIT, 0, 0)
			switch e {
			case syscall.EINTR:
				continue
			case syscall.EAGAIN:
				return false // the runtime's poller waits for the next one
			}
			s.n, s.err = int(n), e
			return true
		}
	}
	return s
}

// growBuffer gives the socket a receive buffer of size bytes, or of what the
// system lets this process have, unless it has more already.
func growBuffer(fd, size int) {
	// (The kernel counts, and reports, double what it is asked for.)
	has, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	if err != nil || has >= 2*size || syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, size) == nil {
		return
	}
	// Without the privilege net.core.rmem_max is the limit, and that can be
	// less than the socket has: from net.core.rmem_default, or from whoever
	// made it. There would be no way back, so another socket tries it first.
	try, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer syscall.Close(try)
	syscall.SetsockoptInt(try, syscall.SOL_SOCKET, syscall.SO_RCVBUF, size)
	if n, err := syscall.GetsockoptInt(try, syscall.SOL_SOCKET, syscall.SO_RCVBUF); err == nil && n > has {
		syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, size)
	}
}

func (s *sysReader) read(each func([]byte, netip.AddrPort)) error {
	for i := range s.n { // the kernel wrote over those it used
		h := &s.msgs[i].hdr
		h.Namelen, h.Controllen, h.Flags = sizeofInet6, readCtrl, 0
	}
	s.n = 0
	if err := s.rc.Read(s.recv); err != nil {
		return err
	}
	if s.err != 0 {
		s.n = 0
		return &net.OpError{Op: "read", Net: "udp", Addr: s.c.LocalAddr(), Err: os.NewSyscallError("recvmmsg", s.err)}
	}
	for i := range s.n {
		m := &s.msgs[i]
		from := s.from(&s.names[i])
		per := len(s.buf) / readMsgs
		b := s.buf[i*per:][:min(int(m.n), per)]
		seg := joined(s.ctrl[i][:min(m.hdr.Controllen, readCtrl)])
		for seg > 0 && len(b) > seg {
			each(b[:min(seg, s.size)], from)
			b = b[seg:]
		}
		each(b[:min(len(b), s.size)], from)
	}
	return nil
}

// joined returns how long the datagrams are that a message holds one after
// the other (the last may be shorter); 0: it is a single datagram.
func joined(ctrl []byte) int {
	ne := binary.NativeEndian
	for len(ctrl) >= cmsgHeader {
		n := ne.Uint64(ctrl)
		if n < cmsgHeader || n > uint64(len(ctrl)) {
			return 0
		}
		if ne.Uint32(ctrl[8:]) == solUDP && ne.Uint32(ctrl[12:]) == udpGRO && n >= cmsgHeader+4 {
			return max(int(int32(ne.Uint32(ctrl[cmsgHeader:]))), 0)
		}
		ctrl = ctrl[min((n+7)&^7, uint64(len(ctrl))):]
	}
	return 0
}

func (s *sysReader) from(sa *syscall.RawSockaddrInet6) netip.AddrPort {
	port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
	if sa.Family == syscall.AF_INET {
		return netip.AddrPortFrom(netip.AddrFrom4((*syscall.RawSockaddrInet4)(unsafe.Pointer(sa)).Addr), port)
	}
	a := netip.AddrFrom16(sa.Addr)
	if sa.Scope_id != 0 {
		a = a.WithZone(s.zones.name(sa.Scope_id))
	}
	return netip.AddrPortFrom(a, port)
}

// zones names the interfaces link-local senders are on, as package net does:
// an interface it can't name goes by its number.
type zones struct {
	names map[uint32]string
	at    time.Time
}

func (z *zones) name(index uint32) string {
	if now := time.Now(); z.names == nil || now.Sub(z.at) > time.Minute {
		z.names, z.at = map[uint32]string{}, now
	}
	n, ok := z.names[index]
	if !ok {
		n = strconv.FormatUint(uint64(index), 10)
		if ifc, err := net.InterfaceByIndex(int(index)); err == nil {
			n = ifc.Name
		}
		z.names[index] = n
	}
	return n
}

// ---- writing ----

type sysWriter struct {
	c      *net.UDPConn
	rc     syscall.RawConn
	v6     bool // the socket is an IPv6 one: IPv4 goes by mapped addresses
	trains bool // the kernel cuts trains up
	write  func(fd uintptr) bool

	// plain holds the addresses whose path took no train, and until when
	// they are sent single datagrams.
	plain map[netip.AddrPort]time.Time

	// What write sends, msgs[at:end], and what came of it: how many
	// messages went, or why the first didn't.
	at, end, n int
	err        syscall.Errno

	// msgs[i] is train[i]. A train's datagrams are linked by next, and
	// their places in iovs are next to each other.
	train [writeMsgs]train
	next  [writeMsgs]int
	msgs  [writeMsgs]mmsghdr
	names [writeMsgs]syscall.RawSockaddrInet6 // an IPv4 socket's are the shorter kind
	ctrl  [writeMsgs][cmsgSpace]byte
	iovs  [writeMsgs]syscall.Iovec
}

// train is the datagrams that go as one message: one, or several to one
// address that are equally long, but for the last, which may be shorter.
type train struct {
	addr        netip.AddrPort
	first, last int // the first and last datagram's index
	count       int
	size, total int  // of the first datagram, and of all
	full        bool // nothing may follow
}

func newSysWriter(c *net.UDPConn) *sysWriter {
	rc, err := c.SyscallConn()
	if err != nil || !works(rc, sysSENDMMSG) {
		return nil
	}
	s := &sysWriter{c: c, rc: rc, plain: map[netip.AddrPort]time.Time{}}
	known := false
	rc.Control(func(fd uintptr) {
		domain, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_DOMAIN)
		known = err == nil && (domain == syscall.AF_INET || domain == syscall.AF_INET6)
		s.v6 = domain == syscall.AF_INET6
		_, err = syscall.GetsockoptInt(int(fd), solUDP, udpSegment)
		s.trains = err == nil
	})
	if !known {
		return nil
	}
	for i := range s.msgs {
		h := &s.msgs[i].hdr
		h.Name, h.Namelen = (*byte)(unsafe.Pointer(&s.names[i])), sizeofInet4
		if s.v6 {
			h.Namelen = sizeofInet6
		}
		ne, b := binary.NativeEndian, s.ctrl[i][:]
		ne.PutUint64(b, cmsgHeader+2)
		ne.PutUint32(b[8:], solUDP)
		ne.PutUint32(b[12:], udpSegment)
	}
	s.write = func(fd uintptr) bool {
		for {
			n, _, e := syscall.Syscall6(sysSENDMMSG, fd, uintptr(unsafe.Pointer(&s.msgs[s.at])), uintptr(s.end-s.at), syscall.MSG_DONTWAIT, 0, 0)
			switch e {
			case syscall.EINTR:
				continue
			case syscall.EAGAIN:
				return false // the runtime's poller waits for room
			}
			s.n, s.err = int(n), e
			return true
		}
	}
	return s
}

func (s *sysWriter) send(ds []Datagram) {
	for len(ds) > 0 {
		n := min(len(ds), writeMsgs)
		s.batch(ds[:n])
		ds = ds[n:]
	}
}

func (s *sysWriter) batch(ds []Datagram) {
	s.at, s.end = 0, s.arrange(ds)
	for s.at < s.end {
		s.n, s.err = 0, 0
		if err := s.rc.Write(s.write); err != nil { // closed
			for ; s.at < s.end; s.at++ {
				for i := s.train[s.at].first; i >= 0; i = s.next[i] {
					ds[i].Err = err
				}
			}
			break
		}
		if s.err == 0 && s.n > 0 {
			s.at += s.n
			continue
		}
		s.refused(ds, &s.train[s.at])
		s.at++
	}
	clear(s.iovs[:len(ds)]) // the datagrams are the caller's again
}

// arrange makes ds the messages msgs[:n] and returns n. A datagram joins
// the last train to its address if it may, so those to one address stay in
// order; the trains go in the order of their first datagrams.
func (s *sysWriter) arrange(ds []Datagram) int {
	n := 0
	for i := range ds {
		d := &ds[i]
		d.Err, s.next[i] = nil, -1
		if t := s.lastTo(d.Addr, n); t != nil && !t.full && len(d.B) <= t.size && len(d.B) > 0 && t.total+len(d.B) <= maxTrain {
			s.next[t.last], t.last = i, i
			t.count++
			t.total += len(d.B)
			t.full = len(d.B) < t.size || t.count == maxSegments
			continue
		}
		if !s.setName(&s.names[n], d.Addr) {
			_, d.Err = s.c.WriteToUDPAddrPort(d.B, d.Addr)
			continue
		}
		s.train[n] = train{addr: d.Addr, first: i, last: i, count: 1, size: len(d.B), total: len(d.B), full: !s.mayJoin(d.Addr)}
		n++
	}
	k := 0
	for t := range n {
		h, tr := &s.msgs[t].hdr, &s.train[t]
		h.Iov, h.Iovlen = &s.iovs[k], uint64(tr.count)
		h.Control, h.Controllen = nil, 0
		if tr.count > 1 {
			binary.NativeEndian.PutUint16(s.ctrl[t][cmsgHeader:], uint16(tr.size))
			h.Control, h.Controllen = &s.ctrl[t][0], cmsgSpace
		}
		for i := tr.first; i >= 0; i = s.next[i] {
			s.iovs[k] = syscall.Iovec{}
			if b := ds[i].B; len(b) > 0 {
				s.iovs[k].Base = &b[0]
				s.iovs[k].SetLen(len(b))
			}
			k++
		}
	}
	return n
}

// lastTo returns the last of the first n trains to addr.
func (s *sysWriter) lastTo(addr netip.AddrPort, n int) *train {
	for i := n - 1; i >= 0; i-- {
		if s.train[i].addr == addr {
			return &s.train[i]
		}
	}
	return nil
}

// mayJoin reports whether addr is sent trains.
func (s *sysWriter) mayJoin(addr netip.AddrPort) bool {
	if !s.trains || len(s.plain) == 0 {
		return s.trains
	}
	until, ok := s.plain[addr]
	if ok && !time.Now().Before(until) {
		delete(s.plain, addr)
		ok = false
	}
	return !ok
}

// setName makes sa the socket address of addr. It reports false for one
// that is left to package net: one it refuses, or one with a zone.
func (s *sysWriter) setName(sa *syscall.RawSockaddrInet6, addr netip.AddrPort) bool {
	a := addr.Addr()
	if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() {
		return false
	}
	port := (*[2]byte)(unsafe.Pointer(&sa.Port)) // at the same place in both
	if s.v6 {
		*sa = syscall.RawSockaddrInet6{Family: syscall.AF_INET6, Addr: a.As16()}
	} else {
		if a = a.Unmap(); !a.Is4() {
			return false
		}
		*(*syscall.RawSockaddrInet4)(unsafe.Pointer(sa)) = syscall.RawSockaddrInet4{Family: syscall.AF_INET, Addr: a.As4()}
	}
	binary.BigEndian.PutUint16(port[:], addr.Port())
	return true
}

// refused is told that the kernel did not take t. If t is several
// datagrams they are tried one at a time, which decides about each; and if
// t was refused for being a train, its address is sent none for a while.
func (s *sysWriter) refused(ds []Datagram, t *train) {
	if t.count == 1 {
		ds[t.first].Err = &net.OpError{Op: "write", Net: "udp", Source: s.c.LocalAddr(), Addr: net.UDPAddrFromAddrPort(t.addr), Err: os.NewSyscallError("sendmmsg", s.err)}
		return
	}
	switch s.err {
	case syscall.EINVAL, syscall.EIO, syscall.EMSGSIZE, syscall.EOPNOTSUPP:
		if len(s.plain) >= maxPlain {
			clear(s.plain)
		}
		s.plain[t.addr] = time.Now().Add(trainRetry)
	}
	for i := t.first; i >= 0; i = s.next[i] {
		_, ds[i].Err = s.c.WriteToUDPAddrPort(ds[i].B, ds[i].Addr)
	}
}
