// SPDX-License-Identifier: BSD-2-Clause

//go:build linux

package netlink

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
)

const (
	solNetlink       = 270 // SOL_NETLINK
	netlinkCapAck    = 10  // NETLINK_CAP_ACK
	netlinkExtAck    = 11  // NETLINK_EXT_ACK
	soSndbufForce    = 32  // SO_SNDBUFFORCE
	recvTimeout      = 10 * time.Second
	recvBufSize      = 1 << 16
	protoRoute       = syscall.NETLINK_ROUTE
	protoGeneric     = syscall.NETLINK_GENERIC
	protoNetfilter   = syscall.NETLINK_NETFILTER
	defaultSndbuf    = 1 << 20
	dumpRetries      = 5
	maxMessageLength = 1 << 30
)

// conn is one netlink socket. It is not safe for concurrent use; Client
// serialises access.
type conn struct {
	fd     int
	pid    uint32
	seq    uint32
	buf    []byte
	sndbuf int
}

func openConn(proto int) (*conn, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	c := &conn{fd: fd, seq: uint32(time.Now().UnixNano()), buf: make([]byte, recvBufSize)}
	// Best effort: shorter error replies and kernel error strings.
	_ = syscall.SetsockoptInt(fd, solNetlink, netlinkCapAck, 1)
	_ = syscall.SetsockoptInt(fd, solNetlink, netlinkExtAck, 1)
	tv := syscall.NsecToTimeval(int64(recvTimeout))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return nil, os.NewSyscallError("setsockopt", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return nil, os.NewSyscallError("bind", err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		syscall.Close(fd)
		return nil, os.NewSyscallError("getsockname", err)
	}
	c.pid = sa.(*syscall.SockaddrNetlink).Pid
	return c, nil
}

func (c *conn) close() error { return syscall.Close(c.fd) }

// openRulesetEvents opens a socket that receives what the kernel announces
// to the group NFNLGRP_NFTABLES (linux/netfilter/nfnetlink.h).
func openRulesetEvents() (io.ReadCloser, error) {
	return openEvents(protoNetfilter, 7, "nf_tables events")
}

// openLinkEvents is the same for the group RTNLGRP_LINK (linux/rtnetlink.h).
func openLinkEvents() (io.ReadCloser, error) {
	return openEvents(protoRoute, 1, "interface events")
}

// openEvents opens a socket that receives what the kernel announces to one
// of a protocol's groups. It is not blocking, so the runtime's poller waits
// for it and Close ends a Read.
func openEvents(proto, group int, name string) (io.ReadCloser, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, proto)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: 1 << (group - 1)}); err != nil {
		syscall.Close(fd)
		return nil, os.NewSyscallError("bind", err)
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (c *conn) nextSeq() uint32 {
	c.seq++
	if c.seq == 0 {
		c.seq++
	}
	return c.seq
}

// ensureSndbuf raises the socket send buffer so a large batch fits in one
// datagram (the kernel refuses messages bigger than sndbuf).
func (c *conn) ensureSndbuf(n int) {
	want := max(2*n, defaultSndbuf)
	if want <= c.sndbuf {
		return
	}
	if syscall.SetsockoptInt(c.fd, syscall.SOL_SOCKET, soSndbufForce, want) != nil {
		_ = syscall.SetsockoptInt(c.fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, want)
	}
	c.sndbuf = want
}

func (c *conn) send(b []byte) error {
	c.ensureSndbuf(len(b))
	for {
		err := syscall.Sendto(c.fd, b, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return os.NewSyscallError("sendto", err)
		}
		return nil
	}
}

// recv reads one datagram from the kernel and returns its messages.
// Datagrams from other senders are dropped.
func (c *conn) recv() ([]message, error) {
	for {
		n, _, rflags, from, err := syscall.Recvmsg(c.fd, c.buf, nil, 0)
		if err == syscall.EINTR {
			continue
		}
		if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
			return nil, errors.New("netlink: timed out waiting for the kernel")
		}
		if err != nil {
			return nil, os.NewSyscallError("recvmsg", err)
		}
		if rflags&syscall.MSG_TRUNC != 0 {
			return nil, errors.New("netlink: reply truncated")
		}
		if sa, ok := from.(*syscall.SockaddrNetlink); !ok || sa.Pid != 0 {
			continue
		}
		// Copy: the buffer is reused by the next read.
		return parseMessages(append([]byte(nil), c.buf[:n]...))
	}
}

// do sends one request with NLM_F_ACK and returns the data messages that
// precede the ACK.
func (c *conn) do(r request) ([]message, error) {
	seq := c.nextSeq()
	r.flags |= flagRequest | flagAck
	b := r.marshal(seq, 0)
	err := c.send(b)
	clear(b) // may hold key material
	if err != nil {
		return nil, err
	}
	var out []message
	for {
		ms, err := c.recv()
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if m.seq != seq {
				continue
			}
			switch m.typ {
			case nlmError:
				errno, msg, err := parseError(m)
				if err != nil {
					return nil, err
				}
				if errno != 0 {
					return nil, &Error{Op: r.op, Errno: errno, Msg: msg}
				}
				return out, nil
			case nlmNoop, nlmDone:
			default:
				out = append(out, m)
			}
		}
	}
}

// dump runs a multipart dump request and returns every data message,
// retrying when the kernel reports an interrupted dump.
func (c *conn) dump(r request) ([]message, error) {
	for range dumpRetries {
		out, intr, err := c.dumpOnce(r)
		if err != nil {
			return nil, err
		}
		if !intr {
			return out, nil
		}
	}
	return nil, fmt.Errorf("%s: %w", r.op, ErrDumpInterrupted)
}

func (c *conn) dumpOnce(r request) (out []message, intr bool, err error) {
	seq := c.nextSeq()
	r.flags |= flagRequest | flagDump
	if err := c.send(r.marshal(seq, 0)); err != nil {
		return nil, false, err
	}
	for {
		ms, err := c.recv()
		if err != nil {
			return nil, false, err
		}
		for _, m := range ms {
			if m.seq != seq {
				continue
			}
			if m.flags&flagDumpIntr != 0 {
				intr = true
			}
			switch m.typ {
			case nlmError:
				errno, msg, err := parseError(m)
				if err != nil {
					return nil, false, err
				}
				if errno != 0 {
					return nil, false, &Error{Op: r.op, Errno: errno, Msg: msg}
				}
				return out, intr, nil
			case nlmDone:
				if errno := doneError(m); errno != 0 {
					return nil, false, &Error{Op: r.op, Errno: errno}
				}
				return out, intr, nil
			case nlmNoop:
			default:
				out = append(out, m)
			}
		}
	}
}

// batch sends an nfnetlink batch: begin, the messages (each with
// NLM_F_ACK), end, all in one datagram, so the kernel applies them in one
// transaction. It waits for every ACK and returns the first error.
func (c *conn) batch(begin, end request, rs []request) error {
	var b []byte
	b = append(b, begin.marshal(c.nextSeq(), 0)...)
	beginSeq := c.seq
	pending := make(map[uint32]int, len(rs))
	for i := range rs {
		r := rs[i]
		r.flags |= flagRequest | flagAck
		seq := c.nextSeq()
		pending[seq] = i
		b = append(b, r.marshal(seq, 0)...)
	}
	b = append(b, end.marshal(c.nextSeq(), 0)...)
	if len(b) > maxMessageLength {
		return errors.New("netlink: batch too large")
	}
	if err := c.send(b); err != nil {
		return err
	}
	var first *Error
	firstIdx := len(rs)
	for len(pending) > 0 {
		ms, err := c.recv()
		if err != nil {
			if first != nil {
				return first
			}
			return err
		}
		for _, m := range ms {
			if m.typ != nlmError {
				continue
			}
			errno, msg, err := parseError(m)
			if err != nil {
				return err
			}
			if m.seq == beginSeq {
				// The batch as a whole was refused.
				if errno == 0 {
					continue
				}
				return &Error{Op: begin.op, Errno: errno, Msg: msg}
			}
			i, ok := pending[m.seq]
			if !ok {
				continue
			}
			delete(pending, m.seq)
			if errno != 0 && i < firstIdx {
				first = &Error{Op: rs[i].op, Errno: errno, Msg: msg}
				firstIdx = i
			}
		}
	}
	if first != nil {
		return first
	}
	return nil
}
