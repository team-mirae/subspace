// SPDX-License-Identifier: BSD-2-Clause

// Package netlink configures the Linux kernel datapath for the subspace
// daemon (docs/spec.md §2, §4): WireGuard interfaces over rtnetlink and
// generic netlink, addresses and routes, and the destination-side nftables
// policy table over netfilter netlink. It uses raw netlink sockets only
// and never runs ip(8), wg(8) or nft(8).
//
// Message encoding is platform independent (and unit tested everywhere);
// the socket transport exists only on Linux. On other systems Open and
// Supported report ErrNotSupported.
package netlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

// ErrNotSupported is returned on systems without Linux netlink.
var ErrNotSupported = errors.New("netlink: not supported on this platform")

// ErrDumpInterrupted means the kernel state changed during a multipart
// dump (NLM_F_DUMP_INTR) and every retry was interrupted as well.
var ErrDumpInterrupted = errors.New("netlink: dump interrupted by concurrent change")

// Netlink is host byte order; nfnetlink attribute payloads are mostly
// network byte order and are written with binary.BigEndian explicitly.
var ne = binary.NativeEndian

// Netlink protocol constants (linux/netlink.h).
const (
	nlmsgHdrLen = 16
	nlaHdrLen   = 4

	nlmNoop  = 0x1
	nlmError = 0x2
	nlmDone  = 0x3

	flagRequest  = 0x1
	flagMulti    = 0x2
	flagAck      = 0x4
	flagDumpIntr = 0x10
	flagRoot     = 0x100
	flagMatch    = 0x200
	flagDump     = flagRoot | flagMatch
	flagReplace  = 0x100
	flagExcl     = 0x200
	flagCreate   = 0x400

	// Flags on NLMSG_ERROR replies.
	flagCapped  = 0x100
	flagAckTLVs = 0x200

	nlaFNested     = 0x8000
	nlaFNetByteord = 0x4000
	nlaTypeMask    = ^uint16(nlaFNested | nlaFNetByteord)

	nlmsgerrAttrMsg  = 1
	nlmsgerrAttrOffs = 2
)

func align4(n int) int { return (n + 3) &^ 3 }

// encoder builds a netlink message payload: a fixed family header followed
// by attributes. Nested attributes are opened with nest and closed with end.
type encoder struct{ b []byte }

func (e *encoder) raw(p []byte) { e.b = append(e.b, p...) }

func (e *encoder) attr(t uint16, data []byte) {
	n := nlaHdrLen + len(data)
	e.b = ne.AppendUint16(e.b, uint16(n))
	e.b = ne.AppendUint16(e.b, t)
	e.b = append(e.b, data...)
	for i := n; i < align4(n); i++ {
		e.b = append(e.b, 0)
	}
}

func (e *encoder) u8(t uint16, v uint8)   { e.attr(t, []byte{v}) }
func (e *encoder) u16(t uint16, v uint16) { e.attr(t, ne.AppendUint16(nil, v)) }
func (e *encoder) u32(t uint16, v uint32) { e.attr(t, ne.AppendUint32(nil, v)) }
func (e *encoder) be16(t uint16, v uint16) {
	e.attr(t, binary.BigEndian.AppendUint16(nil, v))
}
func (e *encoder) be32(t uint16, v uint32) {
	e.attr(t, binary.BigEndian.AppendUint32(nil, v))
}

func (e *encoder) be64(t uint16, v uint64) {
	e.attr(t, binary.BigEndian.AppendUint64(nil, v))
}

// str writes a NUL-terminated string attribute.
func (e *encoder) str(t uint16, s string) { e.attr(t, append([]byte(s), 0)) }

// nest opens a nested attribute (NLA_F_NESTED set) and returns its offset.
func (e *encoder) nest(t uint16) int {
	off := len(e.b)
	e.b = ne.AppendUint16(e.b, 0)
	e.b = ne.AppendUint16(e.b, t|nlaFNested)
	return off
}

// end closes the nested attribute opened at off.
func (e *encoder) end(off int) { ne.PutUint16(e.b[off:], uint16(len(e.b)-off)) }

// attribute is one decoded netlink attribute.
type attribute struct {
	typ    uint16 // flags masked off
	nested bool
	data   []byte
}

// parseAttrs decodes a sequence of attributes. Trailing bytes shorter than
// an attribute header are ignored, as the kernel does.
func parseAttrs(b []byte) ([]attribute, error) {
	var out []attribute
	for len(b) >= nlaHdrLen {
		n := int(ne.Uint16(b))
		t := ne.Uint16(b[2:])
		if n < nlaHdrLen || n > len(b) {
			return nil, fmt.Errorf("netlink: malformed attribute (len %d, %d bytes left)", n, len(b))
		}
		out = append(out, attribute{typ: t & nlaTypeMask, nested: t&nlaFNested != 0, data: b[nlaHdrLen:n]})
		if a := align4(n); a < len(b) {
			b = b[a:]
		} else {
			b = nil
		}
	}
	return out, nil
}

// attrMap indexes attributes by type; the last occurrence wins.
func attrMap(b []byte) (map[uint16][]byte, error) {
	as, err := parseAttrs(b)
	if err != nil {
		return nil, err
	}
	m := make(map[uint16][]byte, len(as))
	for _, a := range as {
		m[a.typ] = a.data
	}
	return m, nil
}

func getU8(m map[uint16][]byte, t uint16) uint8 {
	if v := m[t]; len(v) >= 1 {
		return v[0]
	}
	return 0
}

func getU16(m map[uint16][]byte, t uint16) uint16 {
	if v := m[t]; len(v) >= 2 {
		return ne.Uint16(v)
	}
	return 0
}

func getU32(m map[uint16][]byte, t uint16) uint32 {
	if v := m[t]; len(v) >= 4 {
		return ne.Uint32(v)
	}
	return 0
}

func getU64(m map[uint16][]byte, t uint16) uint64 {
	if v := m[t]; len(v) >= 8 {
		return ne.Uint64(v)
	}
	return 0
}

func getStr(m map[uint16][]byte, t uint16) string {
	v := m[t]
	for i, c := range v {
		if c == 0 {
			return string(v[:i])
		}
	}
	return string(v)
}

// request is one outgoing message before the transport adds the header.
type request struct {
	typ   uint16
	flags uint16
	data  []byte
	op    string // for error messages
}

// message is one decoded incoming netlink message.
type message struct {
	typ   uint16
	flags uint16
	seq   uint32
	pid   uint32
	data  []byte
}

// marshal returns the wire form of r with the given sequence number.
func (r *request) marshal(seq, pid uint32) []byte {
	n := nlmsgHdrLen + len(r.data)
	b := make([]byte, 0, align4(n))
	b = ne.AppendUint32(b, uint32(n))
	b = ne.AppendUint16(b, r.typ)
	b = ne.AppendUint16(b, r.flags)
	b = ne.AppendUint32(b, seq)
	b = ne.AppendUint32(b, pid)
	b = append(b, r.data...)
	for len(b) < align4(n) {
		b = append(b, 0)
	}
	return b
}

// parseMessages splits a datagram into messages.
func parseMessages(b []byte) ([]message, error) {
	var out []message
	for len(b) >= nlmsgHdrLen {
		n := int(ne.Uint32(b))
		if n < nlmsgHdrLen || n > len(b) {
			return nil, fmt.Errorf("netlink: malformed message (len %d, %d bytes left)", n, len(b))
		}
		out = append(out, message{
			typ:   ne.Uint16(b[4:]),
			flags: ne.Uint16(b[6:]),
			seq:   ne.Uint32(b[8:]),
			pid:   ne.Uint32(b[12:]),
			data:  b[nlmsgHdrLen:n],
		})
		if a := align4(n); a < len(b) {
			b = b[a:]
		} else {
			b = nil
		}
	}
	return out, nil
}

// Error is a request rejected by the kernel. It unwraps to the errno, so
// errors.Is(err, syscall.EEXIST) works.
type Error struct {
	Op    string        // what was being done, e.g. "create link nltest0"
	Errno syscall.Errno // the kernel's error
	Msg   string        // extended ACK message, if the kernel sent one
}

func (e *Error) Error() string {
	s := "netlink: " + e.Op + ": " + e.Errno.Error()
	if e.Msg != "" {
		s += " (" + e.Msg + ")"
	}
	return s
}

func (e *Error) Unwrap() error { return e.Errno }

// parseError decodes an NLMSG_ERROR payload. It returns the errno (0 for
// an ACK) and the extended ACK message if present.
func parseError(m message) (syscall.Errno, string, error) {
	if len(m.data) < 4 {
		return 0, "", errors.New("netlink: short NLMSG_ERROR")
	}
	code := int32(ne.Uint32(m.data))
	errno := syscall.Errno(-code)
	if code > 0 {
		errno = syscall.Errno(code)
	}
	var msg string
	if m.flags&flagAckTLVs != 0 && len(m.data) >= 4+nlmsgHdrLen {
		off := 4 + nlmsgHdrLen
		if m.flags&flagCapped == 0 {
			off = 4 + align4(int(ne.Uint32(m.data[4:])))
		}
		if off <= len(m.data) {
			if am, err := attrMap(m.data[off:]); err == nil {
				msg = getStr(am, nlmsgerrAttrMsg)
			}
		}
	}
	return errno, msg, nil
}

// doneError decodes the optional error code carried by NLMSG_DONE.
func doneError(m message) syscall.Errno {
	if len(m.data) >= 4 {
		if code := int32(ne.Uint32(m.data)); code < 0 {
			return syscall.Errno(-code)
		}
	}
	return 0
}
