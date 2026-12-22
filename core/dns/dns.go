// SPDX-License-Identifier: BSD-2-Clause

// Package dns is the minimal DNS wire format the mesh resolver needs
// (RFC 1035): parsing a query's header and question, and building answers
// with A/AAAA records or an error code. Name compression is understood when
// reading and not used when writing.
package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

// Record types and classes.
const (
	TypeA     = 1
	TypeNS    = 2
	TypeCNAME = 5
	TypeAAAA  = 28
	TypeDNAME = 39
	ClassIN   = 1
)

// Response codes.
const (
	RcodeSuccess  = 0
	RcodeFormErr  = 1
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeRefused  = 5
)

// Query is a parsed single-question query.
type Query struct {
	ID       uint16
	Flags    uint16
	Name     string // lowercase, no trailing dot
	Type     uint16
	Class    uint16
	question []byte // raw question section, echoed in replies
}

var errMalformed = errors.New("dns: malformed message")

// ParseQuery parses a message with exactly one question.
func ParseQuery(b []byte) (*Query, error) {
	if len(b) < 12 {
		return nil, errMalformed
	}
	q := &Query{ID: binary.BigEndian.Uint16(b[0:2]), Flags: binary.BigEndian.Uint16(b[2:4])}
	if q.Flags&0x8000 != 0 || binary.BigEndian.Uint16(b[4:6]) != 1 {
		return nil, errMalformed // a response, or not exactly one question
	}
	name, off, err := readName(b, 12)
	if err != nil || off+4 > len(b) {
		return nil, errMalformed
	}
	// The question comes first, so a compression pointer in it could only
	// lead into the header: a name that changes with the id and the flags,
	// and is another one in the reply, which echoes the question.
	size := len(name) + 2 // written out: a length per label, and the root
	if name == "" {
		size = 1
	}
	if off-12 != size {
		return nil, errMalformed
	}
	q.Name = name
	q.Type = binary.BigEndian.Uint16(b[off : off+2])
	q.Class = binary.BigEndian.Uint16(b[off+2 : off+4])
	q.question = append([]byte(nil), b[12:off+4]...)
	return q, nil
}

// maxPointers is how many compression pointers one name may follow.
const maxPointers = 8

// readName reads a name at off and returns it in lower case, labels joined
// with dots, and the offset after it. A label that contains a dot is
// refused: joined, it would read as two labels, and the name would be
// classified and answered as another one than the one asked. For the same
// reason only A to Z change case (RFC 4343): any other byte is what it is,
// never part of a character that has a lower case, or of none.
//
// The 255 bytes a name may take are counted over the whole name, the parts
// that compression pointers lead to included: counted for each part alone,
// a few bytes of a message could stand for a name of thousands, and a
// message of such names cost its reader far more than its size.
func readName(b []byte, off int) (string, int, error) {
	var name [255]byte
	n, total, pointers := 0, 0, 0
	end := -1 // the offset after the name: after its first pointer, if any
	for {
		if off >= len(b) {
			return "", 0, errMalformed
		}
		l := int(b[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			for i, c := range name[:n] {
				if 'A' <= c && c <= 'Z' {
					name[i] = c + 'a' - 'A'
				}
			}
			return string(name[:n]), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(b) {
				return "", 0, errMalformed
			}
			ptr := int(binary.BigEndian.Uint16(b[off:off+2]) & 0x3fff)
			if ptr >= off {
				return "", 0, errMalformed // only backward pointers
			}
			if pointers++; pointers > maxPointers {
				return "", 0, errMalformed
			}
			if end < 0 {
				end = off + 2
			}
			off = ptr
			continue
		case l > 63:
			return "", 0, errMalformed
		}
		if off+1+l > len(b) {
			return "", 0, errMalformed
		}
		total += l + 1
		if total > 255 {
			return "", 0, errMalformed
		}
		label := b[off+1 : off+1+l]
		if bytes.IndexByte(label, '.') >= 0 {
			return "", 0, errMalformed
		}
		if n > 0 {
			name[n] = '.'
			n++
		}
		n += copy(name[n:], label)
		off += 1 + l
	}
}

func appendName(b []byte, name string) []byte {
	if name != "" {
		for _, l := range strings.Split(name, ".") {
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
	}
	return append(b, 0)
}

// Reply builds a response to q with the given code and answers (all for
// q.Name). Authoritative answers set AA; recursion-desired is echoed and
// recursion-available is set (the resolver forwards other names).
func (q *Query) Reply(rcode int, ttl uint32, addrs []netip.Addr) []byte {
	b := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(b[0:2], q.ID)
	flags := uint16(0x8000|0x0400|0x0080) | q.Flags&0x0100 | uint16(rcode&0xf)
	binary.BigEndian.PutUint16(b[2:4], flags)
	binary.BigEndian.PutUint16(b[4:6], 1)
	binary.BigEndian.PutUint16(b[6:8], uint16(len(addrs)))
	b = append(b, q.question...)
	for _, a := range addrs {
		b = appendName(b, q.Name)
		// The type follows the data: an IPv4-mapped IPv6 address is an
		// A record of 4 bytes, never one of 16.
		typ, data := uint16(TypeA), a.Unmap().AsSlice()
		if len(data) == 16 {
			typ = TypeAAAA
		}
		b = binary.BigEndian.AppendUint16(b, typ)
		b = binary.BigEndian.AppendUint16(b, ClassIN)
		b = binary.BigEndian.AppendUint32(b, ttl)
		b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
		b = append(b, data...)
	}
	return b
}

// AnswersQuery reports whether resp is a response to query (both as sent on
// the wire): the same id, the response bit, and the same question. A
// forwarder waits for such a message and passes over anything else that
// arrives on its socket (a stray or late datagram, a guess at the id)
// instead of taking it for the answer or giving the resolver up. Names
// compare without case. A response without a question section counts only
// if it reports an error: some servers leave the question out of those.
func AnswersQuery(resp, query []byte) bool {
	if len(resp) < 12 || len(query) < 12 || resp[0] != query[0] || resp[1] != query[1] || resp[2]&0x80 == 0 {
		return false
	}
	if binary.BigEndian.Uint16(resp[4:6]) == 0 {
		return resp[3]&0x0f != RcodeSuccess
	}
	qn, qoff, err := readName(query, 12)
	if err != nil || qoff+4 > len(query) || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return false
	}
	rn, roff, err := readName(resp, 12)
	if err != nil || roff+4 > len(resp) {
		return false
	}
	return rn == qn && [4]byte(resp[roff:roff+4]) == [4]byte(query[qoff:qoff+4])
}

// BuildQuery builds a recursive query (used by tests and diagnostics).
func BuildQuery(id uint16, name string, qtype uint16) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], id)
	binary.BigEndian.PutUint16(b[2:4], 0x0100)
	binary.BigEndian.PutUint16(b[4:6], 1)
	b = appendName(b, strings.TrimSuffix(strings.ToLower(name), "."))
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, ClassIN)
}

// ParseAnswers extracts A/AAAA answers and the rcode from a response.
func ParseAnswers(b []byte) (int, []netip.Addr, error) {
	if len(b) < 12 || binary.BigEndian.Uint16(b[2:4])&0x8000 == 0 {
		return 0, nil, errMalformed
	}
	rcode := int(binary.BigEndian.Uint16(b[2:4]) & 0xf)
	qd, an := int(binary.BigEndian.Uint16(b[4:6])), int(binary.BigEndian.Uint16(b[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := readName(b, off)
		if err != nil || o+4 > len(b) {
			return 0, nil, errMalformed
		}
		off = o + 4
	}
	var out []netip.Addr
	for i := 0; i < an; i++ {
		_, o, err := readName(b, off)
		if err != nil || o+10 > len(b) {
			return 0, nil, errMalformed
		}
		typ := binary.BigEndian.Uint16(b[o : o+2])
		l := int(binary.BigEndian.Uint16(b[o+8 : o+10]))
		if o+10+l > len(b) {
			return 0, nil, errMalformed
		}
		data := b[o+10 : o+10+l]
		if a, ok := netip.AddrFromSlice(data); ok && (typ == TypeA && l == 4 || typ == TypeAAAA && l == 16) {
			out = append(out, a)
		}
		off = o + 10 + l
	}
	return rcode, out, nil
}

// MaxRecords is how many records of a response EachName reads.
const MaxRecords = 512

// ErrTooManyRecords is EachName's error for a response with more than
// MaxRecords records.
var ErrTooManyRecords = errors.New("dns: too many records")

// EachName calls f with the names a response speaks of, in order, until f
// returns false: the owner name of every record in its answer, authority
// and additional sections, and the target of every CNAME and DNAME among
// them. A forwarder checks them before it passes an outside resolver's
// answer on, so that records for names it answers itself never reach a
// client (or a cache in between).
//
// What reading a response costs is bounded whatever it holds: no name is
// kept, a name is at most 255 bytes, and a response with more than
// MaxRecords records is not read (ErrTooManyRecords).
func EachName(b []byte, f func(name string) bool) error {
	if len(b) < 12 || binary.BigEndian.Uint16(b[2:4])&0x8000 == 0 {
		return errMalformed
	}
	qd := int(binary.BigEndian.Uint16(b[4:6]))
	rrs := int(binary.BigEndian.Uint16(b[6:8])) + int(binary.BigEndian.Uint16(b[8:10])) + int(binary.BigEndian.Uint16(b[10:12]))
	if rrs > MaxRecords {
		return ErrTooManyRecords
	}
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := readName(b, off)
		if err != nil || o+4 > len(b) {
			return errMalformed
		}
		off = o + 4
	}
	for i := 0; i < rrs; i++ {
		name, o, err := readName(b, off)
		if err != nil || o+10 > len(b) {
			return errMalformed
		}
		typ := binary.BigEndian.Uint16(b[o : o+2])
		l := int(binary.BigEndian.Uint16(b[o+8 : o+10]))
		end := o + 10 + l
		if end > len(b) {
			return errMalformed
		}
		if !f(name) {
			return nil
		}
		if typ == TypeCNAME || typ == TypeDNAME {
			target, to, err := readName(b[:end], o+10)
			if err != nil || to != end {
				return errMalformed
			}
			if !f(target) {
				return nil
			}
		}
		off = end
	}
	return nil
}

// Names returns the names EachName finds in a response.
func Names(b []byte) ([]string, error) {
	var out []string
	if err := EachName(b, func(name string) bool { out = append(out, name); return true }); err != nil {
		return nil, err
	}
	return out, nil
}
