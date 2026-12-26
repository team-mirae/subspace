// SPDX-License-Identifier: BSD-2-Clause

package relayproto

import "encoding/binary"

// ---- packs ----
//
// Several WireGuard messages in one datagram, for a wired link between two
// nodes on one network, where a system that takes one datagram per call spends
// its time on the calls. The datagram is longer than the link's packets, and IP
// cuts it up and joins it, which costs far less than as many datagrams:
//
//	Pack: magic | type | (length (2) | message) ...
//
// Nothing in it is sealed but the messages, which are what they would be alone:
// whoever could write a pack could send them one by one. A node sends packs only
// to an address that has shown that they arrive there and are wanted: a pack as
// long as they get, with a PathPing in it that asks for them (PathPacks).
//
// A node before this frame drops it.

const (
	// PackLen is how long a pack may be. (macOS sends no datagram above 9216
	// bytes. Six full messages fit, as they would in 9216 with a header.)
	PackLen = 8000
	// PackMost is how many messages may be in one.
	PackMost = 32
	// packLeast is the shortest a message may be: an empty transport message.
	packLeast = 32
)

// Pack begins a pack in b's memory.
func Pack(b []byte) []byte { return append(b[:0], Magic[0], Magic[1], Magic[2], TypePack) }

// PackFits reports whether a message of n bytes still fits in a pack that is
// have bytes long.
func PackFits(have, n int) bool { return n >= packLeast && have+2+n <= PackLen }

// AppendPacked adds a message to a pack (PackFits).
func AppendPacked(b, msg []byte) []byte {
	return append(binary.BigEndian.AppendUint16(b, uint16(len(msg))), msg...)
}

// Unpack calls each with the messages of a pack, in order. One that is not
// whole, or that no sender makes, has none.
func Unpack(b []byte, each func(msg []byte)) error {
	if !IsFrame(b) || Type(b) != TypePack || len(b) > PackLen {
		return ErrMalformed
	}
	n := 0
	for r := b[header:]; len(r) > 0; n++ {
		if len(r) < 2 {
			return ErrMalformed
		}
		l := int(binary.BigEndian.Uint16(r))
		if l < packLeast || len(r) < 2+l || n == PackMost {
			return ErrMalformed
		}
		r = r[2+l:]
	}
	for r := b[header:]; len(r) > 0; {
		l := int(binary.BigEndian.Uint16(r))
		each(r[2 : 2+l])
		r = r[2+l:]
	}
	return nil
}

// PackAsk is a pack of the full length with msg, a PathMsg, first in it.
func PackAsk(msg []byte) []byte {
	b := AppendPacked(Pack(make([]byte, 0, PackLen)), msg)
	return AppendPacked(b, make([]byte, PackLen-len(b)-2))
}
