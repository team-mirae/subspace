// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/team-mirae/subspace/core/relayproto"
)

// FuzzHandleUDP feeds the UDP handler frames sealed under a live session's
// key, so every branch after the MAC is reached, and the same bytes
// unsealed from another source.
func FuzzHandleUDP(f *testing.F) {
	h := newHarness(f, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	f.Add(byte(relayproto.TypeData), uint64(1), []byte{1, 2, 3})
	f.Add(byte(relayproto.TypeBindCheck), uint64(2), make([]byte, 12))
	f.Add(byte(relayproto.TypeBind), uint64(3), []byte{})
	f.Add(byte(relayproto.TypeEcho), uint64(4), make([]byte, 40))
	f.Fuzz(func(t *testing.T, typ byte, ctr uint64, body []byte) {
		fr := append(relayproto.Magic[:], typ)
		fr = append(fr, a.session[:]...)
		fr = binary.BigEndian.AppendUint64(fr, ctr)
		fr = append(fr, body...)
		fr = append(fr, relayproto.MAC(a.mac, fr)...)
		h.r.handleUDP(fr, netip.MustParseAddrPort("127.0.0.1:9"), nil)
		h.r.handleUDP(fr[:len(fr)-1], netip.MustParseAddrPort("127.0.0.1:9"), nil)
		h.r.handleUDP(body, netip.MustParseAddrPort("[::1]:9"), nil)
	})
}
