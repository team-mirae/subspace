// SPDX-License-Identifier: BSD-2-Clause

package engine

import "github.com/team-mirae/subspace/core/relayproto"

// A delivery goes out in the compact form (relayproto.AppendCompact) if the
// destination's session agreed on it and its ticket bundle names the
// sender, else as a full Deliver. Which one is decided once, when the
// delivery is planned: its size is what the cap is charged.

// address chooses the form for a delivery to dl.dst from the node with key
// src.
func (dl *delivery) address(src [relayproto.KeyLen]byte) {
	dl.place, dl.compact = dl.dst.places[src]
}

// frameLen is the size of the frame appendFrame makes.
func (dl *delivery) frameLen(d relayproto.DataFrame, udp bool) int {
	if dl.compact {
		return relayproto.CompactLen(dl.place, d.Channel, d.Payload, udp)
	}
	return relayproto.DeliverLen(len(d.Payload), udp)
}

// appendFrame appends the delivery's frame to b; m is the destination's
// MACer (nil on its TLS stream).
func (dl *delivery) appendFrame(b []byte, m *relayproto.MACer, src [relayproto.KeyLen]byte, d relayproto.DataFrame) []byte {
	if dl.compact {
		return relayproto.AppendCompact(b, m, dl.ctr, dl.place, src, d.Channel, d.Payload)
	}
	return relayproto.AppendDeliver(b, m, dl.ctr, src, d.Channel, d.Payload)
}
