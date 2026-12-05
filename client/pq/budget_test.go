// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/pqpsk"
)

// Fragments from many sources that are no peer's (an IPv6 /48 has 65,536
// /64s) can't push a peer's half-built message out of reassembly: they
// evict only one another.
func TestFragFloodFromManySourcesKeepsPeers(t *testing.T) {
	peer := netip.MustParseAddrPort("[2001:db8:1::1]:5001")
	ft := fragTable{known: func(from netip.AddrPort, relayed bool) bool {
		return relayed || sourceOf(from, false) == sourceOf(peer, false)
	}}
	now := time.Unix(1e9, 0)
	msg := make([]byte, pqpsk.RespSize)
	msg[0] = pqpsk.TypeResp2
	msg[100] = 7
	honest := framesAt(msg, largeFragPayload)
	if m, _ := ft.add(honest[0], peer, false, now); m != nil {
		t.Fatal("complete after one fragment")
	}
	// 1024 /64s, 8 one-byte non-first fragments from each.
	for s := 0; s < 1024; s++ {
		for i := 0; i < maxFragsPerSrc; i++ {
			a := netip.MustParseAddrPort(fmt.Sprintf("[2001:db8:ff:%x::1]:%d", s, 1000+i))
			f := []byte{'S', 'Q', 1}
			f = binary.BigEndian.AppendUint32(f, uint32(s<<8|i))
			f = append(f, 1, 2, 0)
			ft.add(f, a, false, now)
		}
	}
	if total, _ := ft.size(peer.Addr()); total > maxUnknownFrags+1 {
		t.Fatalf("%d messages in assembly", total)
	}
	m, _ := ft.add(honest[1], peer, false, now)
	if !bytes.Equal(m, msg) {
		t.Fatal("a peer's message was pushed out of assembly by sources that are no peer's")
	}
	// A source no peer is known at still gets its messages through when
	// nothing floods.
	other := netip.MustParseAddrPort("[2001:db8:2::1]:5001")
	ft.add(honest[0], other, false, now)
	if m, _ := ft.add(honest[1], other, false, now); !bytes.Equal(m, msg) {
		t.Fatal("a message from an unlisted source was not put together")
	}
}

// The manager counts as known the addresses its peers are listed at, by
// address and by /64, and relayed sources.
func TestSourceKnown(t *testing.T) {
	i, _, _ := manager(t)
	r, sr, _ := manager(t)
	i.SetPeers([]Peer{{WG: sr.WG, SPK: sr.Public(), Endpoints: []netip.AddrPort{ep(r)}}})
	listed := ep(r)
	if !i.sourceKnown(listed, false) || !i.sourceKnown(netip.MustParseAddrPort("127.0.0.1:9"), false) {
		t.Fatal("the peer's listed address is not known")
	}
	if i.sourceKnown(netip.MustParseAddrPort("198.51.100.7:4444"), false) {
		t.Fatal("an unlisted address is known")
	}
	if !i.sourceKnown(netip.MustParseAddrPort("[fd73:7562:7370::5]:2"), true) {
		t.Fatal("a relayed source is not known")
	}
}
