// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/pqpsk"
)

// framesAt splits msg into frames of the given payload size.
func framesAt(msg []byte, size int) [][]byte {
	id := binary.BigEndian.AppendUint32(nil, 0x0a000000+frameID.Add(1))
	count := fragCount(len(msg), size)
	var out [][]byte
	for i := 0; i < count; i++ {
		f := append([]byte{'S', 'Q', 1}, id...)
		f = append(f, byte(i), byte(count))
		out = append(out, append(f, msg[i*size:min((i+1)*size, len(msg))]...))
	}
	return out
}

// Findings G9: an Init and a response each took three datagrams, the
// response's third carrying one byte. With 1200-byte fragments they take
// two. Clients before v0.5.8 accept exactly three, so the larger size goes
// only to peers the caller marks; either form is accepted from anyone.
func TestFragmentSizes(t *testing.T) {
	for _, tc := range []struct {
		name           string
		loLarge        bool // lo was told hi takes large fragments
		hiLarge        bool // hi was told lo takes large fragments
		inits, resps   int
		largestPayload int
	}{
		{"both before v0.5.8, or unknown", false, false, 3, 3, fragPayload},
		{"both from v0.5.8", true, true, 2, 2, largeFragPayload},
		{"only the initiator knows", true, false, 2, 3, largeFragPayload},
		{"only the responder knows", false, true, 3, 2, largeFragPayload},
	} {
		c := newCrossing(t)
		peerHi, peerLo := c.peerHi, c.peerLo
		peerHi.LargeFragments, peerLo.LargeFragments = tc.loLarge, tc.hiLarge
		c.hi.SetPeers([]Peer{{WG: c.sLo.WG, SPK: c.sLo.Public(), LargeFragments: tc.hiLarge}}) // no endpoint: hi doesn't initiate
		c.lo.SetPeers([]Peer{peerHi})
		waitFor(t, func() bool { return c.qLo.n() >= tc.inits })
		largest := 0
		count := func(fr [][]byte, typ byte) int {
			if len(fr) == 0 || frameType(fr[0]) != typ {
				t.Fatalf("%s: got %d frames, the first of type %d, want type %d", tc.name, len(fr), frameType(fr[0]), typ)
			}
			for _, f := range fr {
				largest = max(largest, len(f)-frameHeader)
			}
			return len(fr)
		}
		init := c.qLo.drain()
		if n := count(init, TypeInitAuth); n != tc.inits {
			t.Errorf("%s: the Init took %d datagrams, want %d", tc.name, n, tc.inits)
		}
		resp := c.toHi(init)
		if n := count(resp, pqpsk.TypeResp2); n != tc.resps {
			t.Errorf("%s: the response took %d datagrams, want %d", tc.name, n, tc.resps)
		}
		conf := c.toLo(resp)
		if len(conf) != 1 || frameType(conf[0]) != pqpsk.TypeInitConf {
			t.Errorf("%s: the InitConf took %d datagrams", tc.name, len(conf))
		}
		// (hi, which now knows a way to lo, may have started an exchange of
		// its own meanwhile: it loses to lo's, and its frames don't count.)
		acks := 0
		for _, f := range c.toHi(conf) {
			if frameType(f) == pqpsk.TypeAck {
				acks++
				c.lo.Inject(f, c.aHi)
			}
		}
		if acks != 1 {
			t.Errorf("%s: the Ack took %d datagrams", tc.name, acks)
		}
		c.agree(t)
		if largest != tc.largestPayload {
			t.Errorf("%s: the largest fragment carried %d bytes, want %d", tc.name, largest, tc.largestPayload)
		}
		c.lo.Close()
		c.hi.Close()
	}
}

// Either cut is taken on receipt; nothing else is.
func TestFragmentCountsAccepted(t *testing.T) {
	var tab fragTable
	now := time.Now()
	from := netip.MustParseAddrPort("192.0.2.1:41821")
	feed := func(fr [][]byte) []byte {
		var got []byte
		for _, f := range fr {
			if out := tab.add(f, from, false, now); out != nil {
				got = out
			}
		}
		return got
	}
	init := make([]byte, pqpsk.InitSize+initAuthExtra)
	init[0] = TypeInitAuth
	resp := make([]byte, pqpsk.RespSize)
	resp[0] = pqpsk.TypeResp2
	conf := make([]byte, pqpsk.ConfSize)
	conf[0] = pqpsk.TypeInitConf
	for _, msg := range [][]byte{init, resp} {
		for _, size := range []int{fragPayload, largeFragPayload} {
			if got := feed(framesAt(msg, size)); len(got) != len(msg) {
				t.Errorf("a message of type %d in %d-byte fragments was not put together", msg[0], size)
			}
		}
		// Not in one piece (larger than any fragment we send), nor in four.
		for _, size := range []int{len(msg), 700} {
			if got := feed(framesAt(msg, size)); got != nil {
				t.Errorf("a message of type %d in %d-byte fragments (%d of them) was accepted", msg[0], size, fragCount(len(msg), size))
			}
		}
	}
	if got := feed(framesAt(conf, fragPayload)); len(got) != pqpsk.ConfSize {
		t.Error("an InitConf was not taken")
	}
	// A fragment larger than the large size is nobody's.
	big := framesAt(make([]byte, 3000), 1500)
	big[0][frameHeader] = TypeInitAuth
	if feed(big) != nil {
		t.Error("oversized fragments were accepted")
	}
	if total, _ := tab.size(from.Addr()); total > 3 {
		t.Errorf("%d refused messages were kept in assembly", total)
	}
}
