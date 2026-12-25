// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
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

// Findings G9: with 1100-byte fragments an Init and a response each take
// one datagram more than with 1200-byte ones (under ML-KEM-768 three and
// two; under sx1 four and three). Clients before v0.5.8 accepted the
// smaller size only, so an Init goes in the larger size only to a peer the
// caller marks, and a response in the size its Init came in; either form
// is accepted from anyone.
func TestFragmentSizes(t *testing.T) {
	for _, tc := range []struct {
		name           string
		loLarge        bool // lo was told hi takes large fragments
		hiLarge        bool // hi was told lo takes large fragments
		inits, resps   int
		largestPayload int
	}{
		{"both before v0.5.8, or unknown", false, false, initFrags, respFrags, fragPayload},
		{"both from v0.5.8", true, true, largeInitFrags, largeRespFrags, largeFragPayload},
		// The Init shows what its sender takes, whatever the map says.
		{"only the initiator knows", true, false, largeInitFrags, largeRespFrags, largeFragPayload},
		{"only the responder knows", false, true, initFrags, respFrags, fragPayload},
	} {
		c := newCrossing(t)
		peerHi := c.peerHi
		peerHi.LargeFragments = tc.loLarge
		c.hi.SetPeers([]Peer{{WG: c.sLo.WG, SPK: c.sLo.Public(), LargeFragments: tc.hiLarge}}) // no endpoint: hi doesn't initiate
		c.lo.SetPeers([]Peer{peerHi})
		waitFor(t, func() bool { return c.qLo.n() >= tc.inits })
		largest := 0
		// count is the number of frames of the message of type typ in fr.
		count := func(fr [][]byte, typ byte) int {
			var id []byte
			for _, f := range fr {
				if frameType(f) == typ && id == nil {
					id = f[3:7]
				}
			}
			if id == nil {
				t.Fatalf("%s: no message of type %d among %d frames", tc.name, typ, len(fr))
			}
			n := 0
			for _, f := range fr {
				if bytes.Equal(f[3:7], id) {
					n++
					largest = max(largest, len(f)-frameHeader)
				}
			}
			return n
		}
		init := c.qLo.drain()
		if n := count(init, TypeInitAuth); n != tc.inits {
			t.Errorf("%s: the Init took %d datagrams, want %d", tc.name, n, tc.inits)
		}
		resp := c.toHi(init)
		if n := count(resp, keyx.TypeResp); n != tc.resps {
			t.Errorf("%s: the response took %d datagrams, want %d", tc.name, n, tc.resps)
		}
		conf := c.toLo(resp)
		if len(conf) != 1 || frameType(conf[0]) != keyx.TypeConf {
			t.Errorf("%s: the InitConf took %d datagrams", tc.name, len(conf))
		}
		// (hi, which now knows a way to lo, may have started an exchange of
		// its own meanwhile: it loses to lo's, and its frames don't count.)
		acks := 0
		for _, f := range c.toHi(conf) {
			if frameType(f) == keyx.TypeAck {
				acks++
				inject(c.lo, f, c.aHi)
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

// The mark can be wrong: the map's version of a peer is behind a rollback
// to v0.5.7. Such a peer drops the larger fragments. Only the first attempt
// of an exchange uses them; the retry goes in the size every client takes,
// so the pair still rotates, a retry late.
func TestRetryFallsBackToTheOldFragmentSize(t *testing.T) {
	s := newSim(t)
	s.lo.m.SetPeers([]Peer{{WG: s.hi.st.WG, SPK: s.hi.st.Public(), Endpoints: []netip.AddrPort{s.hi.addr}, LargeFragments: true}})
	dropped := 0
	// large: a frame of a message cut at the larger size (a single-fragment
	// message is cut alike at either).
	large := func(f []byte) bool { n := int(f[8]); return n != 1 && n != initFrags && n != respFrags }
	// deliver is sim.pump with hi taking messages in the old size only, as
	// a v0.5.7 client does.
	deliver := func() {
		for range 50 {
			fl, fh := s.lo.q.drain(), s.hi.q.drain()
			if len(fl) == 0 && len(fh) == 0 {
				return
			}
			for _, f := range fl {
				if large(f) {
					dropped++
					continue
				}
				s.hi.arrive(f, s.lo.addr)
			}
			for _, f := range fh {
				s.lo.arrive(f, s.hi.addr)
			}
		}
	}
	oldest := time.Duration(0)
	for el := 0; el < 20*60; el++ {
		s.tick()
		deliver()
		if el > 30 {
			for _, x := range [][2]*simNode{{s.lo, s.hi}, {s.hi, s.lo}} {
				if x[0].m.FailedClosed(x[1].st.WG) {
					t.Fatalf("failed closed after %d s", el)
				}
				oldest = max(oldest, x[0].now().Sub(x[0].m.Established(x[1].st.WG)))
			}
		}
		s.advance(time.Second)
	}
	if !s.agreed() {
		t.Fatal("no common PSK")
	}
	if dropped == 0 {
		t.Fatal("no Init went out in the larger fragments: the mark was not used")
	}
	if oldest > Rotate+2*RetryEvery {
		t.Fatalf("a PSK got %v old: the retry in the old size did not complete the rotation", oldest)
	}
	// hi answered in the form lo's Inits arrived in: the old size.
	for _, f := range s.hi.q.drain() {
		if large(f) {
			t.Fatal("a response in the larger fragments to an Init that came in the old size")
		}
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
			if out := tab.assemble(f, from, false, now); out != nil {
				got = out
			}
		}
		return got
	}
	init := make([]byte, keyx.InitSize+initAuthExtra)
	init[0] = TypeInitAuth
	resp := make([]byte, keyx.RespSize)
	resp[0] = keyx.TypeResp
	conf := make([]byte, keyx.ConfSize)
	conf[0] = keyx.TypeConf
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
	if got := feed(framesAt(conf, fragPayload)); len(got) != keyx.ConfSize {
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
