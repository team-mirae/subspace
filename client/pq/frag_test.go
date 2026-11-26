// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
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
// two. Clients before v0.5.8 accept exactly three, so an Init goes in the
// larger size only to a peer the caller marks, and a response in the size
// its Init came in; either form is accepted from anyone.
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
		// The Init shows what its sender takes, whatever the map says.
		{"only the initiator knows", true, false, 2, 2, largeFragPayload},
		{"only the responder knows", false, true, 3, 3, fragPayload},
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

// The mark can be wrong: the map's version of a peer is behind a rollback
// to v0.5.7. Such a peer drops the larger fragments. Only the first attempt
// of an exchange uses them; the retry goes in the size every client takes,
// so the pair still rotates, a retry late.
func TestRetryFallsBackToTheOldFragmentSize(t *testing.T) {
	s := newSim(t)
	s.lo.m.SetPeers([]Peer{{WG: s.hi.st.WG, SPK: s.hi.st.Public(), Endpoints: []netip.AddrPort{s.hi.addr}, LargeFragments: true}})
	dropped := 0
	// deliver is sim.pump with hi taking three-fragment messages only, as a
	// v0.5.7 client does.
	deliver := func() {
		for range 50 {
			fl, fh := s.lo.q.drain(), s.hi.q.drain()
			if len(fl) == 0 && len(fh) == 0 {
				return
			}
			for _, f := range fl {
				if f[8] == 2 {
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
	// hi answered in the form lo's Inits arrived in: three fragments.
	for _, f := range s.hi.q.drain() {
		if f[8] == 2 {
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
