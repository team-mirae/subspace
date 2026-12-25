// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// allSealed: the pairs the harnesses make list each other with Peer.Sealed,
// as two current clients do under a master that passes the capability on.
var allSealed bool

// sealPairs sets allSealed (and allTagged: every client that seals has the
// tag) for the rest of the test.
func sealPairs(t *testing.T) {
	was := allSealed
	allSealed = true
	t.Cleanup(func() { allSealed = was })
	tagPairs(t)
}

// remembered are the managers of the tests that are running, whose keys
// inTheClear tries.
var remembered struct {
	mu sync.Mutex
	m  []*Manager
}

func remember(t *testing.T, m *Manager) {
	remembered.mu.Lock()
	defer remembered.mu.Unlock()
	remembered.m = append(remembered.m, m)
	t.Cleanup(func() {
		remembered.mu.Lock()
		defer remembered.mu.Unlock()
		remembered.m = slices.DeleteFunc(remembered.m, func(x *Manager) bool { return x == m })
	})
}

// inTheClear is a sealed frame as it would have been in the clear, for tests
// that look at what a frame carries; any other frame as it is.
func inTheClear(f []byte) []byte {
	if !isSealed(f) {
		return f
	}
	remembered.mu.Lock()
	defer remembered.mu.Unlock()
	for _, m := range remembered.m {
		all := m.allPeers.Load()
		if all == nil {
			continue
		}
		for _, k := range *all {
			if part, ok := k.frames.open(f); ok {
				idx, count := f[3+msgIDSize]>>4, f[3+msgIDSize]&15
				return append(append([]byte{'S', 'Q', 1}, f[3], f[4], f[5], f[6], idx, count), part...)
			}
		}
	}
	return f
}

// The scenarios of the other tests with sealed frames: the exchange behaves
// the same, whatever it travels in. (The longest of them,
// LateStartCrossingsEndWithOnePSK, runs a quarter of its seeds here.)
func TestPairsWithSealedFrames(t *testing.T) {
	sealPairs(t)
	runScenarios(t)
}

// keyPair is two managers that know each other, and each one's keys for the
// other.
func keyPair(t *testing.T) (a, b *Manager, ab, ba *frameKeys) {
	a, sa, _ := manager(t)
	b, sb, _ := manager(t)
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public()}})
	b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public()}})
	return a, b, a.peers[sb.WG].frames, b.peers[sa.WG].frames
}

var anywhere = netip.MustParseAddrPort("203.0.113.9:4000")

// A sealed frame opens for the peer it was made for and nobody else, and
// not once any byte of it is another one.
func TestSealedFrame(t *testing.T) {
	a, b, ab, _ := keyPair(t)
	other, _, _ := manager(t)
	_, so, _ := manager(t)
	other.SetPeers([]Peer{{WG: so.WG, SPK: so.Public()}})
	msg := bytes.Repeat([]byte{keyx.TypeAck}, keyx.ConfSize)
	fr := form{keys: ab}.frames(msg)
	if len(fr) != 1 || len(fr[0]) != len(msg)+sealedOverhead {
		t.Fatalf("%d frames, the first of %d bytes", len(fr), len(fr[0]))
	}
	f := fr[0]
	got, how := b.receive(f, anywhere, false)
	if len(got) != 1 || !bytes.Equal(got[0], msg) || how.keys == nil || how.keys.peer != a.static.WG {
		t.Fatalf("the peer it was made for got %d messages", len(got))
	}
	// Sent back to where it came from, it is nobody's: each direction has
	// keys of its own.
	if got, _ := a.receive(f, anywhere, false); got != nil {
		t.Fatal("a frame opened at the node that made it")
	}
	if got, _ := other.receive(f, anywhere, false); got != nil {
		t.Fatal("a frame opened at a third node")
	}
	for i := range f {
		bad := bytes.Clone(f)
		bad[i] ^= 1
		if got, _ := b.receive(bad, anywhere, false); got != nil {
			t.Fatalf("a frame with byte %d changed was taken", i)
		}
	}
	for n := range f {
		if got, _ := b.receive(f[:n], anywhere, false); got != nil {
			t.Fatalf("the first %d bytes of a frame were taken", n)
		}
	}
	// A peer that left is nobody.
	b.SetPeers(nil)
	if got, _ := b.receive(f, anywhere, false); got != nil {
		t.Fatal("a frame of a peer that left was taken")
	}
}

// Every message fits the sizes a path carries: a frame within 1280 bytes
// with IPv6 and UDP headers, and no more of them than in the clear.
func TestSealedFrameSizes(t *testing.T) {
	_, _, ab, _ := keyPair(t)
	for _, size := range []int{keyx.InitSize + initAuthExtra, keyx.RespSize, keyx.Resp2Size, keyx.ConfSize} {
		for _, large := range []bool{false, true} {
			sealed, plain := form{large: large, keys: ab}.frames(make([]byte, size)), form{large: large}.frames(make([]byte, size))
			if len(sealed) != len(plain) {
				t.Errorf("%d bytes (large %v): %d frames sealed, %d in the clear", size, large, len(sealed), len(plain))
			}
			for _, f := range sealed {
				if len(f)+48 > 1280 {
					t.Errorf("%d bytes (large %v): a frame of %d bytes", size, large, len(f))
				}
			}
		}
	}
}

// What travels between two peers that list the capability shows nothing of
// the exchange: not the time of the Init, not the session id, not which
// message it is, and no two messages have anything in common.
func TestSealedExchangeShowsNothing(t *testing.T) {
	sealPairs(t)
	s := newSim(t)
	var sent [][]byte
	watch := func(n *simNode) {
		n.m.SetVia(func(to netip.AddrPort, f []byte) bool {
			sent = append(sent, bytes.Clone(f))
			return n.q.via(to, f)
		})
	}
	watch(s.lo)
	watch(s.hi)
	start := s.lo.now()
	s.establish()
	if len(sent) == 0 {
		t.Fatal("nothing was sent")
	}
	types, sids := map[byte]int{}, map[string]bool{}
	for _, f := range sent {
		if !isSealed(f) {
			t.Fatalf("a frame went in the clear: % x...", f[:min(len(f), 12)])
		}
		if c := inTheClear(f); c[7] == 0 {
			types[c[frameHeader]]++
			if sid, ok := keyx.ConfSession(c[frameHeader:]); ok {
				sids[string(sid[:])] = true
			}
		}
	}
	if types[TypeInitAuth] == 0 || types[keyx.TypeResp2] == 0 || types[keyx.TypeConf] == 0 || types[keyx.TypeAck] == 0 || len(sids) == 0 {
		t.Fatalf("the exchange had messages of types %v and %d session ids", types, len(sids))
	}
	hour := binary.BigEndian.AppendUint64(nil, uint64(start.UnixNano()))[:3] // the same for five hours
	for _, f := range sent {
		for sid := range sids {
			if bytes.Contains(f, []byte(sid)) {
				t.Fatal("a session id is there to read")
			}
		}
		if bytes.Equal(f[frameHeader+1:frameHeader+4], hour) {
			t.Fatal("the clock is there to read")
		}
	}
}

// Only the pair can make a sealed fragment, and frames in the clear are put
// together apart: whatever else arrives under the id of a message has no
// part in it.
func TestForgedFragmentsDoNotStopASealedPair(t *testing.T) {
	sealPairs(t)
	s := newSim(t)
	s.establish()
	forged := 0
	race := func(from, to *simNode, frames [][]byte) {
		for i, f := range frames {
			to.arrive(f, from.addr)
			if i+1 == len(frames) {
				break
			}
			for n := range 40 {
				// The same id and place as the fragment that comes next, as a
				// frame of either version, from the peer's own address.
				next := frames[i+1]
				bad := bytes.Clone(next[:min(len(next), sealedOverhead+1+n)])
				bad[len(bad)-1] ^= byte(n + 1)
				to.arrive(bad, from.addr)
				to.arrive(append([]byte{'S', 'Q', 1}, next[3], next[4], next[5], next[6], 1+byte(n%3), 3, byte(n)), from.addr)
				forged += 2
			}
		}
	}
	oldest := time.Duration(0)
	for range 600 {
		s.tick()
		for range 6 {
			fl, fh := s.lo.q.drain(), s.hi.q.drain()
			race(s.lo, s.hi, fl)
			race(s.hi, s.lo, fh)
		}
		if !s.agreed() {
			t.Fatal("the pair lost its PSK")
		}
		oldest = max(oldest, s.lo.now().Sub(s.lo.m.Established(s.hi.st.WG)))
		s.advance(time.Second)
	}
	if forged < 1000 || oldest > Rotate+time.Second {
		t.Fatalf("with %d forged frames a PSK got %v old, want no more than %v", forged, oldest, Rotate)
	}
}

// Recorded frames sent again, in any number an address can send between two
// fragments, don't push out the message being put together.
func TestReplayedFramesDoNotEvictASealedMessage(t *testing.T) {
	_, b, ab, _ := keyPair(t)
	msg := make([]byte, keyx.InitSize+initAuthExtra)
	msg[0] = TypeInitAuth
	var old [][]byte
	for range maxSealedPerSrc - 1 {
		old = append(old, form{large: true, keys: ab}.frames(msg)[0])
	}
	fr := form{large: true, keys: ab}.frames(msg)
	b.receive(fr[0], anywhere, false)
	for _, f := range old {
		b.receive(f, anywhere, false)
	}
	b.receive(fr[1], anywhere, false)
	if got, how := b.receive(fr[2], anywhere, false); len(got) != 1 || !how.large {
		t.Fatalf("%d messages after %d recorded frames", len(got), len(old))
	}
	if n := len(b.sealedFrags.byKey); n > maxSealedPerSrc {
		t.Fatalf("%d messages of one source in assembly", n)
	}
	for range 3 * maxSealedOther {
		b.receive(form{keys: ab}.frames(msg)[0], netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(len(b.sealedFrags.byKey))}), 1), false)
	}
	if n := len(b.sealedFrags.byKey); n > maxSealedOther {
		t.Fatalf("%d messages from unknown sources in assembly", n)
	}
}

// Nor do the frames of another peer, sent from the same address: a sealed
// frame counts against who sealed it there. The two can be behind one NAT.
func TestAnotherPeersFramesDoNotEvictASealedMessage(t *testing.T) {
	for name, at := range map[string][]netip.AddrPort{"unknown": nil, "known": {anywhere}} {
		r, sr, _ := manager(t)
		var peers []Peer
		var keys []*frameKeys
		for range 2 {
			m, st, _ := manager(t)
			m.SetPeers([]Peer{{WG: sr.WG, SPK: sr.Public()}})
			peers = append(peers, Peer{WG: st.WG, SPK: st.Public()})
			keys = append(keys, m.peers[sr.WG].frames)
		}
		peers[0].Endpoints = at
		r.SetPeers(peers)
		msg := make([]byte, keyx.InitSize+initAuthExtra)
		msg[0] = TypeInitAuth
		fr := form{large: true, keys: keys[0]}.frames(msg)
		r.receive(fr[0], anywhere, false)
		for range 2 * maxSealedPerSrc {
			r.receive(form{large: true, keys: keys[1]}.frames(msg)[0], anywhere, false)
		}
		if n := len(r.sealedFrags.byKey); n > maxSealedPerSrc+1 {
			t.Fatalf("%s address: %d messages in assembly, %d of them one peer's", name, n, n-1)
		}
		r.receive(fr[1], anywhere, false)
		if got, how := r.receive(fr[2], anywhere, false); len(got) != 1 || how.keys == nil || how.keys.peer != peers[0].WG {
			t.Errorf("%s address: %d messages after %d frames of another peer's", name, len(got), 2*maxSealedPerSrc)
		}
	}
}

// The sender of a sealed Init is known from its frames, at an address it
// isn't listed at too, and however much else arrives: the search that Inits
// in the clear need, and the budget of that search, have no part in it.
func TestJunkDoesNotHideASealedInit(t *testing.T) {
	start, off := time.Now(), atomic.Int64{}
	now := func() time.Time { return start.Add(time.Duration(off.Load())) }
	r, sr, _ := manager(t, now)
	i, si, _ := manager(t, now)
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public()}}) // no address: the map says only that it may come
	i.SetPeers([]Peer{{WG: sr.WG, SPK: sr.Public()}})
	keys := i.peers[sr.WG].frames
	newest := func() int64 {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.peers[si.WG].lastTS
	}
	n := 0
	for try := range 10 {
		for range 1000 {
			n++
			src := netip.AddrPortFrom(netip.AddrFrom4([4]byte{100, 64, byte(n >> 8), byte(n)}), 4000)
			for _, f := range (form{}).frames(junkInit(now(), n)) {
				r.receive(f, src, false)
			}
			r.handle(junkInit(now(), n), src, false, false)
			junk := form{keys: keys}.frames(junkInit(now(), n))[0]
			junk[sealedHeader-1] ^= 1 // a hint that is nobody's
			r.receive(junk, src, false)
		}
		if r.trials.allow(netip.MustParseAddr("192.0.2.201"), now()) {
			t.Fatal("the flood left room in the budget for Inits in the clear: it shows nothing")
		}
		before := newest()
		from := netip.MustParseAddrPort("198.51.100.77:5555")
		for _, f := range (form{large: true, keys: keys}).frames(sealedInit(t, i, sr)) {
			msgs, how := r.receive(f, from, false)
			for _, m := range msgs {
				r.dispatch(m, from, false, how)
			}
		}
		if newest() == before {
			t.Fatalf("Init %d of the peer's was not found under a flood of junk", try)
		}
		off.Add(int64(2 * time.Second))
	}
}

// The search for who sealed a frame is bounded all the same.
func TestHintBudget(t *testing.T) {
	var h hintBudget
	now := time.Now()
	count := func(peers int) (n int) {
		for h.allow(peers, now) {
			n++
		}
		return n
	}
	if n := count(500); n != hintBurst/500 {
		t.Fatalf("%d searches over 500 peers at once, want %d", n, hintBurst/500)
	}
	now = now.Add(100 * time.Millisecond)
	if n := count(20); n < hintTries/20/10-1 || n > hintTries/20/10 {
		t.Fatalf("%d searches over 20 peers after 100 ms, want about %d", n, hintTries/20/10)
	}
}

// An Init is a fixed size: junk that is shorter costs no search.
func TestShortInitCostsNoSearch(t *testing.T) {
	r, _, _ := manager(t)
	_, si, _ := manager(t)
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public()}})
	for n := range 200 {
		msg := junkInit(time.Now(), n)
		r.handle(msg[:initAuthExtra+1+n], anywhere, false, false)
		r.handle(append(msg, 0), anywhere, false, false)
	}
	if len(r.trials.sources) != 0 {
		t.Fatal("an Init of the wrong size was searched for")
	}
}

// Whichever of the two ends seals, and whatever the map says of the other,
// a pair exchanges as long as nobody is listed with what it hasn't got; and
// what comes sealed is answered sealed.
func TestSealedAndUnsealedClientsExchange(t *testing.T) {
	tagPairs(t)
	for _, tc := range []struct {
		name               string
		loOld, hiOld       bool // a client from before sealed frames
		loListed, hiListed bool // the map lists it with the capability
		sealed             bool // what the lower side starts goes sealed
	}{
		{"both, listed", false, false, true, true, true},
		{"both, the master passes nothing on", false, false, false, false, false},
		{"both, only the higher listed yet", false, false, false, true, true},
		{"both, only the lower listed yet", false, false, true, false, false},
		{"the higher is older", false, true, true, false, false},
		{"the lower is older", true, false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newSim(t)
			types := map[bool]int{}
			for _, x := range []struct {
				n, peer *simNode
				old, to bool
			}{{s.lo, s.hi, tc.loOld, tc.hiListed}, {s.hi, s.lo, tc.hiOld, tc.loListed}} {
				x.n.m.mu.Lock()
				x.n.m.unsealed = x.old
				p := x.n.m.peers[x.peer.st.WG].Peer
				x.n.m.mu.Unlock()
				p.Sealed = x.to
				x.n.m.SetPeers([]Peer{p})
				x.n.m.SetVia(func(to netip.AddrPort, f []byte) bool {
					types[isSealed(f)]++
					return x.n.q.via(to, f)
				})
			}
			s.establish()
			clear(types)
			if _, ok := s.run(5*time.Minute, nil); !ok || !s.agreed() {
				t.Fatal("the pair doesn't rotate")
			}
			if age := s.lo.now().Sub(s.lo.m.Established(s.hi.st.WG)); age > Rotate+RetryEvery {
				t.Fatalf("the PSK is %v old", age)
			}
			// (Only the lower side starts rotations; its form is the
			// exchange's.)
			if types[tc.sealed] == 0 || types[!tc.sealed] != 0 {
				t.Fatalf("%d frames sealed, %d in the clear; want all of them sealed: %v", types[true], types[false], tc.sealed)
			}
		})
	}
}

// A peer that went back to a client from before sealed frames, while the
// map still lists it, answers nothing until the map says so; then the pair
// goes on in the clear, well before the PSK ends.
func TestRolledBackPeerIsReachedOnceTheMapSaysSo(t *testing.T) {
	sealPairs(t)
	s := newSim(t)
	s.establish()
	s.hi.m.mu.Lock()
	s.hi.m.unsealed = true
	s.hi.m.mu.Unlock()
	s.run(Rotate+10*time.Second, nil)
	before, _ := s.lo.sink.last(s.hi.st.WG)
	s.lo.m.mu.Lock()
	p := s.lo.m.peers[s.hi.st.WG].Peer
	s.lo.m.mu.Unlock()
	p.Sealed = false
	s.lo.m.SetPeers([]Peer{p})
	took, ok := s.run(time.Minute, func() bool { psk, _ := s.lo.sink.last(s.hi.st.WG); return s.agreed() && psk != before })
	if !ok || took > 2*RetryEvery+time.Second {
		t.Fatalf("a new PSK %v after the map said so (%v)", took, ok)
	}
	if s.lo.m.FailedClosed(s.hi.st.WG) {
		t.Fatal("the tunnel failed closed meanwhile")
	}
}

// FuzzReceive: whatever arrives as a frame, in the clear or sealed, whole or
// not, nothing panics, and nothing nobody made comes out as sealed.
func FuzzReceive(f *testing.F) {
	k, _ := wireguard.GeneratePrivateKey(nil)
	st, _ := keyx.GenerateStatic(k.Public())
	m, err := newManager(st, netip.MustParseAddrPort("127.0.0.1:0"), func(wireguard.PublicKey, wireguard.PresharedKey, bool) {}, nil, time.Now)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(m.Close)
	m.manual = true
	if err := m.SetIdentity(k); err != nil {
		f.Fatal(err)
	}
	pk, _ := wireguard.GeneratePrivateKey(nil)
	m.SetPeers([]Peer{{WG: pk.Public(), SPK: st.Public(), Endpoints: []netip.AddrPort{anywhere}}})
	msg := junkInit(time.Now(), 1)
	for _, fr := range [][][]byte{(form{}).frames(msg), (form{large: true}).frames(forgedResp([8]byte{1})), (form{}).frames(make([]byte, keyx.ConfSize)),
		(form{large: true, keys: m.peers[pk.Public()].frames}).frames(msg)} {
		f.Add(bytes.Join(fr, []byte{0xff}), uint16(len(fr[0])), true)
	}
	f.Fuzz(func(t *testing.T, data []byte, size uint16, known bool) {
		from := anywhere
		if !known {
			from = netip.MustParseAddrPort("[2001:db8::7]:9")
		}
		for n := int(size)%1500 + 1; len(data) > 0; data = data[min(n, len(data)):] {
			msgs, how := m.receive(data[:min(n, len(data))], from, false)
			if how.keys != nil {
				t.Fatal("a frame nobody sealed was opened")
			}
			for _, msg := range msgs {
				m.handleForm(msg, from, false, how)
			}
		}
	})
}

func BenchmarkOpenFrame(b *testing.B) {
	k, _ := wireguard.GeneratePrivateKey(nil)
	st, _ := keyx.GenerateStatic(k.Public())
	m, err := newManager(st, netip.MustParseAddrPort("127.0.0.1:0"), func(wireguard.PublicKey, wireguard.PresharedKey, bool) {}, nil, time.Now)
	if err != nil {
		b.Fatal(err)
	}
	defer m.Close()
	m.SetIdentity(k)
	var peers []Peer
	for range 500 {
		pk, _ := wireguard.GeneratePrivateKey(nil)
		peers = append(peers, Peer{WG: pk.Public(), SPK: st.Public()})
	}
	junk := make([]byte, sealedOverhead+sealedFragPayload)
	copy(junk, "SQ\x02")
	junk[3+msgIDSize] = 0x03
	init := junkInit(time.Now(), 1)
	for _, n := range []int{20, 500} {
		m.SetPeers(peers[:n])
		all := *m.allPeers.Load()
		b.Run("junk sealed frame, "+map[int]string{20: "20", 500: "500"}[n]+" peers", func(b *testing.B) {
			for range b.N {
				m.hints = hintBudget{}
				m.openFrame(junk, anywhere, false)
			}
		})
		b.Run("junk Init in the clear, "+map[int]string{20: "20", 500: "500"}[n]+" peers", func(b *testing.B) {
			for range b.N {
				m.trials = trialBudget{}
				m.openInit(init, anywhere, false, nil)
			}
		})
		if n == 20 {
			b.Run("seal an Init", func(b *testing.B) {
				how := form{large: true, keys: all[0].frames}
				for range b.N {
					how.frames(init)
				}
			})
		}
	}
}
