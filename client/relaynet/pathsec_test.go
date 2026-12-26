// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bytes"
	"context"
	"math"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// What a hostile peer, or somebody on the way, can do with tests of routes.

// mayTest has n take tests from the peers f allows, at any address.
func (n *punchNode) mayTest(f func(Key) bool) {
	n.sock.SetCallFilter(func(a []netip.AddrPort) []netip.AddrPort { return a })
	n.sock.SetPathPolicy(f)
}

// secMsg seals m as r's, dated at.
func secMsg(t *testing.T, r *rawPeer, n *punchNode, at time.Time, m relayproto.PathMsg) []byte {
	t.Helper()
	key := r.punchKey(n.key)
	b, err := relayproto.SealPathMsg(relayproto.PathKey(key, r.key), relayproto.PunchTag(key, relayproto.PunchEpochOf(at), r.key), uint64(at.UnixMilli()), m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func secUDP(t *testing.T) (*net.UDPConn, netip.AddrPort) {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadBuffer(4 << 20)
	t.Cleanup(func() { c.Close() })
	return c, c.LocalAddr().(*net.UDPAddr).AddrPort()
}

// secCount counts the PathData that reaches c.
func secCount(c *net.UDPConn) *atomic.Int64 {
	var got atomic.Int64
	go func() {
		b := make([]byte, 2048)
		for {
			n, _, err := c.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			if relayproto.Type(b[:n]) == relayproto.TypePathData {
				got.Add(int64(n))
			}
		}
	}()
	return &got
}

// secLies sends reports that nothing backs, from c, for d.
func secLies(t *testing.T, c *net.UDPConn, r *rawPeer, n *punchNode, id uint64, d time.Duration) (sent int) {
	at := time.Now()
	for i := uint64(1); time.Since(at) < d; i++ {
		// 20 ms and 25 MB more each time, nothing lost.
		m := relayproto.PathMsg{Kind: relayproto.PathReport, ID: id, Packets: i * 20000, Seq: i * 20000, Micros: i * 20000}
		c.WriteToUDPAddrPort(secMsg(t, r, n, at.Add(time.Duration(i)*time.Millisecond), m), n.addr)
		sent++
		time.Sleep(5 * time.Millisecond)
	}
	return sent
}

func secVictim(t *testing.T, reportsFromVictim bool) {
	n, r := newPunchNode(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
	n.mayTest(func(Key) bool { return true })
	v, _ := secUDP(t) // a third party; sending from it stands for writing its address as the source
	got := secCount(v)
	v.WriteToUDPAddrPort(secMsg(t, r, n, time.Now(), relayproto.PathMsg{Kind: relayproto.PathAsk, Down: true, ID: 7, Millis: 1000}), n.addr)
	from := r.udp
	if reportsFromVictim {
		from = v
	}
	k := secLies(t, from, r, n, 7, 1100*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	t.Logf("the victim got %d MB in 1 s for 1 ask and %d reports (%d bytes)", got.Load()/1e6, k, (k+1)*93)
	if got.Load() > 0 {
		t.Errorf("a node was made to send %d bytes at an address that never answered", got.Load())
	}
}

func TestPathVictimReportsFromElsewhere(t *testing.T) { secVictim(t, false) }
func TestPathVictimReportsSpoofedToo(t *testing.T)    { secVictim(t, true) }

// What a node sends for others' tests over routes that may cost money ends for
// the day, for one peer and for all of them.
func TestPathDailyBudget(t *testing.T) {
	n, r := newPunchNode(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
	n.mayTest(func(Key) bool { return true })
	ts := &n.sock.tests
	now := time.Now()
	ts.mu.Lock()
	v := &ts.routed
	if got := v.left(r.key, now); got != servedDayRouted {
		t.Errorf("%d left at first", got)
	}
	v.add(r.key, servedDayRouted-servedLeast+1, now)
	ts.mu.Unlock()
	m, err := relayproto.OpenPathMsg(r.answer(n, secMsg(t, r, n, time.Now(), relayproto.PathMsg{Kind: relayproto.PathAsk, Down: true, ID: 1, Millis: 1})), relayproto.PathKey(r.punchKey(n.key), n.key))
	if err != nil || m.Code != relayproto.PathSpent {
		t.Errorf("with the day's data gone: %+v, %v", m, err)
	}
	ts.mu.Lock()
	if got := v.left(Key{9}, now); got != servedDayRouted {
		t.Errorf("another peer has %d left", got)
	}
	v.add(Key{8}, servedDayRouted, now)
	v.add(Key{8}, servedDayRouted, now) // (more than there was)
	if got := v.left(Key{9}, now); got != 0 {
		t.Errorf("another peer has %d left after all is gone", got)
	}
	if got := v.left(r.key, now.Add(24*time.Hour)); got != servedDayRouted {
		t.Errorf("%d left the next day", got)
	}
	ts.mu.Unlock()
	if near, _ := n.sock.account(r.addr.Addr()); near != v {
		t.Error("an address on no network of this node's is counted as near")
	}
	// What stays on a network of its own is counted apart.
	n.paths.SetLocal(Local{Subnets: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24"), netip.MustParsePrefix("203.0.113.0/24")}})
	for a, want := range map[string]bool{"10.1.0.7": true, "10.2.0.7": false, "203.0.113.7": false} {
		if n.sock.onLink(netip.MustParseAddr(a)) != want {
			t.Errorf("onLink(%s) = %v", a, !want)
		}
	}
	if near, most := n.sock.account(netip.MustParseAddr("10.1.0.7")); near != &ts.near || most != maxPathBytes || near.one != servedDayNear || near.most != servedDayNearAll {
		t.Error("a near address is not counted as near")
	}
}

// Every number of a report has to be one that can be true, and its token the
// one that only what arrived can have told.
func TestPathReportsAreChecked(t *testing.T) {
	now := time.Now()
	good := relayproto.PathMsg{Kind: relayproto.PathReport, Packets: 40, Seq: 50, Micros: 100_000}
	mk := func() *blastPace {
		p := &blastPace{tokens: newBlastTokens(), salt: 5, begun: now.Add(-time.Second), rate: blastStart}
		for salt, want := range map[uint64]bool{0: false, 4: false, 5: true} {
			if got := p.take(pathMsg{relayproto.PathMsg{Kind: relayproto.PathReport, Token: salt}, now}, 0); got != want {
				t.Errorf("salt %d: taken %v", salt, got)
			}
		}
		first := relayproto.PathMsg{Kind: relayproto.PathReport, Packets: 10, Seq: 12, Micros: 50_000, Token: p.tokens.of(12)}
		if !p.take(pathMsg{first, now}, 60) {
			t.Fatal("a good report is refused")
		}
		return p
	}
	for name, change := range map[string]func(*relayproto.PathMsg){
		"good":               func(*relayproto.PathMsg) {},
		"another's token":    func(m *relayproto.PathMsg) { m.Token++ },
		"never sent":         func(m *relayproto.PathMsg) { m.Seq = 61 },
		"more than sent":     func(m *relayproto.PathMsg) { m.Packets = 51 },
		"fewer than before":  func(m *relayproto.PathMsg) { m.Packets = 9 },
		"earlier than sent":  func(m *relayproto.PathMsg) { m.Seq, m.Packets = 11, 11 },
		"time goes back":     func(m *relayproto.PathMsg) { m.Micros = 1 },
		"salt too late":      func(m *relayproto.PathMsg) { *m = relayproto.PathMsg{Kind: relayproto.PathReport, Token: 5} },
		"longer than it ran": func(m *relayproto.PathMsg) { m.Micros = 2_000_000 },
	} {
		p := mk()
		m := good
		m.Token = p.tokens.of(m.Seq)
		change(&m)
		if got := p.take(pathMsg{m, now}, 60); got != (name == "good") {
			t.Errorf("%s: taken %v", name, got)
		}
	}
}

// Nothing is said to an address that a test must not go to.
func TestPathKeepsOutOfTheTunnel(t *testing.T) {
	n, r := newPunchNode(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
	n.mayTest(func(Key) bool { return true })
	n.sock.SetCallFilter(func([]netip.AddrPort) []netip.AddrPort { return nil })
	for _, k := range []byte{relayproto.PathPing, relayproto.PathAsk} {
		if b := r.answer(n, secMsg(t, r, n, time.Now(), relayproto.PathMsg{Kind: k, ID: 1, Down: true, Millis: 100})); b != nil {
			t.Errorf("kind %d is answered", k)
		}
	}
}

// A refused peer that knows a test's id (it is in clear in every PathData)
// takes part in it.
func TestPathRefusedPeerJoins(t *testing.T) {
	n, good, bad := newPunchNode(t), newRawPeer(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{good.key: {good.addr}, bad.key: {bad.addr}})
	n.mayTest(func(k Key) bool { return k == good.key })
	got := secCount(good.udp)
	good.udp.WriteToUDPAddrPort(secMsg(t, good, n, time.Now(), relayproto.PathMsg{Kind: relayproto.PathAsk, Down: true, ID: 9, Millis: 1000}), n.addr)
	time.Sleep(20 * time.Millisecond)
	a := bad.answer(n, secMsg(t, bad, n, time.Now(), relayproto.PathMsg{Kind: relayproto.PathAsk, ID: 9}))
	if m, err := relayproto.OpenPathMsg(a, relayproto.PathKey(bad.punchKey(n.key), n.key)); err == nil && m.Code != relayproto.PathRefused {
		t.Errorf("a refused peer's ask was answered with code %d", m.Code)
	}
	secLies(t, bad.udp, bad, n, 9, 500*time.Millisecond)
	if got.Load() > 0 {
		t.Errorf("a refused peer's reports had %d MB sent at another peer", got.Load()/1e6)
	}
}

// A refused peer's asks are answered without a pace.
func TestPathRefusedAsksUnpaced(t *testing.T) {
	n, r := newPunchNode(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
	n.mayTest(func(Key) bool { return false })
	var got atomic.Int64
	go func() {
		b := make([]byte, 2048)
		for {
			if _, _, err := r.udp.ReadFromUDPAddrPort(b); err != nil {
				return
			}
			got.Add(1)
		}
	}()
	at := time.Now()
	for i := range 2000 {
		r.udp.WriteToUDPAddrPort(secMsg(t, r, n, at.Add(time.Duration(i-1000)*time.Millisecond), relayproto.PathMsg{Kind: relayproto.PathAsk, ID: uint64(i)}), n.addr)
		if i%50 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	time.Sleep(200 * time.Millisecond)
	t.Logf("%d answers in %v", got.Load(), time.Since(at))
	if got.Load() > 200 {
		t.Errorf("a refused peer drew %d answers", got.Load())
	}
}

// A peer keeps the one slot, so this node's user and other peers can't test.
func TestPathSlotIsHeld(t *testing.T) {
	n, r := newPunchNode(t), newRawPeer(t)
	other := newPunchNode(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}, other.key: {other.addr}})
	other.paths.SetPeers(map[Key][]netip.AddrPort{n.key: {n.addr}})
	n.mayTest(func(Key) bool { return true })
	other.mayTest(func(Key) bool { return true })
	stop := time.Now().Add(6 * time.Second)
	go func() { // asks to send, then a datagram now and then
		for id := uint64(100); time.Now().Before(stop); id++ {
			r.udp.WriteToUDPAddrPort(secMsg(t, r, n, time.Now(), relayproto.PathMsg{Kind: relayproto.PathAsk, ID: id, Millis: 5000}), n.addr)
			d, _ := relayproto.NewPathData(relayproto.PathTestKey(relayproto.PathKey(r.punchKey(n.key), r.key), id, 0), id)
			for s := uint64(1); s < 24; s++ {
				r.udp.WriteToUDPAddrPort(d.Seal(nil, s, 0), n.addr)
				time.Sleep(300 * time.Millisecond)
			}
		}
	}()
	time.Sleep(50 * time.Millisecond)
	tries, busy := 0, 0
	for time.Now().Before(stop.Add(-200 * time.Millisecond)) {
		tries++
		if _, err := n.sock.TestRoute(context.Background(), other.key, other.addr, 0); err == errPathThisBusy {
			busy++
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("%d of %d of the node's own tests were refused; the peer spent 1 ask of %d", busy, tries, askBurst)
	if busy == tries {
		t.Error("a peer kept this node's user from testing for as long as it liked")
	}
}

// Copies of one datagram count as so many.
func TestPathCopiesCount(t *testing.T) {
	n, r := newPunchNode(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
	n.mayTest(func(Key) bool { return true })
	r.udp.WriteToUDPAddrPort(secMsg(t, r, n, time.Now(), relayproto.PathMsg{Kind: relayproto.PathAsk, ID: 5, Millis: 1000}), n.addr)
	time.Sleep(30 * time.Millisecond)
	d, _ := relayproto.NewPathData(relayproto.PathTestKey(relayproto.PathKey(r.punchKey(n.key), r.key), 5, 0), 5)
	b := d.Seal(nil, 1, 0)
	for range 100 {
		r.udp.WriteToUDPAddrPort(b, n.addr)
	}
	time.Sleep(30 * time.Millisecond)
	n.sock.tests.mu.Lock()
	defer n.sock.tests.mu.Unlock()
	if k := n.sock.tests.sink; k != nil && k.packets > 1 {
		t.Errorf("one datagram copied 100 times counts as %d (seq %d)", k.packets, k.seq)
	}
}

// An id used again: the same key and the same nonces.
func TestPathSameIDSameKey(t *testing.T) {
	n, r := newPunchNode(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
	n.mayTest(func(Key) bool { return true })
	var frames [2][]byte
	for i := range frames {
		r.udp.WriteToUDPAddrPort(secMsg(t, r, n, time.Now(), relayproto.PathMsg{Kind: relayproto.PathAsk, Down: true, ID: 3, Millis: 200}), n.addr)
		b := make([]byte, 2048)
		for {
			r.udp.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
			m, _, err := r.udp.ReadFromUDPAddrPort(b)
			if err != nil {
				break
			}
			if a, err := relayproto.OpenPathMsg(b[:m], relayproto.PathKey(r.punchKey(n.key), n.key)); err == nil && a.Kind == relayproto.PathAnswer {
				r.udp.WriteToUDPAddrPort(secMsg(t, r, n, time.Now().Add(5*time.Millisecond), relayproto.PathMsg{Kind: relayproto.PathReport, ID: 3, Token: a.Token}), n.addr)
			}
			if relayproto.Type(b[:m]) == relayproto.TypePathData && frames[i] == nil {
				frames[i] = bytes.Clone(b[:m])
			}
		}
	}
	if frames[0] == nil || frames[1] == nil {
		t.Fatal("no data for one who showed the salt")
	}
	if bytes.Equal(frames[0], frames[1]) {
		t.Error("two tests sent the same sealed frame: key and nonces were used twice")
	}
}

// Numbers no honest peer sends.
func TestPathHostileNumbers(t *testing.T) {
	n, r := newPunchNode(t), newRawPeer(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
	n.mayTest(func(Key) bool { return true })
	const top = math.MaxUint64
	at := time.Now()
	r.udp.WriteToUDPAddrPort(secMsg(t, r, n, at, relayproto.PathMsg{Kind: relayproto.PathAsk, Down: true, ID: 1, Millis: 65535}), n.addr)
	for i, m := range []relayproto.PathMsg{{Packets: top, Token: 1, Seq: 0, Micros: top}, {Packets: 0, Token: 2, Seq: top, Micros: 0}, {Packets: 1, Token: top, Seq: 1, Micros: top}, {Seq: top, Packets: top, Micros: top}, {}} {
		m.Kind, m.ID = relayproto.PathReport, 1
		r.udp.WriteToUDPAddrPort(secMsg(t, r, n, at.Add(time.Duration(i+1)*time.Millisecond), m), n.addr)
	}
	begun := time.Now()
	for {
		time.Sleep(20 * time.Millisecond)
		n.sock.tests.mu.Lock()
		s := n.sock.tests.serving
		n.sock.tests.mu.Unlock()
		if !s {
			break
		}
		if time.Since(begun) > MaxPathTest+3*time.Second {
			t.Fatal("the test never ended")
		}
	}
	t.Logf("over after %v", time.Since(begun))
	for _, m := range [][]pathMark{{{-5, 1}, {math.MinInt64, top}}, {{0, 0}, {1, top}}, {{math.MaxInt64, 1}, {math.MinInt64, 2}}} {
		if v := pathRate(m); math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			t.Errorf("rate %v of %v", v, m)
		}
	}
}

func BenchmarkPathPathDataOpen(b *testing.B) {
	key := make([]byte, 32)
	d, _ := relayproto.NewPathData(key, 1)
	f := d.Seal(nil, 1, 0)
	b.SetBytes(int64(len(f)))
	for b.Loop() {
		d.Open(f)
	}
}

// An ask recorded before a restart is taken again after it.
func TestPathAskAfterRestart(t *testing.T) {
	r, v := newRawPeer(t), newRawPeer(t)
	n := newPunchNode(t)
	n.paths.SetPeers(map[Key][]netip.AddrPort{r.key: {r.addr}})
	n.mayTest(func(Key) bool { return true })
	ask := secMsg(t, r, n, time.Now(), relayproto.PathMsg{Kind: relayproto.PathAsk, Down: true, ID: 8, Millis: 1000})
	n.sock.handlePathMsg(ask, r.addr)
	time.Sleep(700 * time.Millisecond)
	// The restart: the same keys, nothing remembered.
	c, _ := secUDP(t)
	again := &punchNode{sock: NewSock(c, n.priv), key: n.key}
	t.Cleanup(func() { again.sock.Close() })
	again.sock.SetRelay(nil, n.paths)
	time.Sleep(5 * time.Millisecond)
	again.mayTest(func(Key) bool { return true })
	got := secCount(v.udp)
	again.sock.handlePathMsg(ask, v.addr) // the copy, with another source
	time.Sleep(700 * time.Millisecond)
	if got.Load() > 0 {
		t.Errorf("a copy of an old ask of %d bytes had %d bytes sent to another address", len(ask), got.Load())
	}
}

// What a datagram costs the socket's one reader.
func benchReader(b *testing.B, f func(d *relayproto.PathData) []byte) {
	c, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	s := NewSock(c, [32]byte{1})
	defer s.Close()
	go func() {
		p := make([]byte, 2048)
		for {
			if _, _, err := s.ReadFromUDPAddrPort(p); err != nil {
				return
			}
		}
	}()
	key := make([]byte, 32)
	mine, _ := relayproto.NewPathData(key, 1)
	s.tests.sink = &pathSink{id: 1, data: mine}
	d, _ := relayproto.NewPathData(key, 1)
	p := f(d)
	from := netip.MustParseAddrPort("127.0.0.1:9")
	for b.Loop() {
		s.received(p, from)
	}
}

func BenchmarkPathReaderPathData(b *testing.B) {
	benchReader(b, func(d *relayproto.PathData) []byte { return d.Seal(nil, 1, 0) })
}

func BenchmarkPathReaderWireGuard(b *testing.B) {
	benchReader(b, func(*relayproto.PathData) []byte {
		return append([]byte{4, 0, 0, 0}, make([]byte, relayproto.PathDataLen-4)...)
	})
}
