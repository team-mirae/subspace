// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

type sink struct {
	mu   sync.Mutex
	psks map[wireguard.PublicKey][]wireguard.PresharedKey
}

func (s *sink) install(k wireguard.PublicKey, psk wireguard.PresharedKey, _ bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.psks[k] = append(s.psks[k], psk)
}

func (s *sink) last(k wireguard.PublicKey) (wireguard.PresharedKey, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.psks[k]
	if len(l) == 0 {
		return wireguard.PresharedKey{}, 0
	}
	return l[len(l)-1], len(l)
}

// manager starts a manager with a new identity (its WireGuard key
// authenticates its Inits).
func manager(t *testing.T, clock ...func() time.Time) (*Manager, *keyx.Static, *sink) {
	k, _ := wireguard.GeneratePrivateKey(nil)
	return managerFor(t, k, clock...)
}

func managerFor(t *testing.T, k wireguard.PrivateKey, clock ...func() time.Time) (*Manager, *keyx.Static, *sink) {
	st, _ := keyx.GenerateStatic(k.Public())
	s := &sink{psks: map[wireguard.PublicKey][]wireguard.PresharedKey{}}
	now := time.Now
	if len(clock) > 0 {
		now = clock[0]
	}
	m, err := newManager(st, netip.MustParseAddrPort("127.0.0.1:0"), s.install, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	if err := m.SetIdentity(k); err != nil {
		t.Fatal(err)
	}
	remember(t, m)
	return m, st, s
}

// sealedInit is a fresh authenticated Init from i for r, as i would send it
// (an Init2 where the harnesses' pairs use the tag).
func sealedInit(t *testing.T, i *Manager, r *keyx.Static) []byte {
	t.Helper()
	initiate := i.static.Initiate
	if allTagged {
		initiate = i.static.Initiate2
	}
	init, _, err := initiate(r.WG, r.Public())
	if err != nil {
		t.Fatal(err)
	}
	i.mu.Lock()
	key := i.initKey(r.WG)
	i.mu.Unlock()
	return i.sealInit(key, init)
}

func ep(m *Manager) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), m.Port())
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func TestBothSidesAgree(t *testing.T) {
	a, sa, ka := manager(t)
	b, sb, kb := manager(t)
	// Each knows the other (as from the signed map), both with endpoints:
	// both start an exchange at once; the tie-break must still give one PSK.
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}}})
	b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public(), Endpoints: []netip.AddrPort{ep(a)}}})
	waitFor(t, func() bool {
		pa, na := ka.last(sb.WG)
		pb, nb := kb.last(sa.WG)
		return na > 0 && nb > 0 && pa == pb
	})
	if a.Established(sb.WG).IsZero() || b.Established(sa.WG).IsZero() {
		t.Fatal("not marked established")
	}
}

func TestOneSidedEndpoint(t *testing.T) {
	// Only a knows where b is (b is behind NAT from a's view and vice
	// versa): b learns a's address from a's init and answers there.
	a, sa, ka := manager(t)
	b, sb, kb := manager(t)
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}}})
	b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public()}})
	waitFor(t, func() bool {
		pa, na := ka.last(sb.WG)
		pb, nb := kb.last(sa.WG)
		return na > 0 && nb > 0 && pa == pb && !pa.IsZero()
	})
}

func TestRotationAndExpiry(t *testing.T) {
	clock := time.Now()
	var mu sync.Mutex
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	a, sa, ka := manager(t, now)
	b, sb, _ := manager(t, now)
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}}})
	b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public(), Endpoints: []netip.AddrPort{ep(a)}}})
	waitFor(t, func() bool { _, n := ka.last(sb.WG); return n > 0 })
	first, n0 := ka.last(sb.WG)
	// After the rotation interval the designated initiator rekeys. (The
	// managers sleep until something is due by the clock they were given;
	// a test that moves that clock runs their timer pass itself.)
	mu.Lock()
	clock = clock.Add(Rotate + RetryEvery)
	mu.Unlock()
	a.tick()
	b.tick()
	waitFor(t, func() bool { p, n := ka.last(sb.WG); return n > n0 && p != first })

	// b goes away: after MaxPSKAge a installs a random PSK (fail closed).
	b.Close()
	_, n1 := ka.last(sb.WG)
	mu.Lock()
	clock = clock.Add(MaxPSKAge + time.Minute)
	mu.Unlock()
	a.tick()
	waitFor(t, func() bool { _, n := ka.last(sb.WG); return n > n1 })
	if !a.Established(sb.WG).IsZero() {
		t.Fatal("expired PSK still marked established")
	}
}

func TestUnknownPeerIgnored(t *testing.T) {
	a, sa, ka := manager(t)
	b, sb, kb := manager(t)
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}}})
	b.SetPeers(nil) // b doesn't know a
	time.Sleep(1500 * time.Millisecond)
	if _, n := kb.last(sa.WG); n != 0 {
		t.Fatal("b installed a PSK for an unknown peer")
	}
	if _, n := ka.last(sb.WG); n != 0 {
		t.Fatal("a completed an exchange b refused")
	}
}

// capture records every datagram sent to it.
type capture struct {
	conn *net.UDPConn
	mu   sync.Mutex
	got  [][]byte
}

func newCapture(t *testing.T) *capture {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	cp := &capture{conn: c}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, _, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			cp.mu.Lock()
			cp.got = append(cp.got, append([]byte(nil), buf[:n]...))
			cp.mu.Unlock()
		}
	}()
	t.Cleanup(func() { c.Close() })
	return cp
}

func (c *capture) addr() netip.AddrPort { return c.conn.LocalAddr().(*net.UDPAddr).AddrPort() }

var frameID atomic.Uint32

// The number of frames an Init (with its MAC) and a response take, at the
// size every client takes and at the larger one.
var (
	initFrags      = fragCount(keyx.InitSize+initAuthExtra, fragPayload)
	respFrags      = fragCount(keyx.RespSize, fragPayload)
	largeInitFrags = fragCount(keyx.InitSize+initAuthExtra, largeFragPayload)
	largeRespFrags = fragCount(keyx.RespSize, largeFragPayload)
)

// frames splits msg into PQ frames as Manager.send does, with a message id
// of its own.
func frames(msg []byte) [][]byte {
	id := binary.BigEndian.AppendUint32(nil, 0x09000000+frameID.Add(1))
	count := (len(msg) + fragPayload - 1) / fragPayload
	var out [][]byte
	for i := 0; i < count; i++ {
		f := append([]byte{'S', 'Q', 1}, id...)
		f = append(f, byte(i), byte(count))
		out = append(out, append(f, msg[i*fragPayload:min((i+1)*fragPayload, len(msg))]...))
	}
	return out
}

// forgedResp is a well-formed response under sid that nobody made: it
// fails only its tag check, after the decapsulations.
func forgedResp(sid [8]byte) []byte {
	msg := make([]byte, keyx.RespSize)
	msg[0] = keyx.TypeResp
	binary.BigEndian.PutUint16(msg[1:], uint16(keyx.DefaultSuite))
	copy(msg[3:], sid[:]) // type, suite id, session id
	if got, ok := keyx.SessionOf(msg); !ok || got != sid {
		panic("forgedResp: the session id is not where keyx reads it")
	}
	return msg
}

func sendTo(t *testing.T, from *net.UDPConn, to netip.AddrPort, msg []byte) {
	for _, f := range frames(msg) {
		if _, err := from.WriteToUDPAddrPort(f, to); err != nil {
			t.Fatal(err)
		}
	}
}

// Finding 1: a replayed Init must not change the responder's PSK: v2
// installs only after the initiator's InitConf.
func TestReplayedInitChangesNothing(t *testing.T) {
	r, sr, kr := manager(t)
	i, si, _ := manager(t)
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public()}}) // no endpoints: r won't initiate
	init := sealedInit(t, i, sr)
	attacker := newCapture(t)
	for n := 0; n < 3; n++ {
		sendTo(t, attacker.conn, ep(r), init) // replay, from anywhere
		time.Sleep(1100 * time.Millisecond)   // past the per-peer limit
	}
	if _, n := kr.last(si.WG); n != 0 {
		t.Fatalf("responder installed %d PSKs from a replayed Init", n)
	}
	if !r.Established(si.WG).IsZero() {
		t.Fatal("replayed Init marked the peer established")
	}
	r.mu.Lock()
	awaiting := len(r.peers[si.WG].awaiting)
	r.mu.Unlock()
	if awaiting != 1 {
		t.Fatalf("a replayed Init was answered anew: %d exchanges pending", awaiting)
	}
	// The removed v1 Init (type 1) is not an Init any more.
	v1 := bytes.Clone(init[initAuthExtra:])
	v1[0] = 1
	sendTo(t, attacker.conn, ep(r), v1)
	time.Sleep(300 * time.Millisecond)
	if _, n := kr.last(si.WG); n != 0 {
		t.Fatal("a v1 Init installed a PSK")
	}
}

// Findings #47: an Init without the MAC, which clients older than v0.3.0
// sent, is not answered: whatever the caller says about the peer's version.
// Anyone could send one, and each cost ML-KEM work and the peer's slot.
func TestUnauthenticatedInitRefused(t *testing.T) {
	r, sr, kr := manager(t)
	_, si, _ := manager(t)
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public(), AuthInit: false}})
	init, _, err := si.Initiate(sr.WG, sr.Public())
	if err != nil {
		t.Fatal(err)
	}
	sender := newCapture(t)
	sendTo(t, sender.conn, ep(r), init)
	// The same Init handed straight to the handler gets no further.
	r.handle(init, sender.addr(), false, false)
	time.Sleep(300 * time.Millisecond)
	r.mu.Lock()
	st := r.peers[si.WG]
	awaiting, lastInit := len(st.awaiting), st.lastInit
	r.mu.Unlock()
	if awaiting != 0 || !lastInit.IsZero() {
		t.Fatalf("an unauthenticated Init was processed (%d exchanges pending, slot used: %v)", awaiting, !lastInit.IsZero())
	}
	sender.mu.Lock()
	answers := len(sender.got)
	sender.mu.Unlock()
	if answers != 0 {
		t.Fatalf("an unauthenticated Init was answered with %d frames", answers)
	}
	if _, n := kr.last(si.WG); n != 0 {
		t.Fatal("an unauthenticated Init installed a PSK")
	}
}

// Finding 2: a forged response with the right session id doesn't cancel
// the initiator's exchange.
func TestForgedResponseDoesNotCancel(t *testing.T) {
	i, _, ki := manager(t)
	responder := newCapture(t) // stands in for R: records the Init
	_, sr, _ := manager(t)
	i.SetPeers([]Peer{{WG: sr.WG, SPK: sr.Public(), Endpoints: []netip.AddrPort{responder.addr()}}})
	waitFor(t, func() bool { responder.mu.Lock(); defer responder.mu.Unlock(); return len(responder.got) >= initFrags })
	i.mu.Lock()
	pend := i.peers[sr.WG].pending
	i.mu.Unlock()
	if pend == nil {
		t.Fatal("no pending exchange")
	}
	forged := forgedResp(pend.SessionID)
	sendTo(t, responder.conn, ep(i), forged)
	time.Sleep(300 * time.Millisecond)
	i.mu.Lock()
	still := i.peers[sr.WG].pending == pend
	i.mu.Unlock()
	if !still {
		t.Fatal("a forged response cancelled the pending exchange")
	}
	if _, n := ki.last(sr.WG); n != 0 {
		t.Fatal("forged response installed a PSK")
	}
}

// junkFirst is the first fragment of an Init that will never be completed,
// with message id n.
func junkFirst(n int) []byte {
	msg := make([]byte, keyx.InitSize+initAuthExtra)
	msg[0] = TypeInitAuth
	f := frames(msg)[0]
	f[3], f[4], f[5] = byte(n), byte(n>>8), byte(n>>16)
	return f
}

// Finding 3: a flood of first fragments from one source can't block
// reassembly for others.
func TestFragmentFloodDoesNotBlockOthers(t *testing.T) {
	m, _, _ := manager(t)
	now := time.Now()
	flood := netip.MustParseAddrPort("192.0.2.66:4000")
	for n := 0; n < 1000; n++ {
		m.frags.assemble(junkFirst(n), flood, false, now)
	}
	if _, perSrc := m.frags.size(flood.Addr()); perSrc > maxFragsPerSrc {
		t.Fatalf("one source holds %d reassemblies", perSrc)
	}
	msg := make([]byte, keyx.InitSize+initAuthExtra)
	msg[0] = TypeInitAuth
	honest := netip.MustParseAddrPort("192.0.2.7:4000")
	var got []byte
	for _, f := range frames(msg) {
		if out := m.frags.assemble(f, honest, false, now); out != nil {
			got = out
		}
	}
	if len(got) != len(msg) {
		t.Fatal("an honest message didn't reassemble")
	}
	// A wrong fragment count for the type is refused (an Init comes in
	// initFrags or largeInitFrags, an InitConf in one).
	for _, bad := range [][]byte{junkFirst(1), junkFirst(2)} {
		bad[8] = 1
		if bad[frameHeader] = keyx.TypeConf; len(bad) > 0 {
			bad[8] = 3
		}
		if m.frags.assemble(bad, honest, false, now) != nil {
			t.Fatal("wrong fragment count accepted")
		}
	}
	one := junkFirst(3)
	one[8] = 1
	if m.frags.assemble(one, honest, false, now) != nil {
		t.Fatal("an Init in one fragment accepted")
	}
	if total, _ := m.frags.size(honest.Addr()); total > maxFragsPerSrc {
		t.Fatalf("a refused fragment was kept: %d in assembly", total)
	}
}

// Findings #98: the per-source limit counted address and port, so one host
// filled the whole table from changing ports, and a real peer's message
// was pushed out between its fragments. A source is an address now (an
// IPv6 /64), and each relayed peer counts for itself.
func TestOneHostCannotFillReassembly(t *testing.T) {
	m, _, _ := manager(t)
	now := time.Now()
	msg := make([]byte, keyx.InitSize+initAuthExtra)
	msg[0] = TypeInitAuth
	peer := netip.MustParseAddrPort("192.0.2.7:41821")
	parts := frames(msg)
	if m.frags.assemble(parts[0], peer, false, now) != nil {
		t.Fatal("complete after one fragment")
	}
	// One IPv4 host from 2000 ports, one IPv6 /64 from 2000 addresses.
	for n := 0; n < 2000; n++ {
		m.frags.assemble(junkFirst(n), netip.AddrPortFrom(netip.MustParseAddr("203.0.113.9"), uint16(1024+n)), false, now)
		a := netip.MustParseAddr("2001:db8:1:2::").As16()
		a[14], a[15] = byte(n>>8), byte(n)
		m.frags.assemble(junkFirst(n), netip.AddrPortFrom(netip.AddrFrom16(a), 4000), false, now)
	}
	total, v4 := m.frags.size(netip.MustParseAddr("203.0.113.9"))
	_, v6 := m.frags.size(netip.MustParseAddr("2001:db8:1:2::"))
	if v4 > maxFragsPerSrc || v6 > maxFragsPerSrc || total > 1+2*maxFragsPerSrc {
		t.Fatalf("in assembly: %d for the IPv4 host, %d for the IPv6 /64, %d in all", v4, v6, total)
	}
	// The peer's message, started before the flood, still completes.
	var got []byte
	for _, f := range parts[1:] {
		if out := m.frags.assemble(f, peer, false, now); out != nil {
			got = out
		}
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("a peer's message was pushed out of assembly by one flooding host")
	}
	// Relayed peers come from virtual addresses in one /64: each counts on
	// its own, so one of them can't push the others out.
	virt := func(i int) netip.AddrPort {
		a := netip.MustParseAddr("fd73:7562:7370::").As16()
		a[15] = byte(i)
		return netip.AddrPortFrom(netip.AddrFrom16(a), 2)
	}
	if m.frags.assemble(parts[0], virt(1), true, now) != nil {
		t.Fatal("complete after one fragment")
	}
	for n := 0; n < 100; n++ {
		m.frags.assemble(junkFirst(5000+n), virt(2), true, now)
	}
	got = nil
	for _, f := range parts[1:] {
		if out := m.frags.assemble(f, virt(1), true, now); out != nil {
			got = out
		}
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("one relayed peer pushed another's message out of assembly")
	}
	// What is left expires.
	m.frags.assemble(junkFirst(9999), peer, false, now.Add(reassemblyTTL+time.Second))
	if total, _ := m.frags.size(peer.Addr()); total != 1 {
		t.Fatalf("%d messages in assembly after their time", total)
	}
}

// A flood of junk fragments allocates nothing once the table is full (the
// entry it pushes out is used again), and takes no walk of the table.
func BenchmarkJunkFragment(b *testing.B) {
	var tab fragTable
	now := time.Now()
	from := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 4000)
	}
	for i := 0; i < 2*maxFrags; i++ {
		tab.assemble(junkFirst(i), from(i), false, now)
	}
	f := junkFirst(0)
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		i++
		f[3], f[4], f[5] = byte(i), byte(i>>8), byte(i>>16)
		tab.assemble(f, from(i%4096), false, now)
	}
}

// Finding 5: a changed static key fails closed at once.
func TestKeyChangeFailsClosed(t *testing.T) {
	a, sa, ka := manager(t)
	b, sb, _ := manager(t)
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}}})
	b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public(), Endpoints: []netip.AddrPort{ep(a)}}})
	waitFor(t, func() bool { _, n := ka.last(sb.WG); return n > 0 })
	good, n0 := ka.last(sb.WG)
	other, _ := keyx.GenerateStatic(sb.WG)
	a.SetPeers([]Peer{{WG: sb.WG, SPK: other.Public()}}) // no endpoints: no new exchange
	waitFor(t, func() bool { _, n := ka.last(sb.WG); return n > n0 })
	if p, _ := ka.last(sb.WG); p == good {
		t.Fatal("old PSK kept after the static key changed")
	}
}

// managerWithIdentity is manager() that also returns the WireGuard key.
func managerWithIdentity(t *testing.T) (*Manager, *keyx.Static, *sink, wireguard.PrivateKey) {
	k, _ := wireguard.GeneratePrivateKey(nil)
	m, st, s := managerFor(t, k)
	return m, st, s, k
}

// Findings #25: Inits are authenticated before any ML-KEM work.
func TestAuthenticatedInits(t *testing.T) {
	a, sa, ka, _ := managerWithIdentity(t)
	b, sb, kb, _ := managerWithIdentity(t)
	a.SetPeers([]Peer{{WG: sb.WG, SPK: sb.Public(), Endpoints: []netip.AddrPort{ep(b)}, AuthInit: true}})
	b.SetPeers([]Peer{{WG: sa.WG, SPK: sa.Public(), Endpoints: []netip.AddrPort{ep(a)}, AuthInit: true}})
	waitFor(t, func() bool {
		pa, na := ka.last(sb.WG)
		pb, nb := kb.last(sa.WG)
		return na > 0 && nb > 0 && pa == pb
	})

	// A fresh responder r that requires authentication from i.
	r, sr, kr, _ := managerWithIdentity(t)
	i, si, _, _ := managerWithIdentity(t)
	r.SetPeers([]Peer{{WG: si.WG, SPK: si.Public(), AuthInit: true}})
	attacker := newCapture(t)
	// An unauthenticated Init2 claiming to be i: refused (it would be a
	// replay or a forgery by anyone holding r's ML-KEM key).
	init, _, _ := si.Initiate(sr.WG, sr.Public())
	sendTo(t, attacker.conn, ep(r), init)
	// A properly sealed Init from i, then the same bytes replayed.
	i.mu.Lock()
	key := i.initKey(sr.WG)
	i.mu.Unlock()
	sealed := i.sealInit(key, init)
	r.mu.Lock()
	before := r.peers[si.WG].lastTS
	r.mu.Unlock()
	sendTo(t, attacker.conn, ep(r), sealed)
	waitFor(t, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.peers[si.WG].lastTS != before })
	r.mu.Lock()
	first := r.peers[si.WG].lastTS
	r.mu.Unlock()
	time.Sleep(1100 * time.Millisecond)
	sendTo(t, attacker.conn, ep(r), sealed) // replay
	time.Sleep(300 * time.Millisecond)
	r.mu.Lock()
	awaiting := len(r.peers[si.WG].awaiting)
	r.mu.Unlock()
	if awaiting != 1 {
		t.Fatalf("replayed sealed Init was processed again (%d pending)", awaiting)
	}
	// A sealed Init with a bad MAC never reaches ML-KEM and doesn't touch
	// the peer's rate limit.
	bad := append([]byte(nil), sealed...)
	bad[10] ^= 1
	sendTo(t, attacker.conn, ep(r), bad)
	time.Sleep(200 * time.Millisecond)
	r.mu.Lock()
	ts := r.peers[si.WG].lastTS
	r.mu.Unlock()
	if ts != first {
		t.Fatal("a forged sealed Init updated the peer's state")
	}
	if _, n := kr.last(si.WG); n != 0 {
		t.Fatal("responder installed a PSK without InitConf")
	}
}

// outq captures what a manager sends (SetVia), so a test can deliver the
// messages of two exchanges in a chosen order.
type outq struct {
	mu sync.Mutex
	f  [][]byte
}

func (q *outq) via(_ netip.AddrPort, frame []byte) bool {
	q.mu.Lock()
	q.f = append(q.f, bytes.Clone(frame))
	q.mu.Unlock()
	return true
}

func (q *outq) n() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.f)
}

func (q *outq) drain() [][]byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	f := q.f
	q.f = nil
	return f
}

// crossing sets up two managers with a frozen clock and captured output.
// lo holds the lower WireGuard key (the designated initiator).
type crossing struct {
	lo, hi         *Manager
	sLo, sHi       *keyx.Static
	kLo, kHi       *sink
	qLo, qHi       *outq
	aLo, aHi       netip.AddrPort
	peerLo, peerHi Peer // each as the other side lists it, with its endpoint

	// The clock both managers read: it stands still unless a test moves it.
	clockMu sync.Mutex
	clock   time.Time
}

// advance moves the clock. (Timers already set don't see it; whatever sets
// one next does.)
func (c *crossing) advance(d time.Duration) {
	c.clockMu.Lock()
	c.clock = c.clock.Add(d)
	c.clockMu.Unlock()
}

func newCrossing(t *testing.T) *crossing {
	c := &crossing{qLo: &outq{}, qHi: &outq{}, clock: time.Now(),
		aLo: netip.MustParseAddrPort("192.0.2.1:1001"), aHi: netip.MustParseAddrPort("192.0.2.2:1001")}
	clock := func() time.Time {
		c.clockMu.Lock()
		defer c.clockMu.Unlock()
		return c.clock
	}
	a, sa, ka := manager(t, clock)
	b, sb, kb := manager(t, clock)
	c.lo, c.sLo, c.kLo, c.hi, c.sHi, c.kHi = a, sa, ka, b, sb, kb
	if bytes.Compare(sa.WG[:], sb.WG[:]) > 0 {
		c.lo, c.sLo, c.kLo, c.hi, c.sHi, c.kHi = b, sb, kb, a, sa, ka
	}
	c.lo.SetVia(c.qLo.via)
	c.hi.SetVia(c.qHi.via)
	c.peerLo = Peer{WG: c.sLo.WG, SPK: c.sLo.Public(), Endpoints: []netip.AddrPort{c.aLo}, RespTag: allTagged, Sealed: allSealed}
	c.peerHi = Peer{WG: c.sHi.WG, SPK: c.sHi.Public(), Endpoints: []netip.AddrPort{c.aHi}, RespTag: allTagged, Sealed: allSealed}
	return c
}

// toLo and toHi deliver frames and return what the receiver sent in answer.
func (c *crossing) toLo(fr [][]byte) [][]byte {
	for _, f := range fr {
		inject(c.lo, f, c.aHi)
	}
	return c.qLo.drain()
}

func (c *crossing) toHi(fr [][]byte) [][]byte {
	for _, f := range fr {
		inject(c.hi, f, c.aLo)
	}
	return c.qHi.drain()
}

func (c *crossing) agree(t *testing.T) {
	t.Helper()
	pLo, nLo := c.kLo.last(c.sHi.WG)
	pHi, nHi := c.kHi.last(c.sLo.WG)
	if nLo == 0 || nHi == 0 || c.lo.Established(c.sHi.WG).IsZero() || c.hi.Established(c.sLo.WG).IsZero() {
		t.Fatalf("no PSK established (installs: lower %d, higher %d)", nLo, nHi)
	}
	if pLo != pHi {
		t.Fatalf("both ends are established with different PSKs (installs: lower %d, higher %d)", nLo, nHi)
	}
}

// Both sides start at once and the lower side's InitConf is slow: the
// higher side's Init reaches the lower side after it stopped being
// "pending". Both exchanges used to complete, in a different order at each
// end, leaving different PSKs until the next rotation.
func TestCrossingExchangesAgree(t *testing.T) {
	c := newCrossing(t)
	c.lo.SetPeers([]Peer{c.peerHi})
	c.hi.SetPeers([]Peer{c.peerLo})
	waitFor(t, func() bool { return c.qLo.n() == initFrags && c.qHi.n() == initFrags })
	initLo, initHi := c.qLo.drain(), c.qHi.drain()
	respLo := c.toHi(initLo) // hi answers lo's Init
	confLo := c.toLo(respLo) // lo: Resp2 checked, InitConf sent (slow in flight)
	respHi := c.toLo(initHi) // hi's Init arrives at lo meanwhile
	confHi := c.toHi(respHi) // (nothing, once lo declines)
	ackLo := c.toHi(confLo)  // lo's InitConf arrives at hi
	ackHi := c.toLo(confHi)
	c.toLo(ackLo)
	c.toHi(ackHi)
	if len(respHi) != 0 {
		t.Error("the lower side answered an Init while its own exchange was in flight")
	}
	c.agree(t)
}

// The lower side answers the higher side's Init, then starts its own
// exchange before that one is confirmed: its own must win at both ends.
func TestLateOwnExchangeWins(t *testing.T) {
	c := newCrossing(t)
	c.hi.SetPeers([]Peer{c.peerLo})
	c.lo.SetPeers([]Peer{{WG: c.sHi.WG, SPK: c.sHi.Public()}}) // no endpoint yet: lo doesn't initiate
	waitFor(t, func() bool { return c.qHi.n() == initFrags })
	respHi := c.toLo(c.qHi.drain()) // lo answers hi's Init
	if len(respHi) != respFrags {
		t.Fatalf("the lower side, with no exchange of its own, sent %d frames for an Init, want its response", len(respHi))
	}
	// lo gives hi's exchange time to complete before it starts one of its
	// own; hi's InitConf is slower than that.
	c.lo.SetPeers([]Peer{c.peerHi})
	time.Sleep(100 * time.Millisecond)
	if n := c.qLo.n(); n != 0 {
		t.Fatalf("the lower side started its own exchange (%d frames) while the one it had just answered could still complete", n)
	}
	c.advance(answerWait)
	c.lo.SetPeers([]Peer{c.peerHi}) // (sets the timer by the clock as it is now)
	waitFor(t, func() bool { return c.qLo.n() == initFrags })
	respLo := c.toHi(c.qLo.drain())
	confHi := c.toHi(respHi)
	confLo := c.toLo(respLo)
	ackHi := c.toLo(confHi) // hi's InitConf: lo's own exchange is in flight
	ackLo := c.toHi(confLo)
	c.toHi(ackHi)
	c.toLo(ackLo)
	c.agree(t)
	// A late copy of hi's InitConf changes nothing after lo's exchange won.
	_, before := c.kLo.last(c.sHi.WG)
	c.toLo(confHi)
	if _, after := c.kLo.last(c.sHi.WG); after != before {
		t.Fatal("a late InitConf of the losing exchange installed a PSK")
	}
	c.agree(t)
}

// A peer that doesn't answer is tried less and less often: every
// RetryEvery forever (a 3.5 kB Init to each of its addresses) was nearly
// all the traffic of an idle node. New addresses for it start over.
func TestRetryBackoff(t *testing.T) {
	for tries, want := range map[int]time.Duration{0: RetryEvery, 3: RetryEvery, 4: 2 * RetryEvery, 5: 4 * RetryEvery, 9: maxRetryEvery, 500: maxRetryEvery} {
		if got := retryWait(tries); got != want {
			t.Errorf("retryWait(%d) = %v, want %v", tries, got, want)
		}
	}

	// A socket nobody answers on stands for the peer; count the Inits it
	// gets (first fragments) over a simulated hour.
	silent, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	var inits sync.WaitGroup
	var mu sync.Mutex
	count := 0
	inits.Add(1)
	go func() {
		defer inits.Done()
		buf := make([]byte, 2048)
		for {
			n, _, err := silent.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if n > 8 && buf[7] == 0 { // "SQ" | version | msg id (4) | index
				mu.Lock()
				count++
				mu.Unlock()
			}
		}
	}()
	got := func() int {
		time.Sleep(50 * time.Millisecond) // let the datagrams arrive
		mu.Lock()
		defer mu.Unlock()
		return count
	}

	clock := time.Now()
	var cmu sync.Mutex
	now := func() time.Time { cmu.Lock(); defer cmu.Unlock(); return clock }
	step := func(d time.Duration) { cmu.Lock(); clock = clock.Add(d); cmu.Unlock() }
	a, _, _ := manager(t, now)
	peerKey, _ := wireguard.GeneratePrivateKey(nil)
	peer, _ := keyx.GenerateStatic(peerKey.Public())
	dst := silent.LocalAddr().(*net.UDPAddr).AddrPort()
	a.SetPeers([]Peer{{WG: peer.WG, SPK: peer.Public(), Endpoints: []netip.AddrPort{dst}}})
	for range 720 { // an hour in RetryEvery steps
		a.tick()
		step(RetryEvery)
	}
	hour := got()
	if hour < 10 || hour > 30 {
		t.Fatalf("%d Inits to a silent peer in an hour, want about 20 (720 without backoff)", hour)
	}
	// Backed off: nothing more for minutes ...
	a.tick()
	step(RetryEvery)
	a.tick()
	if n := got(); n > hour+1 {
		t.Fatalf("still retrying every RetryEvery after an hour: %d -> %d", hour, n)
	}
	before := got()
	// ... until a map brings new addresses for the peer: then at once (the
	// last attempt being RetryEvery ago), with no wait for a timer.
	step(RetryEvery)
	other := netip.AddrPortFrom(dst.Addr(), dst.Port()) // the same socket, listed with another candidate
	a.SetPeers([]Peer{{WG: peer.WG, SPK: peer.Public(), Endpoints: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9"), other}}})
	waitFor(t, func() bool { return got() > before })
	a.tick()
	if n := got(); n != before+1 {
		t.Fatalf("new addresses for the peer: %d Inits, want one at once (had %d)", n, before)
	}
	silent.Close()
	inits.Wait()
}
