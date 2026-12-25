// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bytes"
	"crypto/rand"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

// punchNode is a Sock on loopback with its own path selector, and the keys
// to talk to it by hand.
type punchNode struct {
	sock  *Sock
	paths *Paths
	priv  wireguard.PrivateKey
	key   Key
	addr  netip.AddrPort
}

func newPunchNode(t *testing.T) *punchNode {
	priv, _ := wireguard.GeneratePrivateKey(rand.Reader)
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	n := &punchNode{sock: NewSock(c, priv), priv: priv, key: Key(priv.Public())}
	t.Cleanup(func() { n.sock.Close() })
	m := managerWith(t, "r")
	n.paths = NewPaths(m, func(k Key) netip.AddrPort { return n.paths.Virtual(k, VirtualWGPort) })
	n.sock.SetRelay(m, n.paths)
	n.addr = c.LocalAddr().(*net.UDPAddr).AddrPort()
	return n
}

// rawPeer is a peer played by hand: a bare socket and a key pair.
type rawPeer struct {
	t    *testing.T
	udp  *net.UDPConn
	priv wireguard.PrivateKey
	key  Key
	addr netip.AddrPort
}

func newRawPeer(t *testing.T) *rawPeer {
	priv, _ := wireguard.GeneratePrivateKey(rand.Reader)
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &rawPeer{t: t, udp: c, priv: priv, key: Key(priv.Public()), addr: c.LocalAddr().(*net.UDPAddr).AddrPort()}
}

// punchKey is the pair key between r and the node with public key k.
func (r *rawPeer) punchKey(k Key) []byte {
	key, err := relayproto.PunchKey(Key(r.priv), r.key, k)
	if err != nil {
		r.t.Fatal(err)
	}
	return key
}

// answer sends b to n and returns what comes back within 300 ms (nil:
// nothing).
func (r *rawPeer) answer(n *punchNode, b []byte) []byte {
	r.udp.WriteToUDPAddrPort(b, n.addr)
	return r.recv()
}

func (r *rawPeer) recv() []byte {
	buf := make([]byte, 256)
	r.udp.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, _, err := r.udp.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

// probe builds a Punch2 from r to the node with key k as r's clock at
// shows it.
func (r *rawPeer) probe(k Key, at time.Time, tx byte) []byte {
	key := r.punchKey(k)
	return relayproto.Punch2(key, relayproto.PunchTag(key, relayproto.PunchEpochOf(at), r.key), uint64(at.UnixMilli()), [relayproto.TxIDLen]byte{tx})
}

// To a peer on v0.5.8 or later a probe names a tag instead of this node's
// WireGuard key, and its time; to any other peer the old form, which that
// peer understands (finding #58).
func TestProbeFormFollowsThePeer(t *testing.T) {
	a := newPunchNode(t)
	newer, older := newRawPeer(t), newRawPeer(t)
	a.paths.SetPeers(map[Key][]netip.AddrPort{newer.key: {newer.addr}, older.key: {older.addr}})
	a.paths.SetPeerInfo(map[Key]PeerInfo{newer.key: {Punch2: true}})
	a.sock.Probe(newer.key, []netip.AddrPort{newer.addr})
	a.sock.Probe(older.key, []netip.AddrPort{older.addr})

	got := newer.recv()
	if got == nil || relayproto.Type(got) != relayproto.TypePunch2 {
		t.Fatalf("probe to a v0.5.8 peer: %x", got)
	}
	if bytes.Contains(got, a.key[:]) {
		t.Fatal("the probe carries this node's WireGuard key")
	}
	tag, ms, tx, err := relayproto.ParsePunch2(got)
	key := newer.punchKey(a.key)
	if err != nil || !relayproto.CheckMAC(key, got) {
		t.Fatalf("probe doesn't verify: %v", err)
	}
	if want := relayproto.PunchTag(key, relayproto.PunchEpochOf(time.Now()), a.key); tag != want {
		t.Fatalf("tag %x, want %x", tag, want)
	}
	if d := time.Since(time.UnixMilli(int64(ms))); d < 0 || d > 5*time.Second {
		t.Fatalf("probe time is %v ago", d)
	}
	// The answer is the PunchAck there always was, and confirms the path.
	a.paths.mu.Lock()
	a.paths.peers[newer.key].mode = ModeRelay
	a.paths.mu.Unlock()
	newer.udp.WriteToUDPAddrPort(relayproto.PunchAck(key, tx, a.addr), a.addr)
	waitFor(t, "the punch to be confirmed", func() bool {
		a.paths.mu.Lock()
		defer a.paths.mu.Unlock()
		return a.paths.peers[newer.key].punched == newer.addr
	})

	old := older.recv()
	from, _, err := relayproto.ParsePunch(old)
	if err != nil || from != a.key || !relayproto.CheckMAC(older.punchKey(a.key), old) {
		t.Fatalf("probe to an older peer: %x (%v)", old, err)
	}
	// Probes in one round, and from one round to the next, carry times
	// that only go up: the peer answers each value once.
	two := []netip.AddrPort{newer.addr, newer.addr}
	a.sock.Probe(newer.key, two)
	a.sock.Probe(newer.key, two)
	last := ms
	for i := range 4 {
		_, ms, _, err := relayproto.ParsePunch2(newer.recv())
		if err != nil || ms <= last {
			t.Fatalf("probe %d: time %d after %d (%v)", i, ms, last, err)
		}
		last = ms
	}
}

// A node answers a Punch2 only for a tag one of its peers would use now,
// with that pair's MAC, a time close to its own clock, and once per time
// value: a captured probe gets nothing (finding #58).
func TestPunch2Answered(t *testing.T) {
	b := newPunchNode(t)
	peer, stranger := newRawPeer(t), newRawPeer(t)
	b.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: nil})
	now := time.Now()
	key := peer.punchKey(b.key)

	probe := peer.probe(b.key, now, 1)
	ack := peer.answer(b, probe)
	if ack == nil {
		t.Fatal("a peer's probe wasn't answered")
	}
	tx, obs, err := relayproto.ParsePunchAck(ack)
	if err != nil || tx != ([relayproto.TxIDLen]byte{1}) || obs != peer.addr || !relayproto.CheckMAC(key, ack) {
		t.Fatalf("ack: %v %v %v", tx, obs, err)
	}
	if len(ack) > len(probe) || bytes.Contains(ack, b.key[:]) {
		t.Fatal("ack larger than the probe, or carrying a key")
	}
	// The same probe again, from the peer or from anywhere: nothing.
	if got := peer.answer(b, probe); got != nil {
		t.Fatalf("a replayed probe was answered: %x", got)
	}
	if got := stranger.answer(b, probe); got != nil {
		t.Fatalf("a probe replayed from another address was answered: %x", got)
	}
	// A clock two minutes off either way is as far as it goes.
	for name, at := range map[string]time.Time{
		"old":    now.Add(-relayproto.PunchWindow - 5*time.Second),
		"future": now.Add(relayproto.PunchWindow + 5*time.Second),
	} {
		if got := peer.answer(b, peer.probe(b.key, at, 2)); got != nil {
			t.Fatalf("a probe with an %s time was answered", name)
		}
	}
	if got := peer.answer(b, peer.probe(b.key, now.Add(90*time.Second), 3)); got == nil {
		t.Fatal("a probe from a clock 90 s ahead wasn't answered")
	}
	// Not a peer; a peer's tag with another key's MAC; the tag the node's
	// own probes to that peer carry (a probe reflected back at it); the
	// tag of an epoch long past.
	forged := peer.probe(b.key, now.Add(time.Second), 4)
	forged[len(forged)-1] ^= 1
	sk := stranger.punchKey(b.key)
	for name, p := range map[string][]byte{
		"stranger":  stranger.probe(b.key, now, 5),
		"forged":    forged,
		"wrong key": relayproto.Punch2(sk, relayproto.PunchTag(key, relayproto.PunchEpochOf(now), peer.key), uint64(now.UnixMilli())+7, [relayproto.TxIDLen]byte{6}),
		"reflected": relayproto.Punch2(key, relayproto.PunchTag(key, relayproto.PunchEpochOf(now), b.key), uint64(now.UnixMilli())+8, [relayproto.TxIDLen]byte{7}),
		"old epoch": relayproto.Punch2(key, relayproto.PunchTag(key, relayproto.PunchEpochOf(now)-5, peer.key), uint64(now.UnixMilli())+9, [relayproto.TxIDLen]byte{8}),
	} {
		if got := peer.answer(b, p); got != nil {
			t.Fatalf("%s probe answered: %x", name, got)
		}
	}
	// The epochs next to this one are accepted: clocks differ.
	next := relayproto.Punch2(key, relayproto.PunchTag(key, relayproto.PunchEpochOf(now)+1, peer.key), uint64(now.Add(91*time.Second).UnixMilli()), [relayproto.TxIDLen]byte{9})
	if got := peer.answer(b, next); got == nil {
		t.Fatal("a probe tagged for the next epoch wasn't answered")
	}
	// Times well ahead are known one by one, and don't count against the
	// others. Those are in order, but for what can overtake on the way.
	if peer.answer(b, next) != nil || peer.answer(b, peer.probe(b.key, now.Add(90*time.Second), 10)) != nil {
		t.Fatal("a time well ahead was answered twice")
	}
	if peer.answer(b, peer.probe(b.key, now.Add(5*time.Second), 11)) == nil {
		t.Fatal("a probe dated now wasn't answered after one dated ahead")
	}
	if peer.answer(b, peer.probe(b.key, now.Add(3*time.Second), 12)) != nil {
		t.Fatal("a probe with an earlier time than one already answered was answered")
	}
	// A peer that joins later is known by its tag too.
	late := newRawPeer(t)
	if got := late.answer(b, late.probe(b.key, now, 1)); got != nil {
		t.Fatal("answered before it was a peer")
	}
	b.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: nil, late.key: nil})
	if got := late.answer(b, late.probe(b.key, now.Add(time.Millisecond), 2)); got == nil {
		t.Fatal("a new peer's probe wasn't answered")
	}
}

// Old and new nodes still find each other: a node answers the old form
// from a peer it doesn't know to be on v0.5.8, and the new form from any
// peer; once it knows, the old form from that peer is a copy and gets
// nothing.
func TestPunchFormsInterop(t *testing.T) {
	b := newPunchNode(t)
	peer := newRawPeer(t)
	b.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: nil})
	key := peer.punchKey(b.key)
	old := relayproto.Punch(key, peer.key, [relayproto.TxIDLen]byte{1})
	if got := peer.answer(b, old); got == nil {
		t.Fatal("old-form probe from an older peer wasn't answered")
	}
	if got := peer.answer(b, peer.probe(b.key, time.Now(), 2)); got == nil {
		t.Fatal("new-form probe wasn't answered before the peer was known to be on v0.5.8")
	}
	b.paths.SetPeerInfo(map[Key]PeerInfo{peer.key: {Punch2: true}})
	if got := peer.answer(b, old); got != nil {
		t.Fatalf("old-form probe from a v0.5.8 peer answered: %x", got)
	}
	if got := peer.answer(b, peer.probe(b.key, time.Now(), 3)); got == nil {
		t.Fatal("new-form probe from a v0.5.8 peer wasn't answered")
	}

	// Two nodes, each knowing the other is on v0.5.8, end to end.
	x, y := newPunchNode(t), newPunchNode(t)
	x.paths.SetPeers(map[Key][]netip.AddrPort{y.key: {y.addr}})
	y.paths.SetPeers(map[Key][]netip.AddrPort{x.key: {x.addr}})
	x.paths.SetPeerInfo(map[Key]PeerInfo{y.key: {Punch2: true}})
	y.paths.SetPeerInfo(map[Key]PeerInfo{x.key: {Punch2: true}})
	x.paths.mu.Lock()
	x.paths.peers[y.key].mode = ModeRelay
	x.paths.mu.Unlock()
	x.sock.Probe(y.key, []netip.AddrPort{y.addr})
	waitFor(t, "a tagged probe to confirm the path", func() bool {
		x.paths.mu.Lock()
		defer x.paths.mu.Unlock()
		return x.paths.peers[y.key].punched == y.addr
	})
}

// PunchAcks are paced per peer and per address: an old-form probe can be
// replayed for as long as the keys last, and each copy drew an answer to
// whatever source it named (finding #58).
func TestPunchAcksPaced(t *testing.T) {
	b := newPunchNode(t)
	peer := newRawPeer(t)
	b.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: nil})
	old := relayproto.Punch(peer.punchKey(b.key), peer.key, [relayproto.TxIDLen]byte{1})
	for range 3 * ackPeerBurst {
		peer.udp.WriteToUDPAddrPort(old, b.addr)
	}
	answered := 0
	for peer.recv() != nil {
		answered++
	}
	if answered < ackPeerBurst || answered > ackPeerBurst+1 {
		t.Fatalf("%d answers to %d copies of one probe, want the burst of %d", answered, 3*ackPeerBurst, ackPeerBurst)
	}
	// The same pace holds whatever the form, and whichever address the
	// copies claim to come from: it is the peer's.
	other := newRawPeer(t)
	other.udp.WriteToUDPAddrPort(old, b.addr)
	if got := other.recv(); got != nil {
		t.Fatal("a copy from another address got past the peer's pace")
	}
	// A valid probe from a peer restarts this node's own rounds towards
	// it: the peer is looking for a direct path.
	b.paths.mu.Lock()
	pp := b.paths.peers[peer.key]
	pp.mode, pp.probeStep, pp.probeAt = ModeRelay, 3, time.Now().Add(5*time.Minute)
	b.paths.mu.Unlock()
	time.Sleep(1100 * time.Millisecond) // one token
	if got := peer.answer(b, peer.probe(b.key, time.Now(), 9)); got == nil {
		t.Fatal("probe not answered after the pace allowed one")
	}
	// The answer goes out a moment before the rounds are looked at.
	waitFor(t, "this node's own rounds to start again", func() bool {
		b.paths.mu.Lock()
		defer b.paths.mu.Unlock()
		return pp.probeStep == 0 && time.Until(pp.probeAt) <= time.Second
	})
}

// A relayed peer is tried directly while its packets flow: now and then a
// few WireGuard datagrams go to a direct candidate as well as to the relay.
// Nothing is lost if the candidate is dead, and a peer whose datapath can't
// answer punch probes (kernel WireGuard) is found this way (P3).
func TestRelayedDatagramsAlsoGoDirect(t *testing.T) {
	a := newPunchNode(t)
	peer, second := newRawPeer(t), newRawPeer(t)
	a.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: {peer.addr, second.addr}})
	a.paths.SetPeerInfo(map[Key]PeerInfo{peer.key: {NoPunch: true}})
	r := a.sock.rel.relays["r"]
	r.sendq = make(chan []byte, 64)
	virt := a.paths.Virtual(peer.key, VirtualWGPort)
	send := func(n int) {
		t.Helper()
		for i := range n {
			if _, err := a.sock.WriteToUDPAddrPort([]byte{4, 0, 0, byte(i)}, virt); err != nil {
				t.Fatal(err)
			}
		}
	}
	count := func(p *rawPeer) (n int) {
		for p.recv() != nil {
			n++
		}
		return n
	}
	// UDP doesn't get out of this network (no relay answers over it): no
	// direct path will work, nothing is tried.
	send(5)
	if n := count(peer); n != 0 {
		t.Fatalf("%d copies although UDP doesn't work", n)
	}
	// A try: for a second every datagram goes both ways (one through the
	// relay alone would take the peer back there before its answer came).
	r.udpOK = time.Now()
	send(10)
	if n, m := count(peer), count(second); n != 10 || m != 0 {
		t.Fatalf("first try: %d copies to the first candidate, %d to the second; want 10 and 0", n, m)
	}
	if got := len(r.sendq); got != 15 {
		t.Fatalf("%d datagrams went to the relay, want all 15", got)
	}
	a.paths.mu.Lock()
	pp := a.paths.peers[peer.key]
	if d := time.Until(pp.copyUntil); d <= 0 || d > copyFor {
		t.Fatalf("the try lasts another %v", d)
	}
	pp.copyUntil = time.Now() // as if its second were over
	wait := time.Until(pp.copyAt)
	a.paths.mu.Unlock()
	send(5)
	if n := count(peer) + count(second); n != 0 {
		t.Fatalf("%d copies after the try", n)
	}
	if wait > copyFor {
		t.Fatalf("next try in %v, want it to follow at once: the second candidate had none yet", wait)
	}
	// The next try takes the next candidate, and the one after waits: every
	// candidate had its turn.
	a.paths.mu.Lock()
	pp.copyAt = time.Now() // as if the wait were over
	a.paths.mu.Unlock()
	send(4)
	if n, m := count(peer), count(second); n != 0 || m != 4 {
		t.Fatalf("second try: %d copies to the first candidate, %d to the second; want 0 and 4", n, m)
	}
	a.paths.mu.Lock()
	wait = time.Until(pp.copyAt)
	pp.copyUntil = time.Now()
	a.paths.mu.Unlock()
	if wait < 25*time.Second || wait > 31*time.Second {
		t.Fatalf("third try in %v, want 30 s", wait)
	}
	// Kick starts over.
	a.paths.Kick()
	send(1)
	if n := count(peer) + count(second); n != 1 {
		t.Fatalf("after Kick: %d copies of one datagram", n)
	}
	// A PQ message through the relay is never copied.
	a.paths.Kick()
	if _, also, _ := a.paths.relayFor(peer.key, false, time.Now()); also.IsValid() {
		t.Fatal("a PQ message got a direct copy")
	}
}

// What the socket sends to a direct address is a send for the path
// selector (the userspace datapath's counters leave handshake messages
// out), and a WireGuard datagram for a relayed peer is one too.
func TestSockTellsPathsWhatItSends(t *testing.T) {
	a := newPunchNode(t)
	peer := newRawPeer(t)
	a.paths.SetPeers(map[Key][]netip.AddrPort{peer.key: {peer.addr}})
	before := time.Now()
	if _, err := a.sock.WriteToUDPAddrPort([]byte{1, 0, 0, 0}, peer.addr); err != nil {
		t.Fatal(err)
	}
	if got := a.paths.sentTo(peer.key, peer.addr, false); got.Before(before) {
		t.Fatalf("direct send not noted (%v)", got)
	}
	a.sock.rel.cfg.SendUDP = func([]byte, netip.AddrPort) error { return nil }
	a.sock.rel.relays["r"].sendq = make(chan []byte, 4)
	if _, err := a.sock.WriteToUDPAddrPort([]byte{1, 0, 0, 0}, a.paths.Virtual(peer.key, VirtualWGPort)); err != nil {
		t.Fatal(err)
	}
	a.paths.mu.Lock()
	wg := a.paths.peers[peer.key].wgAsk
	a.paths.mu.Unlock()
	if wg.Before(before) {
		t.Fatal("relayed WireGuard send not noted")
	}
	// A PQ message through the relay (the daemon asks RelayFor) is not a
	// WireGuard send.
	a.paths.mu.Lock()
	a.paths.peers[peer.key].wgAsk = time.Time{}
	a.paths.mu.Unlock()
	a.paths.RelayFor(peer.key)
	a.paths.mu.Lock()
	wg, ask := a.paths.peers[peer.key].wgAsk, a.paths.peers[peer.key].lastAsk
	a.paths.mu.Unlock()
	if !wg.IsZero() || ask.Before(before) {
		t.Fatalf("RelayFor: WireGuard send %v, last ask %v", wg, ask)
	}
	if !a.paths.punches {
		t.Fatal("a Sock doesn't mark its peers as punchable")
	}
}
