// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/udpio"
	"github.com/team-mirae/subspace/core/wireguard"
)

// onePeer is the datapath's stats for one peer with the given counters.
func onePeer(tx, rx uint64) map[wireguard.PublicKey]datapath.Stats {
	return map[wireguard.PublicKey]datapath.Stats{{1}: {TxBytes: tx, RxBytes: rx}}
}

// The path loop's waits: none without peers, slow with peers and nothing
// going on, fast while data passes and for a while after, after punch
// probes, and while a peer is on trial.
func TestPathPace(t *testing.T) {
	times := pathTimes{}.orDefault(false)
	if times.fast != time.Second || times.slow != 30*time.Second || times.answer <= relaynet.AnswerWait || times.answer > relaynet.AnswerWait+time.Second {
		t.Fatalf("the userspace datapath's times: %+v", times)
	}
	// Kernel WireGuard says nothing as it happens: its slow looks are one
	// handshake retry apart.
	if k := (pathTimes{}).orDefault(true); k.slow != wireguard.RekeyTimeout || k.fast != times.fast {
		t.Fatalf("the kernel datapath's times: %+v", k)
	}
	// (The fast looks go on past the moment the path selector takes a silent
	// peer for idle, and past a handshake's retry.)
	if times.hot <= 12*time.Second || times.hot <= wireguard.RekeyTimeout+3*time.Second {
		t.Fatalf("fast looks for %v after the last data", times.hot)
	}
	now := time.Unix(1_800_000_000, 0)
	p := newPathPace(times, now)
	step := func(d time.Duration, stats map[wireguard.PublicKey]datapath.Stats, traffic, probed, trying bool) time.Duration {
		now = now.Add(d)
		return p.look(now, stats, traffic, probed, trying)
	}

	// No peers: nothing is due, whatever else is said.
	if w := step(0, nil, false, false, false); w != 0 {
		t.Fatalf("no peers: next look in %v, want none", w)
	}
	if w := step(time.Minute, map[wireguard.PublicKey]datapath.Stats{}, true, true, true); w != 0 {
		t.Fatalf("no peers, but traffic: next look in %v, want none", w)
	}
	// A peer, and nothing going on: slow.
	if w := step(time.Minute, onePeer(0, 0), false, false, false); w != times.slow {
		t.Fatalf("an idle peer: next look in %v, want %v", w, times.slow)
	}
	// Data passed: fast, until times.hot after the last of it.
	if w := step(times.slow, onePeer(0, 0), true, false, false); w != times.fast {
		t.Fatalf("after data: next look in %v, want %v", w, times.fast)
	}
	for i := 1; i < int(times.hot/times.fast); i++ {
		if w := step(times.fast, onePeer(0, 0), false, false, false); w != times.fast {
			t.Fatalf("%d looks after the data: next in %v, want %v", i, w, times.fast)
		}
	}
	if w := step(times.fast, onePeer(0, 0), false, false, false); w != times.slow {
		t.Fatalf("%v after the data: next look in %v, want %v", times.hot, w, times.slow)
	}
	// A round of punch probes: fast while the answers may come.
	if w := step(times.slow, onePeer(0, 0), false, true, false); w != times.fast {
		t.Fatalf("after probes: next look in %v, want %v", w, times.fast)
	}
	for i := 1; i < int(times.probed/times.fast); i++ {
		if w := step(times.fast, onePeer(0, 0), false, false, false); w != times.fast {
			t.Fatalf("%d looks after the probes: next in %v", i, w)
		}
	}
	if w := step(times.fast, onePeer(0, 0), false, false, false); w != times.slow {
		t.Fatalf("%v after the probes: next look in %v, want %v", times.probed, w, times.slow)
	}
	// (Probes during data don't cut the fast looks short.)
	step(times.slow, onePeer(0, 0), true, false, false)
	step(times.fast, onePeer(0, 0), false, true, false)
	for range int(times.probed/times.fast) + 2 {
		if w := step(times.fast, onePeer(0, 0), false, false, false); w != times.fast {
			t.Fatalf("probes sent while data passed: next look in %v", w)
		}
	}
	// A peer on trial: fast for as long as it is.
	now = now.Add(time.Hour)
	p.look(now, onePeer(0, 0), false, false, false)
	for range 100 {
		if w := step(times.fast, onePeer(0, 0), false, false, true); w != times.fast {
			t.Fatalf("a peer on trial: next look in %v", w)
		}
	}
	if w := step(times.fast, onePeer(0, 0), false, false, false); w != times.slow {
		t.Fatalf("the trial over: next look in %v", w)
	}
}

// What the datapath's counters say between two looks: a quiet session's own
// messages are no traffic, more than those is, and so is a handshake that
// nothing answered.
func TestPathPaceCounters(t *testing.T) {
	for _, kernel := range []bool{false, true} {
		times := pathTimes{}.orDefault(kernel)
		for _, c := range []struct {
			what     string
			elapsed  time.Duration
			tx, rx   int64
			wantFast bool
		}{
			{"nothing", times.slow, 0, 0, false},
			{"a keepalive", times.slow, 32, 0, false},
			{"two keepalives", times.slow, 64, 0, false},
			{"keepalives both ways", times.slow, 64, 64, false},
			{"a rekey begun here, answered", times.slow, 148 + 32, 92, false},
			{"a rekey begun there", times.slow, 92, 148 + 32, false},
			{"a rekey and a keepalive", times.slow, 148 + 32 + 32, 92 + 32, false},
			{"a handshake nothing answered", times.slow, 148, 0, true},
			{"three of them", times.slow, 3 * 148, 0, true},
			{"packets nothing answered", times.slow, 200, 0, true},
			{"data out", times.slow, 1500, 200, true},
			{"data in", times.slow, 200, 1500, true},
			{"the counters started over", times.slow, -900, 5000, false},
			{"the counters started over, the other way", times.slow, 5000, -900, false},
			// Between fast looks anything beyond one keepalive keeps them fast.
			{"fast: nothing", times.fast, 0, 0, false},
			{"fast: a keepalive each way", times.fast, 32, 32, false},
			{"fast: one small packet", times.fast, 96, 0, true},
			{"fast: one small packet in", times.fast, 0, 96, true},
			{"fast: a late look", 2 * times.fast, 64, 0, true},
		} {
			now := time.Unix(1_800_000_000, 0)
			p := newPathPace(times, now)
			p.look(now, onePeer(1000, 1000), false, false, false)
			w := p.look(now.Add(c.elapsed), onePeer(uint64(1000+c.tx), uint64(1000+c.rx)), false, false, false)
			if want := map[bool]time.Duration{true: times.fast, false: times.slow}[c.wantFast]; w != want {
				t.Errorf("kernel=%v, %s (+%d sent, +%d received in %v): next look in %v, want %v", kernel, c.what, c.tx, c.rx, c.elapsed, w, want)
			}
		}
		// A peer the last look didn't know is news, not traffic; so are its
		// counters when it has been away.
		now := time.Unix(1_800_000_000, 0)
		p := newPathPace(times, now)
		p.look(now, onePeer(0, 0), false, false, false)
		other := map[wireguard.PublicKey]datapath.Stats{{2}: {TxBytes: 1 << 20, RxBytes: 1 << 20}}
		if w := p.look(now.Add(times.fast), other, false, false, false); w != times.slow {
			t.Errorf("kernel=%v: a new peer with counters: next look in %v", kernel, w)
		}
		if w := p.look(now.Add(2*times.fast), onePeer(1<<20, 1<<20), false, false, false); w != times.slow {
			t.Errorf("kernel=%v: a peer that was away: next look in %v", kernel, w)
		}
	}
}

// Two looks a second apart on the monotonic clock with a sleep in between
// are not a second apart: what the counters gained was not gained in one.
func TestPathPaceCountersAfterSleep(t *testing.T) {
	needWallMoved(t)
	times := pathTimes{}.orDefault(false)
	now := time.Now()
	p := newPathPace(times, now)
	p.look(now, onePeer(1000, 1000), false, false, false)
	if w := p.look(now.Add(times.fast), onePeer(1100, 1100), false, false, false); w != times.fast {
		t.Fatalf("100 bytes in a second: next look in %v, want %v", w, times.fast)
	}
	p = newPathPace(times, now)
	p.look(now, onePeer(1000, 1000), false, false, false)
	wireguard.SimulateSleep(time.Hour)
	if w := p.look(wallMoved(now.Add(times.fast), time.Hour), onePeer(1100, 1100), false, false, false); w != times.slow {
		t.Fatalf("100 bytes over an hour's sleep: next look in %v, want %v", w, times.slow)
	}
}

// A handshake begun is owed a look when its answer is due: no earlier, and
// little later. Handshakes begun together share one.
func TestPathPaceAnswers(t *testing.T) {
	times := pathTimes{}.orDefault(false)
	t0 := time.Unix(1_800_000_000, 0)
	p := newPathPace(times, t0)
	if w := p.look(t0, onePeer(0, 0), false, false, false); w != times.slow {
		t.Fatalf("idle: %v", w)
	}
	begun := t0.Add(7*time.Second + 123*time.Millisecond)
	at := p.began(begun)
	if d := at.Sub(begun); d < relaynet.AnswerWait || d > relaynet.AnswerWait+200*time.Millisecond {
		t.Fatalf("the look for a handshake begun is %v after it, want %v or a little more", d, relaynet.AnswerWait)
	}
	// One begun 20 ms later shares the look; one begun half a second later
	// has its own.
	if again := p.began(begun.Add(20 * time.Millisecond)); again != at {
		t.Fatalf("two handshakes 20 ms apart: looks at %v and %v", at.Sub(begun), again.Sub(begun))
	}
	second := p.began(begun.Add(500 * time.Millisecond))
	if d := second.Sub(begun.Add(500 * time.Millisecond)); !second.After(at) || d < relaynet.AnswerWait || d > relaynet.AnswerWait+200*time.Millisecond {
		t.Fatalf("a handshake half a second later: its look %v after it", d)
	}
	if len(p.answers) != 2 {
		t.Fatalf("%d looks owed, want 2", len(p.answers))
	}
	// A look before they are due leaves them owed, and the next look is the
	// first of them.
	now := begun.Add(time.Second)
	if w := p.look(now, onePeer(0, 0), false, false, false); w != at.Sub(now) {
		t.Fatalf("a look before the answer is due: next in %v, want %v", w, at.Sub(now))
	}
	if w := p.look(at, onePeer(0, 0), false, false, false); w != second.Sub(at) {
		t.Fatalf("the look for the first handshake: next in %v, want %v (the second's)", w, second.Sub(at))
	}
	if w := p.look(second, onePeer(0, 0), false, false, false); w != times.slow || len(p.answers) != 0 {
		t.Fatalf("the look for the second: next in %v with %d owed, want %v and none", w, len(p.answers), times.slow)
	}
	// While the looks are fast the owed one still comes on time.
	now = second.Add(time.Minute)
	p.look(now, onePeer(0, 0), true, false, false)
	at = p.began(now.Add(100 * time.Millisecond))
	if w := p.look(now.Add(times.fast), onePeer(0, 0), false, false, false); w != times.fast {
		t.Fatalf("fast looks with one owed later: next in %v", w)
	}
	now = now.Add(3 * times.fast)
	if w := p.look(now, onePeer(0, 0), false, false, false); w != at.Sub(now) || w >= times.fast {
		t.Fatalf("fast looks with one owed sooner: next in %v, want %v", w, at.Sub(now))
	}
	// Many begun over a few seconds don't pile up: one look per tenth of a
	// second at the most.
	p = newPathPace(times, t0)
	p.look(t0, onePeer(0, 0), false, false, false)
	for i := range 3000 {
		p.began(t0.Add(time.Duration(i) * time.Millisecond))
	}
	if len(p.answers) > 31 {
		t.Fatalf("%d looks owed for handshakes begun over 3 s", len(p.answers))
	}
	// With the peers gone nothing is owed.
	if w := p.look(t0.Add(time.Second), nil, false, false, false); w != 0 || len(p.answers) != 0 {
		t.Fatalf("no peers: next look in %v, %d owed", w, len(p.answers))
	}
}

// Messages of the given kinds, as they pass the device's socket.
func wgMessage(kind byte, size int) []byte {
	m := make([]byte, size)
	m[0] = kind
	return m
}

var (
	msgData       = wgMessage(wireguard.MessageTransportType, 96)
	msgKeepalive  = wgMessage(wireguard.MessageTransportType, wireguard.MessageTransportMinSize)
	msgInitiation = wgMessage(wireguard.MessageInitiationType, wireguard.MessageInitiationSize)
	msgResponse   = wgMessage(wireguard.MessageResponseType, wireguard.MessageResponseSize)
	msgCookie     = wgMessage(wireguard.MessageCookieReplyType, wireguard.MessageCookieReplySize)
)

// fakeConn is a device's socket that keeps what is written and returns what
// a test queued.
type fakeConn struct {
	in   chan []byte
	sent [][]byte
}

func (c *fakeConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	return copy(b, <-c.in), netip.MustParseAddrPort("192.0.2.1:41820"), nil
}

func (c *fakeConn) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) {
	c.sent = append(c.sent, bytes.Clone(b))
	return len(b), nil
}

func (c *fakeConn) LocalAddr() net.Addr { return &net.UDPAddr{} }
func (c *fakeConn) Close() error        { return nil }

// fakeBatchConn is a fakeConn that takes batches.
type fakeBatchConn struct {
	fakeConn
	batches int
}

func (c *fakeBatchConn) Batches() bool { return true }

func (c *fakeBatchConn) WriteBatch(ds []udpio.Datagram) {
	c.batches++
	for i := range ds {
		_, ds[i].Err = c.WriteToUDPAddrPort(ds[i].B, ds[i].Addr)
	}
}

// A batch passes the watched socket as it is, and data in it wakes the path
// loop like data written alone. A socket that takes none is not offered any.
func TestWatchedConnBatches(t *testing.T) {
	l := newLinks()
	inner := &fakeBatchConn{}
	conn := watchedConn{inner, l}
	if !conn.Batches() || (watchedConn{&fakeConn{}, l}).Batches() {
		t.Fatal("the watched socket takes batches where the socket below doesn't, or the other way round")
	}
	conn.WriteBatch([]udpio.Datagram{{B: msgKeepalive}, {B: msgKeepalive}})
	if l.traffic.Load() || l.began.Load() {
		t.Fatal("keepalives counted as traffic")
	}
	conn.WriteBatch([]udpio.Datagram{{B: msgKeepalive}, {B: msgData}, {B: msgData}})
	if !l.traffic.Load() || l.began.Load() {
		t.Fatal("data in a batch went unnoticed")
	}
	select {
	case <-l.wake:
	default:
		t.Fatal("no wake for data in a batch")
	}
	if inner.batches != 2 || len(inner.sent) != 5 || !bytes.Equal(inner.sent[4], msgData) {
		t.Fatalf("%d batches with %d datagrams reached the socket, want 2 with 5", inner.batches, len(inner.sent))
	}
}

// The device's socket tells the path loop of data either way and of the
// handshakes this node begins, and of nothing else: keepalives, a peer's
// handshake and the answers to it are a quiet session's own.
func TestWatchedConn(t *testing.T) {
	to := netip.MustParseAddrPort("192.0.2.1:41820")
	for _, c := range []struct {
		what           string
		msg            []byte
		out            bool
		traffic, began bool
	}{
		{"data out", msgData, true, true, false},
		{"data in", msgData, false, true, false},
		{"a keepalive out", msgKeepalive, true, false, false},
		{"a keepalive in", msgKeepalive, false, false, false},
		{"an initiation out", msgInitiation, true, false, true},
		{"an initiation in", msgInitiation, false, false, false},
		{"a response out", msgResponse, true, false, false},
		{"a response in", msgResponse, false, false, false},
		{"a cookie reply in", msgCookie, false, false, false},
		{"a cookie reply out", msgCookie, true, false, false},
		{"nothing", nil, true, false, false},
		{"an initiation of the wrong size", msgInitiation[:100], true, false, false},
	} {
		l := newLinks()
		inner := &fakeConn{in: make(chan []byte, 1)}
		conn := watchedConn{inner, l}
		if c.out {
			if n, err := conn.WriteToUDPAddrPort(c.msg, to); err != nil || n != len(c.msg) || len(inner.sent) != 1 || !bytes.Equal(inner.sent[0], c.msg) {
				t.Fatalf("%s: the write didn't pass as it was (%d, %v)", c.what, n, err)
			}
		} else {
			inner.in <- c.msg
			buf := make([]byte, 2048)
			if n, from, err := conn.ReadFromUDPAddrPort(buf); err != nil || !bytes.Equal(buf[:n], c.msg) || from != to {
				t.Fatalf("%s: the read didn't pass as it was (%d, %v, %v)", c.what, n, from, err)
			}
		}
		woken := false
		select {
		case <-l.wake:
			woken = true
		default:
		}
		if l.traffic.Load() != c.traffic || l.began.Load() != c.began || woken != (c.traffic || c.began) {
			t.Errorf("%s: traffic=%v began=%v woken=%v, want traffic=%v began=%v", c.what, l.traffic.Load(), l.began.Load(), woken, c.traffic, c.began)
		}
	}
	// The loop is woken by the first packet after each of its looks, not by
	// every packet.
	l := newLinks()
	conn := watchedConn{&fakeConn{}, l}
	for range 100 {
		conn.WriteToUDPAddrPort(msgData, to)
	}
	<-l.wake
	select {
	case <-l.wake:
		t.Fatal("a second wake for the same look")
	default:
	}
	l.traffic.Store(false) // a look
	conn.WriteToUDPAddrPort(msgData, to)
	select {
	case <-l.wake:
	default:
		t.Fatal("no wake for data after a look")
	}
}

// What a relay delivers to kernel WireGuard is the one thing of that
// datapath's traffic the daemon sees pass.
func TestRelayDeliveryIsTraffic(t *testing.T) {
	d := testDaemon(t)
	newMeshPKI(t).enroll(d, "https://hyperspace.example", "laptop", time.Now().Add(week))
	ts := newTestSessionOn(t, d, "kernel")
	var stranger [relayproto.KeyLen]byte // no peer: the forwarder opens nothing for it
	stranger[0] = 7
	ts.deliver(stranger, relayproto.ChannelWG, msgKeepalive)
	ts.deliver(stranger, relayproto.ChannelWG, msgResponse)
	ts.deliver(stranger, relayproto.ChannelPQ, msgData)
	if ts.links.traffic.Load() {
		t.Fatal("a keepalive, a handshake response and a PQ message from a relay count as traffic")
	}
	ts.deliver(stranger, relayproto.ChannelWG, msgData)
	if !ts.links.traffic.Load() {
		t.Fatal("data from a relay doesn't count as traffic")
	}
}

// The key exchange is told of the peers whose WireGuard packets come from an
// address of theirs (pathLook). One behind a relay is none of them, also where
// the relay's endpoint is a loopback socket of the daemon's own, as it is with
// kernel WireGuard.
func TestARelaysEndpointIsNoneOfThePeers(t *testing.T) {
	for _, kind := range []string{"userspace", "kernel"} {
		d := testDaemon(t)
		newMeshPKI(t).enroll(d, "https://hyperspace.example", "laptop", time.Now().Add(7*24*time.Hour))
		ts := newTestSessionOn(t, d, kind)
		peer := testPeer(t, "desk", "10.96.0.6")
		peer.Endpoints = nil // so it starts out at its relay
		ts.apply(testMap(1, peer))
		k := wgKey(peer)
		relay, own := ts.paths.Initial(relaynet.Key(k)), netip.MustParseAddrPort("192.0.2.7:41820")
		if !relay.IsValid() {
			t.Fatalf("%s datapath: a peer without an address has no relay endpoint", kind)
		}
		for ep, want := range map[netip.AddrPort]bool{relay: false, own: true, {}: false} {
			if a, got := ts.live(map[wireguard.PublicKey]datapath.Stats{k: {Endpoint: ep}})[k]; got != want || got && a != ep.Addr() {
				t.Errorf("%s datapath: WireGuard at %v: the exchange is told %v (%v), want %v", kind, ep, a, got, want)
			}
		}
	}
}

// shortPaths gives a session's path loop short waits.
func shortPaths(ts *testSession, fast, slow, hot, answer time.Duration) {
	ts.pathTimes = pathTimes{fast: fast, slow: slow, hot: hot, probed: 3 * fast, answer: answer}
}

// looksIn counts the path loop's looks during d.
func looksIn(ts *testSession, d time.Duration) uint64 {
	before := ts.pathLooks.Load()
	time.Sleep(d)
	return ts.pathLooks.Load() - before
}

// An idle node with no peers has no timer of the path loop's: it looks
// once, and again when a map arrives. With peers and nothing going on it
// looks now and then; while data passes, closely; and when a handshake was
// begun, once, when the answer is due.
func TestPathLoopLooksWhenThereIsSomethingToSee(t *testing.T) {
	_, ts := enrolledSession(t)
	const fast, slow, hot, answer = 20 * time.Millisecond, 400 * time.Millisecond, 200 * time.Millisecond, 150 * time.Millisecond
	shortPaths(ts, fast, slow, hot, answer)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ts.pathLoop(ctx)

	// No peers: the first look, and no other, however long it takes.
	eventually(t, 5*time.Second, "the first look", func() bool { return ts.pathLooks.Load() == 1 })
	never(t, 2*slow, "the path loop looked again with no peers and nothing new", func() bool { return ts.pathLooks.Load() > 1 })

	// A map with a peer: a look at once, then slow ones.
	peer := testPeer(t, "a", "10.96.0.1")
	peer.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:41820")}
	ts.apply(testMap(1, peer))
	eventually(t, slow/2, "a look when the map was applied", func() bool { return ts.pathLooks.Load() == 2 })
	if n := looksIn(ts, 3*slow+slow/2); n < 2 || n > 4 {
		t.Fatalf("%d looks in %v with an idle peer, want about 3 (one every %v)", n, 3*slow+slow/2, slow)
	}

	// Data: a look at once (the last was more than a fast wait ago), then
	// fast ones until some time after the last of it.
	before := ts.pathLooks.Load()
	ts.links.noteTraffic()
	eventually(t, slow/4, "a look when data passed", func() bool { return ts.pathLooks.Load() > before })
	eventually(t, slow, "fast looks after data", func() bool { return ts.pathLooks.Load() >= before+5 })
	time.Sleep(hot + 2*fast)
	if n := looksIn(ts, slow-2*fast); n > 2 {
		t.Fatalf("%d looks in %v, some time after the data: want the slow ones again", n, slow-2*fast)
	}

	// A handshake begun: one look, when its answer is due.
	time.Sleep(2 * fast) // (not within a look's own instant)
	before = ts.pathLooks.Load()
	begun := time.Now()
	ts.links.noteBegan()
	eventually(t, 5*time.Second, "a look for the handshake begun", func() bool {
		// (The slow looks go on meanwhile: one that comes before the
		// answer is due is not it.)
		return ts.pathLooks.Load() > before && time.Since(begun) >= answer
	})
	if n := ts.pathLooks.Load() - before; n > 3 {
		t.Fatalf("%d looks for one handshake begun", n)
	}

	// The peer leaves: no more looks.
	ts.apply(testMap(2))
	time.Sleep(slow / 4)
	before = ts.pathLooks.Load()
	never(t, 2*slow, "the path loop went on looking after the last peer left", func() bool { return ts.pathLooks.Load() > before })
}

// The loop passes the datapath's byte counters on, so the path selector
// judges by traffic: a peer nothing was sent to is idle, and its endpoint
// stays where it is.
func TestPathLoopPassesCounters(t *testing.T) {
	_, ts := enrolledSession(t)
	shortPaths(ts, 10*time.Millisecond, 50*time.Millisecond, 50*time.Millisecond, 50*time.Millisecond)
	peer := testPeer(t, "a", "10.96.0.1")
	peer.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:41820"), netip.MustParseAddrPort("198.51.100.10:41820")}
	ts.apply(testMap(1, peer))
	// A session that carried something, long ago.
	ts.dp.setStats(wgKey(peer), datapath.Stats{TxBytes: 4096, RxBytes: 4096, LastHandshake: time.Now().Add(-time.Hour)})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ts.pathLoop(ctx)
	eventually(t, 5*time.Second, "a few looks", func() bool { return ts.pathLooks.Load() >= 5 })
	info := ts.paths.Info(relaynet.Key(wgKey(peer)), pathStats(ts.dp.Stats()[wgKey(peer)]), time.Now())
	if info.Why != "idle" {
		t.Fatalf("a peer nothing is sent to: path %+v, want it called idle", info)
	}
	// Idle for many times the old five seconds per candidate, scaled or
	// not: the endpoint was never moved.
	time.Sleep(300 * time.Millisecond)
	if n := ts.dp.called("endpoint"); n != 0 {
		t.Fatalf("the idle peer's endpoint was moved %d times", n)
	}
}
