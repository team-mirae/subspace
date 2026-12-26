// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	mrand "math/rand/v2"
	"net/netip"
	"sync"
	"time"

	"github.com/team-mirae/subspace/client/meshtime"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/udpio"
)

// A test of a route says how soon it answers and how much it carries, each
// way (relayproto.PathMsg). It runs on the WireGuard socket beside whatever
// else that is doing, and moves no peer.
//
// One end sends as fast as the other shows arrives: it begins with a handful
// of datagrams, and is never further ahead of what was shown than a few times
// that. A report shows it by the token of a datagram (relayproto.PathData),
// and the numbers beside it count only as far as they can be true. So a node
// can't be made to send at an address that doesn't get it or doesn't want it,
// and a route that breaks ends its test.
//
// What a node sends for other nodes' tests is limited beyond that, for it may
// be on a host whose traffic is paid for: servedDay.
const (
	pathPings     = 10
	pathPingEvery = 50 * time.Millisecond
	pathPingWait  = time.Second

	// MaxPathTest is the longest a node sends or takes a test's data.
	MaxPathTest = 5 * time.Second
	// maxPathBytes is the most one way of a test may send on a network this
	// node is on itself; maxPathRouted is the same to any other address, where
	// traffic may cost somebody money.
	maxPathBytes  = 8 << 30
	maxPathRouted = 100 << 20
	// servedDay is the most a node sends in a day for the tests of one peer, and
	// servedDayAll for those of all: to addresses on its own networks (near),
	// and to any other (routed). Near ones are counted too, for an address can
	// look nearer than the peer is: a port that a container runtime publishes
	// may show the bridge's for everybody's.
	servedDayNear, servedDayNearAll     = 64 << 30, 128 << 30
	servedDayRouted, servedDayRoutedAll = 1 << 30, 2 << 30
	// servedLeast is how much of that must be left for a test to begin.
	servedLeast = 1 << 20

	reportEvery  = 20 * time.Millisecond
	reportSilent = 500 * time.Millisecond // without a report the sender stops
	blastBatch   = 32
	// Until something was shown to arrive, blastFirst datagrams go out every
	// blastAgain. After that no more than blastAhead, and blastTimes what did
	// arrive, are under way at once.
	blastFirst = 8
	blastAgain = 100 * time.Millisecond
	blastAhead = 64
	blastTimes = 4
	blastStart = 10e6 / 8               // bytes a second to begin with
	blastMost  = 100e9 / 8              // and at the most
	askTries   = 8                      // an ask is sent this often,
	askAgain   = 250 * time.Millisecond // so far apart
	// saltWait is how long a sender waits for the salt: the answer that brings
	// it to the other end may be lost as often as an ask.
	saltWait = askTries * askAgain

	// What a peer may ask of this node: askBurst tests in a row, then one
	// every 30 s. Asks are answered, whatever the answer, at answerRate.
	askRate, askBurst       = 1.0 / 30, 24
	answerRate, answerBurst = 8, 24
	pingRate, pingBurst     = 20, 60
)

// Errors of TestRoute.
var (
	ErrRouteSilent  = errors.New("no answer on this route")
	ErrPathOld      = errors.New("the peer answers probes on this route, but no tests (an older client, or kernel WireGuard)")
	ErrPathBusy     = errors.New("the peer is busy with another test; try again in a moment")
	ErrPathRefused  = errors.New("the peer takes tests only from nodes that may open connections to it")
	ErrPathSpent    = errors.New("the peer has sent as much for this node's tests as it does in a day; try again tomorrow")
	ErrPathStopped  = errors.New("the route stopped answering during the test")
	errPathThisBusy = errors.New("another test is running on this node")
	errPathOther    = errors.New("the peer's client tests routes in another way")
)

// RouteTest is what a test found. Up is what this node can send, Down what it
// can receive, in bits a second of what the route carried (UDP payload).
type RouteTest struct {
	Addr   netip.AddrPort `json:"addr"`
	At     time.Time      `json:"at"`
	RTT    time.Duration  `json:"rtt"` // the mean
	RTTMin time.Duration  `json:"rtt_min"`
	RTTMax time.Duration  `json:"rtt_max"`
	Lost   int            `json:"lost,omitempty"` // of pathPings pings
	Up     float64        `json:"up_bps,omitempty"`
	Down   float64        `json:"down_bps,omitempty"`
	// Through: the speeds are those of a TCP connection through the tunnel, both
	// ends' network interfaces included. Otherwise they are the route's alone:
	// the peer's client is from before such tests.
	Through  bool   `json:"through,omitempty"`
	SentUp   uint64 `json:"sent_up,omitempty"`   // bytes the test put on the route
	SentDown uint64 `json:"sent_down,omitempty"` // of which this much arrived
}

// pathTests is a Sock's part in tests, its own and its peers'.
type pathTests struct {
	mu      sync.Mutex
	allowed func(Key) bool // which peers may ask for one (SetPathPolicy)
	through Through        // tests through the tunnel (SetThrough); nil: none
	born    uint64         // asks from before this are copies: this node had not started yet
	seen    map[Key]*takenTimes
	asks    map[Key]*tokens
	answers map[Key]*tokens
	pings   map[Key]*tokens
	own     bool   // this node is testing a route
	serving bool   // a peer's test is running here
	stop    func() // ends that one

	near, routed served         // what was sent for peers' tests today
	lastAsk      map[Key]uint64 // the time of each peer's last ask: earlier ones are copies

	waiting map[uint64]*pathWait // by test (or ping) id
	doubts  map[Key]pathDoubt    // the last AskArrival of each peer
	sink    *pathSink            // the test whose data is arriving
}

// pathWait is a test (or a ping) that something is to come back about: from
// this peer, at this address, and from nobody else who learns the id.
type pathWait struct {
	peer Key
	addr netip.AddrPort
	ch   chan pathMsg
	// served: the test is the peer's. salt is this node's for its data.
	served bool
	salt   uint64
	// port is where a served test through the tunnel is waited for; preparing:
	// it is not known yet.
	port      uint16
	preparing bool
	// sinkKey is the pair's punch key if the answer to this node's ask is to
	// make ready for the data, which follows it at once.
	sinkKey []byte
}

// pathDoubt is a ping that asks whether this node's packets arrive.
type pathDoubt struct {
	id   uint64
	addr netip.AddrPort
}

// Through carries out tests through the tunnel, which is the owner's of the
// socket to do (client/daemon): it has the tunnel's address.
type Through interface {
	// Serve makes ready for a peer's test on the route from: it waits for the
	// peer's connection on port, which has to begin with salt. run is called
	// once, whatever comes of it. proved: the peer was told, and is at from; it
	// carries the test out, for dur and up to limit bytes, and returns what this
	// node sent. Otherwise it only clears away. down: this node is the one to
	// send. Until run nothing may be sent to from: it may not be the peer's. ctx
	// ends when the peer has what it asked for, or calls it off.
	Serve(ctx context.Context, peer Key, from netip.AddrPort, down bool, dur time.Duration, limit, salt uint64) (port uint16, run func(proved bool) uint64, err error)
	// Run is the asker's part: it connects to the peer's port and returns the
	// speed in bits a second and how much was sent, by either end.
	Run(ctx context.Context, peer Key, to netip.AddrPort, down bool, dur time.Duration, limit uint64, port uint16, salt uint64) (bps float64, sent uint64, err error)
}

// SetThrough sets what tests through the tunnel are done with. Without it they
// are of the route alone.
func (s *Sock) SetThrough(t Through) {
	s.tests.mu.Lock()
	s.tests.through = t
	s.tests.mu.Unlock()
}

type pathMsg struct {
	relayproto.PathMsg
	at time.Time
}

// pathSink counts the data of a test that arrives.
type pathSink struct {
	id   uint64
	data *relayproto.PathData
	once relayproto.Replay

	packets, seq, token uint64
	first, last         time.Time
	// marks are the bytes at moments since first, for the rate once the
	// sender has found its pace.
	marks []pathMark
}

type pathMark struct {
	at    time.Duration
	bytes uint64
}

func (t *pathSink) take(b []byte, now time.Time) {
	seq, token, err := t.data.Open(b)
	if err != nil || !t.once.Accept(seq) {
		return
	}
	if t.first.IsZero() {
		t.first = now
	}
	t.packets++
	if seq > t.seq {
		t.seq, t.token = seq, token
	}
	t.last = now
}

func (t *pathSink) bytes() uint64 { return t.packets * relayproto.PathDataLen }

func (t *pathSink) report() relayproto.PathMsg {
	return relayproto.PathMsg{Kind: relayproto.PathReport, ID: t.id, Packets: t.packets, Seq: t.seq, Token: t.token, Micros: uint64(max(t.last.Sub(t.first), 0) / time.Microsecond)}
}

// served is what a node sent for its peers' tests since day began, and how much
// it may.
type served struct {
	one, most uint64
	day       time.Time
	of        map[Key]uint64
	all       uint64
}

// left is how much there still is today for the tests of peer.
func (v *served) left(peer Key, now time.Time) uint64 {
	if v.day.IsZero() || now.Sub(v.day) >= 24*time.Hour {
		v.day, v.of, v.all = now, map[Key]uint64{}, 0
	}
	return min(v.one-min(v.of[peer], v.one), v.most-min(v.all, v.most))
}

func (v *served) add(peer Key, n uint64, now time.Time) {
	v.left(peer, now)
	v.of[peer] += n
	v.all += n
}

// account is where a test to a is counted, and the most it may send.
func (s *Sock) account(a netip.Addr) (*served, uint64) {
	if s.onLink(a) {
		return &s.tests.near, maxPathBytes
	}
	return &s.tests.routed, maxPathRouted
}

func newPathTests() pathTests {
	return pathTests{seen: map[Key]*takenTimes{}, asks: map[Key]*tokens{}, answers: map[Key]*tokens{}, pings: map[Key]*tokens{},
		waiting: map[uint64]*pathWait{}, doubts: map[Key]pathDoubt{}, lastAsk: map[Key]uint64{},
		near: served{one: servedDayNear, most: servedDayNearAll}, routed: served{one: servedDayRouted, most: servedDayRoutedAll}}
}

// pathRate is the rate of the latter part of a test: what came before was the
// sender looking for its pace.
func pathRate(marks []pathMark) float64 {
	if len(marks) < 2 {
		return 0
	}
	end := marks[len(marks)-1]
	from := marks[0]
	for _, m := range marks {
		if m.at > end.at*2/5 {
			break
		}
		from = m
	}
	if d := end.at - from.at; d > 0 && end.bytes > from.bytes {
		return float64(end.bytes-from.bytes) * 8 / d.Seconds()
	}
	return 0
}

// TestMark is how much of a test had arrived at a moment after its first byte.
type TestMark struct {
	At    time.Duration
	Bytes uint64
}

// TestRate is the rate of a test in bits a second, without its first part.
func TestRate(marks []TestMark) float64 {
	m := make([]pathMark, len(marks))
	for i, k := range marks {
		m[i] = pathMark{k.At, k.Bytes}
	}
	return pathRate(m)
}

// SetPathPolicy sets which peers may test their routes to this node: with
// none set, no peer may. Nor may any without SetCallFilter, which keeps out the
// addresses a test must not go to (the mesh's own: it would load the tunnel,
// and a relay with it).
func (s *Sock) SetPathPolicy(f func(peer Key) bool) {
	born := meshtime.Millis(s.Date())
	s.tests.mu.Lock()
	s.tests.allowed, s.tests.born = f, born
	s.tests.mu.Unlock()
}

// pathSend sends m to peer at an address of its.
func (s *Sock) pathSend(peer Key, to netip.AddrPort, m relayproto.PathMsg) error {
	b, err := s.pathFrame(peer, m)
	if err != nil {
		return err
	}
	_, err = s.udp.WriteToUDPAddrPort(b, to)
	return err
}

// pathFrame seals m for peer.
func (s *Sock) pathFrame(peer Key, m relayproto.PathMsg) ([]byte, error) {
	key := s.punchKey(peer)
	if key == nil {
		return nil, ErrRouteSilent
	}
	date := s.Date()
	s.mu.Lock()
	ms := s.nextMs(peer, date, 1)
	s.mu.Unlock()
	return relayproto.SealPathMsg(relayproto.PathKey(key, s.self), relayproto.PunchTag(key, relayproto.PunchEpochOf(date), s.self), ms, m)
}

// handlePathMsg takes a PathMsg: who sent it is found and checked like a
// Punch2's sender.
func (s *Sock) handlePathMsg(b []byte, from netip.AddrPort) { s.takePathMsg(b, from, false) }

// takePathMsg is handlePathMsg; packed: it came in a pack (relayproto.PackAsk),
// and nothing else does than the ask for those.
func (s *Sock) takePathMsg(b []byte, from netip.AddrPort, packed bool) {
	tag, ms, err := relayproto.PathMsgFrom(b)
	if err != nil {
		return
	}
	date := s.Date()
	peer, ok := s.peerOfTag(tag, date)
	if !ok {
		return
	}
	key := s.punchKey(peer)
	if key == nil {
		return
	}
	m, err := relayproto.OpenPathMsg(b, relayproto.PathKey(key, peer))
	if err != nil {
		return
	}
	s.mu.Lock()
	filter := s.callFilter
	s.mu.Unlock()
	if filter == nil || len(filter([]netip.AddrPort{from})) == 0 {
		return
	}
	now := time.Now()
	t := &s.tests
	t.mu.Lock()
	defer t.mu.Unlock()
	if !takeTime(t.seen, peer, ms, meshtime.Millis(date)) {
		return
	}
	if packed || m.Code == relayproto.PathPacks && (m.Kind == relayproto.PathPing || m.Kind == relayproto.PathPong) {
		switch {
		case packed && m.Kind == relayproto.PathPing && m.Code == relayproto.PathPacks:
			if s.packsWanted(peer, from, m, now) {
				s.pathSend(peer, from, relayproto.PathMsg{Kind: relayproto.PathPong, Code: relayproto.PathPacks, ID: m.ID})
			}
		case !packed && m.Kind == relayproto.PathPong:
			s.packsTaken(peer, from, m.ID, now)
		}
		return
	}
	switch m.Kind {
	case relayproto.PathPing:
		if paced(t.pings, peer, now, pingRate, pingBurst) {
			a := relayproto.PathMsg{Kind: relayproto.PathPong, ID: m.ID}
			if _, paths := s.relays(); m.Code == relayproto.PathArrives && paths != nil && paths.arrived(peer, from, now) {
				a.Code = relayproto.PathArrives
			}
			s.pathSend(peer, from, a)
		}
	case relayproto.PathAsk:
		if !paced(t.answers, peer, now, answerRate, answerBurst) {
			return
		}
		// (A clock that was set back takes the marks along: asks dated now are
		// no copies.)
		today := meshtime.Millis(date)
		t.born = min(t.born, today)
		if last := t.lastAsk[peer]; ms < t.born || ms <= last && last <= today+takenWindow {
			// From before this node started, or before the peer's last: a
			// copy, most likely. (Or the peer's clock is behind; the times
			// taken alone would not do, for they remember only so many that
			// were ahead, and a test's reports are many.)
			s.pathSend(peer, from, relayproto.PathMsg{Kind: relayproto.PathAnswer, Code: relayproto.PathBusy, ID: m.ID})
			return
		}
		if len(t.lastAsk) >= 4096 {
			clear(t.lastAsk)
		}
		t.lastAsk[peer] = ms
		s.asked(peer, key, from, m, now)
	default:
		if d, ok := t.doubts[peer]; ok && m.Kind == relayproto.PathPong && d.id == m.ID && d.addr == from {
			delete(t.doubts, peer)
			if _, paths := s.relays(); m.Code == relayproto.PathArrives && paths != nil {
				paths.arrives(peer, from, now)
			}
			return
		}
		w := t.waiting[m.ID]
		if w == nil || w.peer != peer || w.addr != from {
			return
		}
		if w.served && !t.allowed(peer) {
			t.stop() // not any more
			return
		}
		if m.Kind == relayproto.PathAnswer && m.Code == relayproto.PathOK && w.sinkKey != nil && t.sink == nil {
			t.sink = s.newSink(peer, w.sinkKey, m.ID, m.Token)
		}
		select {
		case w.ch <- pathMsg{m, now}:
		default: // the test is behind; the next report says as much
		}
	}
}

// AskArrival asks a peer whether this node's packets arrive on the route to
// (Paths.Doubts). A client that doesn't know the question has no orders, and
// would send where they come from if they did.
func (s *Sock) AskArrival(peer Key, to netip.AddrPort) {
	d := pathDoubt{newPathID(), unmapPort(to)}
	t := &s.tests
	t.mu.Lock()
	if len(t.doubts) >= 4096 {
		clear(t.doubts)
	}
	t.doubts[peer] = d
	t.mu.Unlock()
	s.pathSend(peer, to, relayproto.PathMsg{Kind: relayproto.PathPing, Code: relayproto.PathArrives, ID: d.id})
}

// paced takes a token of peer's.
func paced(of map[Key]*tokens, peer Key, now time.Time, rate, burst float64) bool {
	tk := of[peer]
	if tk == nil {
		if len(of) >= 4096 {
			clear(of)
		}
		tk = &tokens{n: burst, at: now}
		of[peer] = tk
	}
	return tk.take(now, rate, burst)
}

// asked answers a peer's ask for a test, and begins it if it may have one.
// s.tests.mu is held.
func (s *Sock) asked(peer Key, key []byte, from netip.AddrPort, m relayproto.PathMsg, now time.Time) {
	t := &s.tests
	acc, _ := s.account(from.Addr())
	a := relayproto.PathMsg{Kind: relayproto.PathAnswer, Code: relayproto.PathOK, ID: m.ID}
	w := t.waiting[m.ID]
	switch {
	case t.allowed == nil || !t.allowed(peer):
		a.Code = relayproto.PathRefused
	case w != nil && w.served && w.peer == peer && w.addr == from:
		if w.preparing {
			return // it is answered in a moment
		}
		a.Token, a.Packets = w.salt, uint64(w.port) // the ask again: the answer to it was lost
	case w != nil || t.serving || t.own:
		a.Code = relayproto.PathBusy
	case m.Down && acc.left(peer, now) < servedLeast:
		a.Code = relayproto.PathSpent
	case !paced(t.asks, peer, now, askRate, askBurst):
		a.Code = relayproto.PathBusy
	default:
		w = &pathWait{peer: peer, addr: from, ch: make(chan pathMsg, 64), served: true}
		if m.Code == relayproto.PathThrough && t.through != nil {
			dur := min(time.Duration(m.Millis)*time.Millisecond, MaxPathTest)
			ctx, cancel := context.WithTimeout(context.Background(), dur+7*time.Second+saltWait) // (what Serve may take, and the salt)
			w.salt, w.preparing = newPathID(), true
			t.waiting[m.ID], t.serving, t.stop = w, true, cancel
			go s.serveThrough(ctx, cancel, t.through, w, m, dur)
			return
		}
		if m.Down {
			w.salt = newPathID()
			a.Token = w.salt
		} else if t.sink = s.newSink(peer, key, m.ID, m.Token); t.sink == nil {
			return
		}
		dur := min(time.Duration(m.Millis)*time.Millisecond, MaxPathTest)
		ctx, cancel := context.WithTimeout(context.Background(), dur+time.Second+saltWait)
		t.waiting[m.ID], t.serving, t.stop = w, true, cancel
		// (The answer first: it says how to read the data.)
		s.pathSend(peer, from, a)
		go s.serveTest(ctx, cancel, w, key, m, dur)
		return
	}
	s.pathSend(peer, from, a)
}

// serveThrough is the asked node's part of a test through the tunnel.
func (s *Sock) serveThrough(ctx context.Context, cancel func(), th Through, w *pathWait, m relayproto.PathMsg, dur time.Duration) {
	defer cancel()
	t := &s.tests
	acc, most := s.account(w.addr.Addr())
	t.mu.Lock()
	most = min(most, acc.left(w.peer, time.Now()))
	t.mu.Unlock()
	port, run, err := th.Serve(ctx, w.peer, w.addr, m.Down, dur, most, w.salt)
	a := relayproto.PathMsg{Kind: relayproto.PathAnswer, Code: relayproto.PathOK, ID: m.ID, Token: w.salt, Packets: uint64(port)}
	if err != nil {
		a.Code, a.Token, a.Packets = relayproto.PathBusy, 0, 0
	}
	t.mu.Lock()
	w.port, w.preparing = port, false
	t.mu.Unlock()
	s.pathSend(w.peer, w.addr, a)
	var sent uint64
	if err == nil {
		// The ask may be a copy that somebody on the way sent from another
		// address, ahead of the peer's own. So the peer isn't sent to there
		// before it has shown the salt from there, as in the other kind of test.
		proved := make(chan struct{})
		go s.watchThrough(ctx, cancel, w, proved)
		shown := false
		select {
		case <-proved:
			shown = true
		case <-time.After(saltWait):
		case <-ctx.Done():
		}
		sent = run(shown)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if m.Down {
		acc.add(w.peer, sent, time.Now())
	}
	delete(t.waiting, m.ID)
	t.serving = false
}

// watchThrough hears what the asker says during a test through the tunnel, and
// closes proved when it shows the salt. The test ends if the asker calls it off,
// may not test any more, or the socket closes.
func (s *Sock) watchThrough(ctx context.Context, cancel func(), w *pathWait, proved chan struct{}) {
	t := &s.tests
	may := time.NewTicker(250 * time.Millisecond)
	defer may.Stop()
	shown := false
	for {
		select {
		case m := <-w.ch:
			switch {
			case m.Kind == relayproto.PathStop: // called off, or it has all it asked for
				cancel()
			case m.Kind == relayproto.PathReport && m.Token == w.salt && !shown:
				shown = true
				close(proved)
			}
		case <-may.C:
			t.mu.Lock()
			ok := t.allowed != nil && t.allowed(w.peer)
			t.mu.Unlock()
			if !ok {
				cancel()
			}
		case <-ctx.Done():
			return
		case <-s.closed:
			cancel()
			return
		}
	}
}

// testThrough is one way of a test through the tunnel. ok is false if the peer
// doesn't do them.
func (s *Sock) testThrough(ctx context.Context, th Through, peer Key, to netip.AddrPort, down bool, dur time.Duration) (bps float64, sent uint64, ok bool, err error) {
	id := newPathID()
	w, done := s.tests.wait(id, peer, to, nil)
	defer done()
	a, err := s.ask(ctx, w, relayproto.PathMsg{Kind: relayproto.PathAsk, Code: relayproto.PathThrough, Down: down, ID: id, Millis: uint16(dur / time.Millisecond), Token: newPathID()})
	if err != nil {
		return 0, 0, true, err
	}
	if a.Packets == 0 || a.Packets > 0xffff { // it took the ask for one of the other kind
		s.pathStop(w, id, errPathOther)
		return 0, 0, false, nil
	}
	// Show the salt, until it must have been heard.
	over := make(chan struct{})
	defer close(over)
	go func() {
		for range askTries {
			s.pathSend(peer, to, relayproto.PathMsg{Kind: relayproto.PathReport, ID: id, Token: a.Token})
			select {
			case <-time.After(askAgain):
			case <-over:
				return
			}
		}
	}()
	_, limit := s.account(to.Addr())
	bps, sent, err = th.Run(ctx, peer, to, down, dur, limit, uint16(a.Packets), a.Token)
	s.pathStop(w, id, err)
	return bps, sent, true, err
}

// onLink reports whether a is on a network this node is on itself.
func (s *Sock) onLink(a netip.Addr) bool {
	_, paths := s.relays()
	return paths != nil && paths.onLink(a.Unmap())
}

// newSink makes ready for the data peer sends in the test id.
func (s *Sock) newSink(peer Key, key []byte, id, salt uint64) *pathSink {
	d, err := relayproto.NewPathData(relayproto.PathTestKey(relayproto.PathKey(key, peer), id, salt), id)
	if err != nil {
		return nil
	}
	return &pathSink{id: id, data: d, token: salt}
}

// handlePathData takes a test's data. Nothing is asked for and nothing is
// answered here: the reports go out by the clock.
func (s *Sock) handlePathData(b []byte) {
	id, err := relayproto.PathDataTest(b)
	if err != nil {
		return
	}
	t := &s.tests
	t.mu.Lock()
	if t.sink != nil && t.sink.id == id {
		t.sink.take(b, time.Now())
	}
	t.mu.Unlock()
}

// serveTest is the asked node's part of a test.
func (s *Sock) serveTest(ctx context.Context, cancel func(), w *pathWait, key []byte, m relayproto.PathMsg, dur time.Duration) {
	defer cancel()
	t := &s.tests
	if m.Down {
		acc, most := s.account(w.addr.Addr())
		t.mu.Lock()
		most = min(most, acc.left(w.peer, time.Now()))
		t.mu.Unlock()
		_, sent, err := s.blast(ctx, w, key, m.ID, dur, most)
		s.pathStop(w, m.ID, err)
		t.mu.Lock()
		acc.add(w.peer, sent, time.Now())
		t.mu.Unlock()
	} else {
		s.collect(ctx, w, m.ID)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.waiting, m.ID)
	if t.sink != nil && t.sink.id == m.ID {
		t.sink = nil
	}
	t.serving = false
}

// pathStop tells the other end that this one is done with the test id, or that
// it was cut short (err). Three times: one that is lost costs a second, and the
// test its result.
func (s *Sock) pathStop(w *pathWait, id uint64, err error) {
	m := relayproto.PathMsg{Kind: relayproto.PathStop, ID: id}
	if err != nil {
		m.Code = relayproto.PathCut
	}
	for range 3 {
		s.pathSend(w.peer, w.addr, m)
	}
}

// collect reports to the sender of a test what arrives of it, until nothing
// more does, the sender says so or ctx ends. whole: the sender said that it is
// done, and not that the test was cut short.
//
// The reports begin before the data: the first ones carry the salt, and the
// sender waits for that.
func (s *Sock) collect(ctx context.Context, w *pathWait, id uint64) (whole bool) {
	tick := time.NewTicker(reportEvery)
	defer tick.Stop()
	last, quiet := time.Now(), saltWait
	t := &s.tests
	for done := false; !done; {
		select {
		case <-ctx.Done():
			done = true
		case <-s.closed:
			done = true
		case m := <-w.ch:
			done = m.Kind == relayproto.PathStop
			whole = done && m.Code != relayproto.PathCut
		case <-tick.C:
		}
		now := time.Now()
		t.mu.Lock()
		k := t.sink
		if k == nil || k.id != id {
			t.mu.Unlock()
			return false
		}
		if k.packets > 0 {
			last, quiet = k.last, 2*reportSilent
			if n := len(k.marks); n == 0 || k.marks[n-1].bytes != k.bytes() {
				k.marks = append(k.marks, pathMark{k.last.Sub(k.first), k.bytes()})
			}
		}
		r := k.report()
		t.mu.Unlock()
		if now.Sub(last) > quiet {
			return false
		}
		if !done {
			s.pathSend(w.peer, w.addr, r)
		}
	}
	return whole
}

// blastTokens are the tokens in the datagrams of one test: random to whoever
// doesn't have the secret. Those of a batch have the same.
type blastTokens [32]byte

func newBlastTokens() *blastTokens {
	var t blastTokens
	rand.Read(t[:])
	return &t
}

func (t *blastTokens) of(seq uint64) uint64 {
	m := hmac.New(sha256.New, t[:])
	m.Write(binary.BigEndian.AppendUint64(nil, seq/blastBatch))
	return binary.BigEndian.Uint64(m.Sum(nil))
}

// blastPace is what the reports of a test say about how fast to send.
type blastPace struct {
	tokens *blastTokens
	salt   uint64
	begun  time.Time
	rate   float64 // bytes a second
	// was is the last report that was taken, and set the one the rate was last
	// set by.
	was, set relayproto.PathMsg
	marks    []pathMark
}

// take takes a report, seq being the last datagram sent. It reports false for
// one that can't be true: its sender doesn't have the datagram it says it has,
// or more arrived, or in more time, than can have.
func (p *blastPace) take(m pathMsg, seq uint64) bool {
	if m.Kind == relayproto.PathReport && m.Seq == 0 && m.Packets == 0 && p.was.Seq == 0 {
		return m.Token == p.salt // nothing yet, from where the salt went
	}
	if m.Kind != relayproto.PathReport || m.Seq == 0 || m.Seq > seq || m.Packets == 0 || m.Packets > m.Seq ||
		m.Seq < p.was.Seq || m.Packets < p.was.Packets || m.Micros < p.was.Micros ||
		m.Micros > uint64((m.at.Sub(p.begun)+blastAgain)/time.Microsecond) ||
		m.Token != p.tokens.of(m.Seq) {
		return false
	}
	if m.Packets == p.was.Packets {
		return true
	}
	p.was = m.PathMsg
	p.marks = append(p.marks, pathMark{time.Duration(m.Micros) * time.Microsecond, m.Packets * relayproto.PathDataLen})
	dt := float64(m.Micros-p.set.Micros) / 1e6
	if p.set.Packets > 0 && dt < 0.01 || dt <= 0 {
		return true // too short to say anything
	}
	n := float64(m.Packets - p.set.Packets)
	got := n * relayproto.PathDataLen / dt
	switch lost := 1 - n/max(float64(m.Seq-p.set.Seq), n); {
	case lost < 0.02:
		// No further ahead of what arrives than this, or a sender that can't
		// keep its pace would run away from it.
		p.rate = min(max(p.rate, min(p.rate*1.3, 3*got)), blastMost)
	case lost > 0.05:
		p.rate = max(min(p.rate, got*1.02), blastStart/10)
	}
	p.set = m.PathMsg
	return true
}

// most is how many datagrams may have been sent by now.
func (p *blastPace) most(now time.Time) uint64 {
	if p.was.Seq == 0 {
		return blastFirst * (1 + uint64(now.Sub(p.begun)/blastAgain))
	}
	return p.was.Seq + blastAhead + blastTimes*p.was.Packets
}

// blast sends the data of the test w at the pace its reports allow, for dur or
// up to limit bytes, and returns what they said arrived when, and how much was
// sent. It sends nothing until a report has shown the salt, which went to that
// address and nowhere else, or came from there.
func (s *Sock) blast(ctx context.Context, w *pathWait, key []byte, id uint64, dur time.Duration, limit uint64) (marks []pathMark, sent uint64, err error) {
	d, err := relayproto.NewPathData(relayproto.PathTestKey(relayproto.PathKey(key, s.self), id, w.salt), id)
	if err != nil {
		return nil, 0, err
	}
	out := udpio.NewWriter(s.udp)
	ds := make([]udpio.Datagram, blastBatch)
	bufs := make([][]byte, blastBatch)
	for i := range bufs {
		bufs[i] = make([]byte, 0, relayproto.PathDataLen)
	}
	p := &blastPace{tokens: newBlastTokens(), salt: w.salt, rate: blastStart}
	for by, shown := time.After(saltWait), false; !shown; {
		select {
		case m := <-w.ch:
			if m.Kind == relayproto.PathStop {
				return nil, 0, ErrPathStopped
			}
			shown = p.take(m, 0)
		case <-by:
			return nil, 0, ErrPathStopped
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-s.closed:
			return nil, 0, ErrClosed
		}
	}
	begun := time.Now()
	p.begun = begun
	last, heard := begun, begun
	budget := 0.0
	var seq, token uint64
	take := func(m pathMsg) {
		if p.take(m, seq) {
			heard = m.at
		}
	}
	for {
		now := time.Now()
		if now.Sub(begun) >= dur || sent+relayproto.PathDataLen > limit {
			break
		}
		if now.Sub(heard) > reportSilent {
			return p.marks, sent, ErrPathStopped
		}
		select {
		case <-ctx.Done():
			return p.marks, sent, ctx.Err()
		case <-s.closed:
			return p.marks, sent, ErrClosed
		case m := <-w.ch:
			if m.Kind == relayproto.PathStop {
				return p.marks, sent, ErrPathStopped
			}
			take(m)
			continue
		default:
		}
		budget = min(budget+now.Sub(last).Seconds()*p.rate, max(p.rate/100, blastBatch*relayproto.PathDataLen))
		last = now
		n := min(uint64(budget/relayproto.PathDataLen), blastBatch, (limit-sent)/relayproto.PathDataLen)
		if most := p.most(now); seq < most {
			n = min(n, most-seq)
		} else {
			n = 0
		}
		if n == 0 {
			select {
			case m := <-w.ch:
				if m.Kind == relayproto.PathStop {
					return p.marks, sent, ErrPathStopped
				}
				take(m)
			case <-time.After(500 * time.Microsecond):
			case <-ctx.Done():
			}
			continue
		}
		for i := range n {
			if seq++; seq%blastBatch == 0 || seq == 1 {
				token = p.tokens.of(seq)
			}
			bufs[i] = d.Seal(bufs[i][:0], seq, token)
			ds[i] = udpio.Datagram{B: bufs[i], Addr: w.addr}
		}
		out.Send(ds[:n])
		sent += n * relayproto.PathDataLen
		budget -= float64(n) * relayproto.PathDataLen
	}
	// What is still under way.
	settle := time.After(5 * reportEvery)
	for {
		select {
		case m := <-w.ch:
			if m.Kind == relayproto.PathStop {
				return p.marks, sent, nil
			}
			take(m)
		case <-settle:
			return p.marks, sent, nil
		case <-ctx.Done():
			return p.marks, sent, nil
		}
	}
}

func newPathID() uint64 {
	var b [8]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}

// wait makes ready for what comes back from peer at addr about id. sinkKey:
// see pathWait.
func (t *pathTests) wait(id uint64, peer Key, addr netip.AddrPort, sinkKey []byte) (w *pathWait, done func()) {
	w = &pathWait{peer: peer, addr: unmapPort(addr), ch: make(chan pathMsg, 64), sinkKey: sinkKey}
	t.mu.Lock()
	t.waiting[id] = w
	t.mu.Unlock()
	return w, func() {
		t.mu.Lock()
		delete(t.waiting, id)
		if t.sink != nil && t.sink.id == id {
			t.sink = nil
		}
		t.mu.Unlock()
	}
}

// begin takes the one place for a test of this node's own. A peer's test that
// is running makes way: a peer could otherwise keep this node's user from
// testing for as long as it liked.
func (t *pathTests) begin(ctx context.Context) error {
	t.mu.Lock()
	if t.own {
		t.mu.Unlock()
		return errPathThisBusy
	}
	t.own = true // no peer's begins from here on
	for t.serving {
		t.stop()
		t.mu.Unlock()
		select {
		case <-time.After(5 * time.Millisecond):
		case <-ctx.Done():
			t.end()
			return ctx.Err()
		}
		t.mu.Lock()
	}
	t.mu.Unlock()
	return nil
}

func (t *pathTests) end() {
	t.mu.Lock()
	t.own = false
	t.mu.Unlock()
}

// TestRoute tests one route to a peer: pathPings pings, then load, up and
// down, for dur each (0: only the pings). The peer must be a current one and
// to an address of its.
func (s *Sock) TestRoute(ctx context.Context, peer Key, to netip.AddrPort, dur time.Duration) (RouteTest, error) {
	res := RouteTest{Addr: to, At: time.Now()}
	key := s.punchKey(peer)
	if key == nil {
		return res, ErrRouteSilent
	}
	if err := s.tests.begin(ctx); err != nil {
		return res, err
	}
	defer s.tests.end()
	if err := s.pathPing(ctx, peer, to, &res); err != nil {
		return res, err
	}
	if dur <= 0 {
		return res, nil
	}
	dur = min(dur, MaxPathTest)
	s.tests.mu.Lock()
	th := s.tests.through
	s.tests.mu.Unlock()
	if th != nil {
		up, sent, ok, err := s.testThrough(ctx, th, peer, to, false, dur)
		if err != nil {
			return res, err
		}
		if ok {
			res.Through, res.Up, res.SentUp = true, up, sent
			res.Down, res.SentDown, _, err = s.testThrough(ctx, th, peer, to, true, dur)
			return res, err
		}
	}
	var err error
	if res.Up, res.SentUp, err = s.testUp(ctx, peer, key, to, dur); err != nil {
		return res, err
	}
	res.Down, res.SentDown, err = s.testDown(ctx, peer, key, to, dur)
	return res, err
}

func (s *Sock) pathPing(ctx context.Context, peer Key, to netip.AddrPort, res *RouteTest) error {
	s.Measure(peer, []netip.AddrPort{to}) // a client before these tests answers this one
	id := newPathID()
	waits := make([]*pathWait, pathPings)
	sent := make([]time.Time, pathPings)
	for i := range pathPings {
		w, done := s.tests.wait(id+uint64(i), peer, to, nil)
		defer done()
		waits[i], sent[i] = w, time.Now()
		s.pathSend(peer, to, relayproto.PathMsg{Kind: relayproto.PathPing, ID: id + uint64(i)})
		select {
		case <-time.After(pathPingEvery):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	wait, cancel := context.WithTimeout(ctx, pathPingWait)
	defer cancel()
	var sum time.Duration
	n := 0
	for i, w := range waits {
		var m pathMsg
		select {
		case m = <-w.ch:
		case <-wait.Done():
			// What came in time counts, whichever the select took.
			select {
			case m = <-w.ch:
			default:
				continue
			}
		}
		rtt := m.at.Sub(sent[i])
		sum += rtt
		if n == 0 || rtt < res.RTTMin {
			res.RTTMin = rtt
		}
		res.RTTMax = max(res.RTTMax, rtt)
		n++
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	res.Lost = pathPings - n
	if n == 0 {
		if _, paths := s.relays(); paths.answeredSince(peer, to, res.At) {
			return ErrPathOld
		}
		return ErrRouteSilent
	}
	res.RTT = sum / time.Duration(n)
	return nil
}

// ask asks for a test and waits until the peer agrees.
func (s *Sock) ask(ctx context.Context, w *pathWait, m relayproto.PathMsg) (answer relayproto.PathMsg, err error) {
	failed := ErrPathStopped
	for tries := askTries; tries > 0; tries-- {
		if err := s.pathSend(w.peer, w.addr, m); err != nil {
			return answer, err
		}
		again := time.After(askAgain)
		for waiting := true; waiting; {
			select {
			case a := <-w.ch:
				if a.Kind != relayproto.PathAnswer {
					continue
				}
				switch a.Code {
				case relayproto.PathOK:
					return a.PathMsg, nil
				case relayproto.PathBusy:
					// Often with the test before, whose end it is still
					// waiting for. Or with an ask of its own, to this node: the
					// one that goes on longer has its test.
					if failed != ErrPathBusy {
						tries += mrand.IntN(askTries / 2)
					}
					failed = ErrPathBusy
				case relayproto.PathSpent:
					return answer, ErrPathSpent
				default:
					return answer, ErrPathRefused
				}
			case <-again:
				waiting = false
			case <-ctx.Done():
				return answer, ctx.Err()
			}
		}
	}
	return answer, failed
}

func (s *Sock) testUp(ctx context.Context, peer Key, key []byte, to netip.AddrPort, dur time.Duration) (float64, uint64, error) {
	id := newPathID()
	w, done := s.tests.wait(id, peer, to, nil)
	defer done()
	w.salt = newPathID()
	if _, err := s.ask(ctx, w, relayproto.PathMsg{Kind: relayproto.PathAsk, ID: id, Millis: uint16(dur / time.Millisecond), Token: w.salt}); err != nil {
		return 0, 0, err
	}
	_, limit := s.account(to.Addr())
	marks, sent, err := s.blast(ctx, w, key, id, dur, limit)
	s.pathStop(w, id, err)
	if err != nil {
		return 0, sent, err
	}
	return pathRate(marks), sent, nil
}

func (s *Sock) testDown(ctx context.Context, peer Key, key []byte, to netip.AddrPort, dur time.Duration) (float64, uint64, error) {
	id := newPathID()
	w, done := s.tests.wait(id, peer, to, key)
	defer done()
	if _, err := s.ask(ctx, w, relayproto.PathMsg{Kind: relayproto.PathAsk, Down: true, ID: id, Millis: uint16(dur / time.Millisecond)}); err != nil {
		return 0, 0, err
	}
	t := &s.tests
	t.mu.Lock()
	k := t.sink
	t.mu.Unlock()
	if k == nil || k.id != id {
		return 0, 0, ErrPathStopped
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, dur+time.Second+saltWait)
	defer cancel()
	whole := s.collect(ctx, w, id)
	if err := parent.Err(); err != nil {
		s.pathStop(w, id, err)
		return 0, 0, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	// (Without the sender's word that it is done, one that went on for most of
	// its time is as good.)
	if k.packets == 0 || !whole && k.last.Sub(k.first) < dur*4/5 {
		return 0, k.bytes(), ErrPathStopped
	}
	return pathRate(k.marks), k.bytes(), nil
}
