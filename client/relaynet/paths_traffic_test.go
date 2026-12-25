// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func aps(ss ...string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range ss {
		out = append(out, ap(s))
	}
	return out
}

// sim is one peer in a datapath that reports traffic, driven a second at a
// time: it applies the endpoint changes Evaluate asks for, and records
// them.
type sim struct {
	t     *testing.T
	p     *Paths
	m     *Manager
	k     Key
	now   time.Time
	st    PeerStats
	moves []netip.AddrPort
}

func newSim(t *testing.T, cands []netip.AddrPort, relays ...string) *sim {
	m := managerWith(t, relays...)
	var p *Paths
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	s := &sim{t: t, p: p, m: m, now: time.Unix(1_800_000_000, 0)}
	s.k[0] = 9
	p.SetPeers(map[Key][]netip.AddrPort{s.k: cands})
	// The datapath's counters as Paths first sees them: whatever they are,
	// they say nothing about when.
	s.st = PeerStats{Endpoint: p.Initial(s.k), RxBytes: 5000, TxBytes: 7000}
	p.Evaluate(map[Key]PeerStats{s.k: s.st}, s.now)
	return s
}

func (s *sim) virt() netip.AddrPort { return s.p.Virtual(s.k, VirtualWGPort) }

// tick is one second: send says the datapath sent to the peer in it,
// answer that something authentic came back (which makes a kernel or
// userspace WireGuard roam to where it came from: the endpoint in use).
func (s *sim) tick(send, answer bool) {
	s.now = s.now.Add(time.Second)
	if send {
		s.st.TxBytes += 148
	}
	if answer {
		s.st.RxBytes += 92
		// A session with traffic both ways is rekeyed every two minutes.
		if !s.st.LastHandshake.IsZero() && s.now.Sub(s.st.LastHandshake) > 120*time.Second {
			s.st.LastHandshake = s.now
		}
	}
	if ep, ok := s.p.Evaluate(map[Key]PeerStats{s.k: s.st}, s.now)[s.k]; ok {
		s.st.Endpoint = ep
		s.moves = append(s.moves, ep)
	}
}

// run ticks n seconds; a send every `every` seconds (0: none), never
// answered.
func (s *sim) run(n, every int) {
	for i := range n {
		s.tick(every > 0 && i%every == 0, false)
	}
}

// handshake completes one on the current endpoint.
func (s *sim) handshake() {
	s.st.LastHandshake = s.now
	s.tick(true, true)
}

func (s *sim) pp() *pathPeer {
	s.p.mu.Lock()
	defer s.p.mu.Unlock()
	return s.p.peers[s.k]
}

// A peer nothing is sent to is idle, not broken: its endpoint stays where
// it is. Without a handshake in 150 s (WireGuard makes none without
// traffic) it used to be moved every 5 s, to the relay most of the time,
// 360 to 514 times an hour (P3).
func TestIdlePeerEndpointRests(t *testing.T) {
	pub, lan := ap("203.0.113.7:41820"), ap("172.17.0.1:41820")
	s := newSim(t, []netip.AddrPort{pub, lan}, "aws", "cafe24")
	s.run(3600, 0)
	if len(s.moves) != 0 || s.st.Endpoint != pub {
		t.Fatalf("an idle peer's endpoint moved %d times in an hour, to %v", len(s.moves), s.st.Endpoint)
	}
	// A session that goes quiet is the same: the handshake ages, the
	// endpoint that worked stays.
	s.handshake()
	for range 30 {
		s.tick(true, true)
	}
	s.run(900, 0)
	if len(s.moves) != 0 || s.st.Endpoint != pub || s.pp().good != pub {
		t.Fatalf("a quiet session's endpoint moved: %v", s.moves)
	}
	if info := s.p.Info(s.k, s.st, s.now); info.Mode != ModeNone || info.Why != "idle" {
		t.Fatalf("info for an idle peer: %+v", info)
	}
	// Persistent keepalives every 25 s that nothing answers are not an
	// attempt at anything either.
	s.run(600, 25)
	if len(s.moves) != 0 {
		t.Fatalf("unanswered keepalives moved the endpoint: %v", s.moves)
	}
}

// Without a session every send is a handshake message, one every 5 s. An
// address that never answered gets one and three seconds for its answer,
// so each retry goes to the next endpoint; the relay gets three.
func TestAttemptWalksWithTheSends(t *testing.T) {
	c := aps("203.0.113.7:41820", "203.0.113.7:50123", "198.51.100.9:41820")
	s := newSim(t, c, "aws")
	at := map[netip.AddrPort]int{} // second of each move
	for i := range 30 {
		before := len(s.moves)
		s.tick(i%5 == 0, false)
		if len(s.moves) > before {
			at[s.moves[len(s.moves)-1]] = i
		}
	}
	want := []netip.AddrPort{c[1], c[2], s.virt(), c[0]}
	if !slices.Equal(s.moves, want) {
		t.Fatalf("walk %v, want %v", s.moves, want)
	}
	// Sends at 0, 5, 10, ...: each direct move is after a send had its
	// three seconds and before the next send; the relay kept three sends.
	if at[c[1]] != 3 || at[c[2]] != 8 || at[s.virt()] != 13 || at[c[0]] != 28 {
		t.Fatalf("moves at seconds %v", at)
	}
	if got := s.pp().why; got != "no answer on any path" {
		t.Fatalf("why %q", got)
	}
	// The datapath gives up (WireGuard does after 90 s): the endpoint goes
	// back to where the next attempt should start.
	s.moves = nil
	s.run(20, 0)
	if !slices.Equal(s.moves, []netip.AddrPort{c[0]}) && len(s.moves) != 0 {
		t.Fatalf("after the attempt: %v", s.moves)
	}
	if s.st.Endpoint != c[0] {
		t.Fatalf("an idle peer rests at %v, want the best candidate", s.st.Endpoint)
	}
}

// Every new attempt starts at the endpoint that last answered, wherever
// the last attempt left off, and that endpoint gets two tries (P3).
func TestAttemptStartsWhereItLastWorked(t *testing.T) {
	c := aps("192.168.1.10:41820", "203.0.113.7:50123", "203.0.113.7:41820")
	s := newSim(t, c, "aws")
	// The first attempt finds the peer on the third candidate.
	for s.st.Endpoint != c[2] {
		s.tick(true, false)
		if len(s.moves) > 5 {
			t.Fatalf("walk %v", s.moves)
		}
	}
	s.handshake()
	if got := s.pp().good; got != c[2] {
		t.Fatalf("remembered %v, want %v", got, c[2])
	}
	// Idle for an hour, then the peer is gone: the attempt starts on c[2],
	// stays for two sends, then walks the rest and the relay.
	s.run(3600, 0)
	s.moves = nil
	for i := range 21 {
		s.tick(i%5 == 0, false)
		if i == 7 && len(s.moves) != 0 {
			t.Fatalf("left the endpoint that last worked after one send: %v", s.moves)
		}
	}
	if want := []netip.AddrPort{c[0], c[1], s.virt()}; !slices.Equal(s.moves, want) {
		t.Fatalf("walk %v, want %v", s.moves, want)
	}
	// It gives up; the endpoint rests on c[2] again, not where the walk
	// stopped.
	s.run(30, 0)
	if s.st.Endpoint != c[2] {
		t.Fatalf("rests at %v, want %v", s.st.Endpoint, c[2])
	}
	// A session through the relay is remembered the same way: the next
	// attempt starts there, at once.
	for s.st.Endpoint != s.virt() {
		s.tick(true, false)
	}
	s.handshake()
	s.run(600, 0)
	if s.st.Endpoint != s.virt() || s.pp().mode != ModeRelay {
		t.Fatalf("a peer that last answered through the relay rests at %v", s.st.Endpoint)
	}
	// The map stops listing an address: it is no longer where to start.
	s2 := newSim(t, c, "aws")
	s2.handshake()
	s2.p.SetPeers(map[Key][]netip.AddrPort{s2.k: c[1:]})
	s2.run(30, 0)
	if s2.st.Endpoint != c[1] {
		t.Fatalf("rests at %v after the map dropped it, want %v", s2.st.Endpoint, c[1])
	}
}

// On the kernel datapath the relay endpoint is a loopback socket of this
// process. An endpoint on loopback that isn't it was left in the kernel by
// an earlier process (a relayed peer, before a restart): it answers
// nothing, and is not where the next attempt starts.
func TestStaleForwarderEndpointForgotten(t *testing.T) {
	m := managerWith(t, "aws")
	fwd := ap("127.0.0.1:40001") // this process's forwarder socket for the peer
	p := NewPaths(m, func(Key) netip.AddrPort { return fwd })
	var k Key
	k[0] = 1
	pub := ap("203.0.113.7:41820")
	p.SetPeers(map[Key][]netip.AddrPort{k: {pub}})
	now := time.Unix(1_800_000_000, 0)
	// The kernel still holds the old process's socket and a handshake made
	// through it a minute ago.
	st := PeerStats{Endpoint: ap("127.0.0.1:39999"), LastHandshake: now.Add(-time.Minute), RxBytes: 900, TxBytes: 900}
	ch := p.Evaluate(map[Key]PeerStats{k: st}, now)
	if pp := p.peers[k]; pp.good.IsValid() {
		t.Fatalf("a stale loopback endpoint is remembered as good: %v", pp.good)
	}
	// Idle, so the endpoint goes where an attempt should start.
	if ch[k] != pub {
		t.Fatalf("endpoint changes %v, want the peer's candidate", ch)
	}
	// The process's own forwarder socket is the relay endpoint, and is
	// remembered when the peer answers through it.
	st = PeerStats{Endpoint: fwd, LastHandshake: now.Add(time.Second), RxBytes: 1000, TxBytes: 1000}
	p.Evaluate(map[Key]PeerStats{k: st}, now.Add(2*time.Second))
	if pp := p.peers[k]; pp.good != fwd || !pp.goodRelay || pp.mode != ModeRelay {
		t.Fatalf("answered through the forwarder: good %v, mode %s", pp.good, pp.mode)
	}
}

// A path that carried a session is given up when what is sent gets no
// answer for 20 s: its packets, then WireGuard's own new handshake. The
// relay takes over at once; it took 30 to 170 s (P3).
func TestBrokenSessionGoesToTheRelay(t *testing.T) {
	c := aps("203.0.113.7:41820", "198.51.100.9:41820")
	s := newSim(t, c, "aws")
	s.handshake()
	for range 60 {
		s.tick(true, true)
	}
	if len(s.moves) != 0 {
		t.Fatalf("a working path moved: %v", s.moves)
	}
	// One-way traffic is answered by the peer's keepalive every 10 s.
	for i := range 120 {
		s.tick(true, i%10 == 9)
	}
	if len(s.moves) != 0 {
		t.Fatalf("one-way traffic moved the endpoint: %v", s.moves)
	}
	// The path breaks.
	moved := 0
	for ; moved < 40 && len(s.moves) == 0; moved++ {
		s.tick(true, false)
	}
	if len(s.moves) == 0 || s.moves[0] != s.virt() {
		t.Fatalf("after the path broke: %v, want the relay first", s.moves)
	}
	if moved < 19 || moved > 22 {
		t.Fatalf("moved %d s after the path broke, want about 20", moved)
	}
	// The peer answers there: relayed, and remembered.
	s.tick(true, true)
	if pp := s.pp(); pp.mode != ModeRelay || pp.good != s.virt() {
		t.Fatalf("mode %s, good %v", pp.mode, pp.good)
	}
}

// Times from the datapath (the userspace one, which counts no handshake
// bytes) work like counters, and so does what the socket itself saw go out
// when the daemon passes neither on.
func TestTrafficFromTimesAndSocket(t *testing.T) {
	c := aps("203.0.113.7:41820", "198.51.100.9:41820")
	s := newSim(t, c, "aws")
	send := func() { s.st.LastTx = s.now.Add(500 * time.Millisecond) }
	for i := range 9 {
		if i%5 == 0 {
			send()
		}
		s.tick(false, false)
	}
	if want := []netip.AddrPort{c[1], s.virt()}; !slices.Equal(s.moves, want) {
		t.Fatalf("walk by send times: %v, want %v", s.moves, want)
	}
	s.st.LastRx = s.now.Add(time.Millisecond)
	s.tick(false, false)
	if s.pp().good != s.virt() {
		t.Fatal("an answer by its time wasn't taken for one")
	}

	// Only byte counters that leave handshakes out (they never move while
	// a handshake is tried), and the socket's view of what went out.
	s = newSim(t, c, "aws")
	for i := range 9 {
		if i%5 == 0 {
			s.p.noteSent(s.st.Endpoint, nil, s.now.Add(500*time.Millisecond))
		}
		s.tick(false, false)
	}
	if want := []netip.AddrPort{c[1], s.virt()}; !slices.Equal(s.moves, want) {
		t.Fatalf("walk by what the socket sent: %v, want %v", s.moves, want)
	}
}

// Candidates are put in order of use before any are left out (P3).
func TestCandidateOrder(t *testing.T) {
	// A dual-stack laptop behind a home NAT, as a map lists it: its own
	// addresses, then what a peer observed, then the coordinator's view.
	laptop := aps("192.168.1.10:41820", "[2001:db8:1::a]:41820", "[2001:db8:1::b]:41820", "192.168.64.1:41820",
		"203.0.113.5:51000", "203.0.113.5:41820")
	arrange := func(l Local, c []netip.AddrPort) (walk, probe []netip.AddrPort) {
		p := NewPaths(managerWith(t), func(Key) netip.AddrPort { return netip.AddrPort{} })
		p.SetLocal(l)
		var k Key
		p.SetPeers(map[Key][]netip.AddrPort{k: c})
		return p.peers[k].cands, p.peers[k].probe
	}
	pfx := func(ss ...string) (out []netip.Prefix) {
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	pubs := func(ss ...string) (out []netip.Addr) {
		for _, s := range ss {
			out = append(out, netip.MustParseAddr(s))
		}
		return out
	}

	// From an IPv4-only network elsewhere: only its public mappings can
	// work. (The first four as listed were tried, none of them these.)
	walk, probe := arrange(Local{Public: pubs("198.51.100.9"), Subnets: pfx("10.0.0.0/24")}, laptop)
	if want := aps("203.0.113.5:51000", "203.0.113.5:41820"); !slices.Equal(walk, want) || !slices.Equal(probe, want) {
		t.Fatalf("from an IPv4-only network elsewhere: walk %v, probe %v", walk, probe)
	}
	// From a dual-stack network elsewhere: IPv6 too, and the walk's four
	// places don't all go to one family.
	walk, probe = arrange(Local{Public: pubs("198.51.100.9"), Subnets: pfx("10.0.0.0/24", "2001:db8:9::1/64")}, laptop)
	if want := aps("[2001:db8:1::a]:41820", "[2001:db8:1::b]:41820", "203.0.113.5:51000", "203.0.113.5:41820"); !slices.Equal(walk, want) || !slices.Equal(probe, want) {
		t.Fatalf("from a dual-stack network elsewhere: walk %v, probe %v", walk, probe)
	}
	many := append(aps("[2001:db8:1::1]:1", "[2001:db8:1::2]:1", "[2001:db8:1::3]:1", "[2001:db8:1::4]:1", "[2001:db8:1::5]:1"), ap("203.0.113.5:51000"))
	walk, probe = arrange(Local{Subnets: pfx("2001:db8:9::1/64")}, many)
	if len(walk) != maxDirectTries || walk[3] != ap("203.0.113.5:51000") || len(probe) != 6 {
		t.Fatalf("five IPv6 addresses and one IPv4: walk %v, probe %v", walk, probe)
	}
	// Behind the same NAT (one public address) on the same subnet: the LAN
	// address first; the public ones need the router to hairpin.
	walk, _ = arrange(Local{Public: pubs("203.0.113.5"), Subnets: pfx("192.168.1.77/24")}, laptop)
	if want := aps("192.168.1.10:41820", "192.168.64.1:41820", "203.0.113.5:51000", "203.0.113.5:41820"); !slices.Equal(walk, want) {
		t.Fatalf("behind the same NAT: walk %v", walk)
	}
	// The same subnet numbers behind another public address are most
	// likely another network: tried last, not first.
	walk, _ = arrange(Local{Public: pubs("198.51.100.9"), Subnets: pfx("192.168.1.77/24")}, laptop)
	if want := aps("203.0.113.5:51000", "203.0.113.5:41820", "192.168.1.10:41820"); !slices.Equal(walk, want) {
		t.Fatalf("same subnet numbers elsewhere: walk %v", walk)
	}
	// No public address known for this node (no coordinator view yet): a
	// peer on a subnet of ours is taken to be there.
	walk, _ = arrange(Local{Subnets: pfx("192.168.1.77/24")}, laptop)
	if walk[0] != ap("192.168.1.10:41820") {
		t.Fatalf("no public address known: walk %v", walk)
	}

	// Not told where this node is: the candidates as listed, as before,
	// but more of them are probed than walked.
	long := aps("10.0.0.1:1", "10.0.0.2:1", "10.0.0.3:1", "10.0.0.4:1", "10.0.0.5:1", "10.0.0.6:1", "10.0.0.7:1", "10.0.0.8:1", "10.0.0.9:1")
	p := NewPaths(managerWith(t), func(Key) netip.AddrPort { return netip.AddrPort{} })
	var k Key
	p.SetPeers(map[Key][]netip.AddrPort{k: append(slices.Clone(long), long[0])})
	if pp := p.peers[k]; !slices.Equal(pp.cands, long[:maxDirectTries]) || !slices.Equal(pp.probe, long[:maxProbeCands]) {
		t.Fatalf("as listed: walk %v, probe %v", pp.cands, pp.probe)
	}
	// SetLocal after SetPeers puts them in order as well.
	p.SetPeers(map[Key][]netip.AddrPort{k: laptop})
	p.SetLocal(Local{Public: pubs("198.51.100.9"), Subnets: pfx("10.0.0.0/24")})
	if want := aps("203.0.113.5:51000", "203.0.113.5:41820"); !slices.Equal(p.peers[k].cands, want) {
		t.Fatalf("SetLocal after SetPeers: walk %v", p.peers[k].cands)
	}
}

// A relay is passed over for a peer only after it took the peer's frames
// for three rounds in a row and nothing came back through it. One late
// handshake used to do that, for up to an hour, and the next relay carried
// the peer against the configured priority (#35, P3).
func TestRelayPassedOverAfterSilentRounds(t *testing.T) {
	m := managerWith(t, "aws", "cafe24")
	var p *Paths
	p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
	var silent, fine, offline Key
	silent[0], fine[0], offline[0] = 1, 2, 3
	all := []Key{silent, fine, offline}
	p.SetPeers(map[Key][]netip.AddrPort{silent: nil, fine: nil, offline: nil}) // relay only
	stats := map[Key]PeerStats{}
	relayFor := func(k Key) string {
		name, _ := p.RelayFor(k)
		return name
	}
	for _, k := range all {
		stats[k] = PeerStats{Endpoint: p.Virtual(k, VirtualWGPort)}
		if got := relayFor(k); got != "aws" {
			t.Fatalf("first relay %q", got)
		}
	}
	now := time.Now()
	// second is one second in which every peer's frames go to its relay.
	// fine's peer answers through it (the datapath authenticates what
	// arrives); for offline the relay answers (NotRegistered); for silent
	// the relay delivers only junk "from" the peer, which the datapath
	// drops (R10-05).
	second := func() {
		now = now.Add(time.Second)
		for _, k := range all {
			r := m.relays[relayFor(k)]
			r.sentTo[k] = now
			r.heard[k] = now
			switch k {
			case fine:
				st := stats[k]
				st.LastRx = now
				stats[k] = st
			case offline:
				r.unreachable[k] = now.Add(unreachableFor)
			}
		}
		p.Evaluate(stats, now)
	}
	relayFor = func(k Key) string {
		if k == offline {
			return "aws" // the relay says it can't reach the peer: it stays put
		}
		name, _ := p.RelayFor(k)
		return name
	}
	for range 2*tryRelayFor/time.Second + 5 {
		second()
	}
	if got := relayFor(silent); got != "aws" {
		t.Fatalf("passed over after two silent rounds: %q", got)
	}
	for range tryRelayFor/time.Second + 3 {
		second()
	}
	if got := relayFor(silent); got != "cafe24" {
		t.Fatalf("after three silent rounds the next relay should carry the peer, got %q", got)
	}
	p.mu.Lock()
	_, offAvoided := p.peers[offline].avoid["aws"]
	p.mu.Unlock()
	if a := relayFor(fine); a != "aws" || offAvoided {
		t.Fatalf("only the peer the relay is silent for moves: answering peer on %q, offline peer's relay avoided: %v", a, offAvoided)
	}
	// The mark runs out: back to the best relay. Failing again doubles it.
	p.mu.Lock()
	mk := p.peers[silent].avoid["aws"]
	if mk.hold != relayAvoidFor || mk.said {
		t.Fatalf("first mark: held for %v, for the relay's own word: %v", mk.hold, mk.said)
	}
	p.peers[silent].avoid["aws"] = relayMark{until: time.Now().Add(-time.Second), hold: mk.hold}
	p.mu.Unlock()
	if got := relayFor(silent); got != "aws" {
		t.Fatalf("after the hold: %q", got)
	}
	for range 3*tryRelayFor/time.Second + 6 {
		second()
	}
	p.mu.Lock()
	mk = p.peers[silent].avoid["aws"]
	p.mu.Unlock()
	if mk.hold != 2*relayAvoidFor || relayFor(silent) != "cafe24" {
		t.Fatalf("second time: hold %v, relay %q", mk.hold, relayFor(silent))
	}
	// cafe24 gives nothing back either: every relay had its turn, so the
	// peer is the one not answering, and no relay stays marked.
	for range 3*tryRelayFor/time.Second + 6 {
		second()
	}
	p.mu.Lock()
	n := len(p.peers[silent].avoid)
	p.mu.Unlock()
	if n != 0 || relayFor(silent) != "aws" {
		t.Fatalf("%d marks left, relay %q", n, relayFor(silent))
	}
	// A pause in the sending is no silent round: a round counts only if
	// frames kept going to its end.
	for i := range 4 * tryRelayFor / time.Second {
		if i%15 < 3 {
			second()
		} else {
			now = now.Add(time.Second)
			p.Evaluate(stats, now)
		}
	}
	p.mu.Lock()
	fails, marks := p.peers[silent].fails, len(p.peers[silent].avoid)
	p.mu.Unlock()
	if fails != 0 || marks != 0 {
		t.Fatalf("bursts with pauses counted as silent rounds: %d fails, %d marks", fails, marks)
	}
}

// A relay that says it can't reach a peer, while the next one brings the
// peer's packets, is asked again after a minute, two, four, up to an hour, not
// every few seconds: the frames on their way to it are lost each time. When it
// can reach the peer again it is the one that carries it.
func TestRelayThatCantReachThePeerIsAskedRarely(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const step, rtt = 100 * time.Millisecond, 40 * time.Millisecond
		m := managerWith(t, "aws", "cafe24")
		var p *Paths
		p = NewPaths(m, func(k Key) netip.AddrPort { return p.Virtual(k, VirtualWGPort) })
		peer := Key{1}
		p.SetPeers(map[Key][]netip.AddrPort{peer: nil})
		// run sends the peer a frame every step for d. The relays in at reach
		// it, and it answers through them; the others say that they don't.
		run := func(d time.Duration, at ...string) (last string, moves int, lost time.Duration) {
			st := PeerStats{Endpoint: p.Virtual(peer, VirtualWGPort)}
			for i := range int(d / step) {
				name, _, ok := p.relayFor(peer, true, time.Now())
				if !ok {
					lost += step // no relay has the peer
				} else {
					if last != "" && name != last {
						moves++
					}
					last = name
					r := m.relays[name]
					r.mu.Lock()
					r.sent(peer, time.Now())
					r.mu.Unlock()
					time.Sleep(rtt)
					if slices.Contains(at, name) {
						r.hears(peer, time.Now())
						st.LastRx = time.Now()
					} else {
						r.status(relayproto.StatusNotRegistered, peer, time.Time{}, time.Now())
						lost += step
					}
				}
				if i%10 == 0 {
					p.Evaluate(map[Key]PeerStats{peer: st}, time.Now()) // the path loop, once a second
				}
				time.Sleep(step)
			}
			return last, moves, lost
		}
		marks := func() int {
			p.mu.Lock()
			defer p.mu.Unlock()
			return len(p.peers[peer].avoid)
		}
		if last, moves, lost := run(time.Hour, "cafe24"); last != "cafe24" || moves > 16 || lost > 2*time.Second {
			t.Errorf("a peer that only the second relay reaches: on %s, %d changes of relay in an hour, %v without a frame arriving", last, moves, lost)
		}
		if last, _, lost := run(2*maxRelayAvoid, "aws", "cafe24"); last != "aws" || lost > time.Second {
			t.Errorf("once both reach it: on %s, %v lost", last, lost)
		}
		// A peer that no relay has says nothing of any of them.
		time.Sleep(3 * maxRelayAvoid)
		p.mu.Lock()
		clear(p.peers[peer].avoid)
		p.mu.Unlock()
		if run(10 * time.Minute); marks() != 0 {
			t.Errorf("%d relays passed over for a peer that is away", marks())
		}
	})
}

// Rounds of punch probes to a relayed peer that answers none get rarer:
// every 30 s at first, every 5 minutes in the end; they went out every
// 30 s for as long as the peer was relayed (W6).
func TestProbeRoundsBackOff(t *testing.T) {
	c := aps("203.0.113.7:41820", "198.51.100.9:41820")
	s := newSim(t, c, "aws")
	s.p.mu.Lock()
	s.p.peers[s.k].mode = ModeRelay
	s.p.mu.Unlock()
	now := time.Unix(1_800_000_000, 0)
	// rounds asks every 30 s, as the daemon does, for d; it returns the
	// seconds at which the peer was probed.
	start := now
	rounds := func(d time.Duration) (at []int) {
		for end := now.Add(d); now.Before(end); now = now.Add(30 * time.Second) {
			if got := s.p.probeTargets(now)[s.k]; got != nil {
				if !slices.Equal(got, c) {
					t.Fatalf("probe targets %v", got)
				}
				at = append(at, int(now.Sub(start)/time.Second))
			}
		}
		return at
	}
	if got, want := rounds(25*time.Minute), []int{0, 30, 90, 210, 510, 810, 1110, 1410}; !slices.Equal(got, want) {
		t.Fatalf("rounds at %v s, want %v", got, want)
	}
	// Kick, and new candidates in a map, start the rounds over.
	start = now
	s.p.Kick()
	if got, want := rounds(4*time.Minute), []int{0, 30, 90, 210}; !slices.Equal(got, want) {
		t.Fatalf("after Kick: rounds at %v s, want %v", got, want)
	}
	start = now
	c = append(c, ap("192.0.2.4:41820"))
	s.p.SetPeers(map[Key][]netip.AddrPort{s.k: c})
	if got, want := rounds(2*time.Minute), []int{0, 30, 90}; !slices.Equal(got, want) {
		t.Fatalf("after new candidates: rounds at %v s, want %v", got, want)
	}
	// The same candidates again in the next map change nothing.
	s.p.SetPeers(map[Key][]netip.AddrPort{s.k: c})
	if got := rounds(2 * time.Minute); len(got) != 1 {
		t.Fatalf("an unchanged map restarted the rounds: %v", got)
	}
	// A peer exchanging traffic through the relay is probed every minute
	// at least: the relay is costing it.
	rounds(20 * time.Minute)
	start = now
	busy := 0
	for end := now.Add(10 * time.Minute); now.Before(end); now = now.Add(30 * time.Second) {
		s.p.mu.Lock()
		s.p.peers[s.k].wgAsk = now
		s.p.mu.Unlock()
		if s.p.probeTargets(now)[s.k] != nil {
			busy++
		}
	}
	if busy < 9 || busy > 11 {
		t.Fatalf("%d rounds in 10 minutes of relayed traffic, want one a minute", busy)
	}
	// A probe from the peer says it is looking too: one round soon, the
	// rounds from the start, but not a round per probe.
	rounds(20 * time.Minute)
	for range 50 {
		s.p.probed(s.k, now)
	}
	start = now
	if got, want := rounds(4*time.Minute), []int{0, 30, 90, 210}; !slices.Equal(got, want) {
		t.Fatalf("after a probe from the peer: rounds at %v s, want %v", got, want)
	}
	// A peer that can't answer probes is never sent any.
	s.p.Kick()
	s.p.SetPeerInfo(map[Key]PeerInfo{s.k: {NoPunch: true}})
	if got := rounds(10 * time.Minute); len(got) != 0 {
		t.Fatalf("a peer that can't answer was probed at %v", got)
	}
	// And a peer that is no longer relayed has no rounds.
	s.p.SetPeerInfo(nil)
	s.p.mu.Lock()
	s.p.peers[s.k].mode = ModeDirect
	s.p.mu.Unlock()
	if got := rounds(2 * time.Minute); len(got) != 0 {
		t.Fatalf("a direct peer was probed at %v", got)
	}
}

// On a node whose datapath owns the socket (kernel WireGuard: no punch
// probes from here), a relayed peer would stay on the relay for good. When
// it is idle, its endpoint is put on the best direct candidate now and
// then: the next packets try it, and go back to the relay within seconds
// if nothing answers (P3).
func TestRelayedPeerTriesDirectWhenIdle(t *testing.T) {
	c := aps("203.0.113.7:41820", "198.51.100.9:41820")
	s := newSim(t, c, "aws")
	s.m.relays["aws"].udpOK = time.Now() // UDP gets out of this network
	// A session through the relay (the direct candidates didn't answer
	// while it was set up).
	for s.st.Endpoint != s.virt() {
		s.tick(true, false)
	}
	s.handshake()
	for range 60 {
		s.tick(true, true)
	}
	s.moves = nil
	// Idle: the endpoint goes to the best candidate, and waits there.
	s.run(60, 0)
	if !slices.Equal(s.moves, []netip.AddrPort{c[0]}) {
		t.Fatalf("idle relayed peer: %v, want one move to %v", s.moves, c[0])
	}
	// Traffic, with the session still good; nothing answers there. Back to
	// the relay after a few seconds, not after the 13 or 20 a path with a
	// session otherwise gets.
	if s.now.Sub(s.st.LastHandshake) > 150*time.Second {
		t.Fatalf("the test's session is %v old", s.now.Sub(s.st.LastHandshake))
	}
	s.moves = nil
	back := -1
	for i := range 10 {
		s.tick(true, false)
		if len(s.moves) > 0 && back < 0 {
			back = i
		}
	}
	if !slices.Equal(s.moves, []netip.AddrPort{s.virt()}) || back > 4 {
		t.Fatalf("a failed try: %v after %d s, want the relay within 4 s", s.moves, back)
	}
	s.tick(true, true)
	// The tries get rarer: 30 s, 1, 2, 5 minutes after one another.
	s.moves = nil
	var tries []int
	for i := range 20 * 60 {
		before := len(s.moves)
		s.tick(false, false)
		if len(s.moves) > before && s.moves[len(s.moves)-1] == c[0] {
			tries = append(tries, i)
			// The peer talks through the relay again: the datapath roams
			// back there, the try is over.
			s.st.Endpoint = s.virt()
			s.tick(true, true)
		}
	}
	// The first follows as soon as the peer is idle again (30 s after the
	// one above have passed), the rest 1, 2, 5, 5 and 5 minutes apart.
	if len(tries) != 6 || tries[0] > 20 {
		t.Fatalf("tries at seconds %v in 20 idle minutes, want 6, the first at once", tries)
	}
	for i, want := range []int{60, 120, 300, 300, 300} {
		if gap := tries[i+1] - tries[i]; gap < want-5 || gap > want+5 {
			t.Fatalf("tries at seconds %v: %d s between two, want about %d", tries, gap, want)
		}
	}
	// A try that is answered ends on the direct path.
	s.p.Kick()
	s.moves = nil
	s.run(30, 0)
	if s.st.Endpoint != c[0] {
		t.Fatalf("after Kick, idle: endpoint %v", s.st.Endpoint)
	}
	s.handshake()
	s.run(600, 0)
	if pp := s.pp(); s.st.Endpoint != c[0] || pp.good != c[0] || pp.mode != ModeDirect {
		t.Fatalf("after an answered try: endpoint %v, mode %s", s.st.Endpoint, pp.mode)
	}

	// A node with a Sock looks for direct paths while packets flow (punch
	// probes, copies to a candidate) and doesn't need this; and where UDP
	// doesn't get out at all a direct path can't work: no tries.
	for name, setup := range map[string]func(*sim){
		"with a Sock": func(s *sim) {
			s.m.relays["aws"].udpOK = time.Now()
			s.p.punches = true
		},
		"no UDP": func(*sim) {},
	} {
		s := newSim(t, c, "aws")
		setup(s)
		for s.st.Endpoint != s.virt() {
			s.tick(true, false)
		}
		s.handshake()
		s.moves = nil
		s.run(900, 0)
		if len(s.moves) != 0 {
			t.Fatalf("%s: idle relayed peer moved to %v", name, s.moves)
		}
		if s.p.Trying() {
			t.Fatalf("%s: a try is said to be waiting, and the peer never left the relay", name)
		}
	}
}

// Trying tells whoever calls Evaluate that a peer rests on a direct address
// that may not work: from the try's beginning until traffic settled it.
func TestTryingWhileATrialWaits(t *testing.T) {
	c := aps("203.0.113.7:41820")
	s := newSim(t, c, "aws")
	s.m.relays["aws"].udpOK = time.Now()
	if s.p.Trying() {
		t.Fatal("a try before anything happened")
	}
	for s.st.Endpoint != s.virt() {
		s.tick(true, false)
		if s.p.Trying() {
			t.Fatal("an attempt that walks the candidates is no try from a relay")
		}
	}
	s.handshake()
	for range 30 {
		s.tick(true, true)
	}
	if s.p.Trying() {
		t.Fatal("a try while the peer talks through the relay")
	}
	// Idle: the endpoint goes to the candidate and waits there, for as long
	// as nothing is sent.
	s.run(30, 0)
	if s.st.Endpoint != c[0] || !s.p.Trying() {
		t.Fatalf("idle relayed peer: endpoint %v, trying=%v; want the candidate, on trial", s.st.Endpoint, s.p.Trying())
	}
	s.run(600, 0)
	if !s.p.Trying() {
		t.Fatal("the try ended with nothing sent")
	}
	// Traffic that nothing answers ends it: back on the relay.
	for range 6 {
		s.tick(true, false)
	}
	if s.st.Endpoint != s.virt() || s.p.Trying() {
		t.Fatalf("after a failed try: endpoint %v, trying=%v", s.st.Endpoint, s.p.Trying())
	}
	// And so does the peer's own packet through the relay, which takes the
	// datapath's endpoint back there.
	s.tick(true, true)
	s.p.Kick()
	s.run(30, 0)
	if !s.p.Trying() {
		t.Fatal("no try after Kick with the peer idle")
	}
	s.st.Endpoint = s.virt()
	s.tick(false, true)
	if s.p.Trying() {
		t.Fatal("still a try after the datapath roamed back to the relay")
	}
	// A peer that leaves takes its try along.
	s.p.Kick()
	s.run(30, 0)
	if !s.p.Trying() {
		t.Fatal("no try after the second Kick")
	}
	s.p.SetPeers(nil)
	if s.p.Trying() {
		t.Fatal("a try for a peer that is gone")
	}
}
