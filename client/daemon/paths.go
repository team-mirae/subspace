// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"net/netip"
	"time"

	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/client/wgdev"
	"github.com/team-mirae/subspace/core/udpio"
	"github.com/team-mirae/subspace/core/wireguard"
)

// The path loop looks at the session's peers: what the datapath says of
// each goes to the path selector (relaynet.Paths.Evaluate), the endpoint
// changes it asks for go to the datapath, and relayed peers due for a round
// of punch probes get one. It used to look every second, whatever went on:
// a wakeup and a pass over every peer, with kernel WireGuard a netlink dump
// as well, on a node with nothing to say (finding W1). Now it looks when
// there is something to see:
//
//   - every pathFast while data passes and for pathHot after. A path is
//     judged by sends that go unanswered within seconds, which takes looks
//     that close together. The userspace datapath's socket says when data
//     passes (watchedConn), and so does a relay's delivery to kernel
//     WireGuard. What the kernel sends and receives itself shows in its
//     counters, at the next look.
//   - pathAnswer after a handshake was begun (the userspace datapath's
//     socket says that too): the moment the endpoint it went to counts as
//     tried if nothing answered, so that the datapath's retry goes to the
//     next one. A handshake that is answered, as the one after each PSK
//     rotation is, costs that one look and no more.
//   - every pathFast for pathProbed after a round of punch probes, whose
//     answers are back by then, and while a peer rests on a direct address
//     on trial (relaynet.Paths.Trying).
//   - at once when a map was applied, the network changed or the machine
//     woke (pathPoke).
//   - otherwise every pathSlow, and not at all while there are no peers.
//
// Kernel WireGuard says nothing as it happens, so on that datapath the slow
// looks are pathSlowKernel apart instead: an attempt at a peer whose
// endpoint went stale is noticed one handshake retry late at the most, not
// six of them.
const (
	pathFast       = time.Second
	pathSlow       = 30 * time.Second
	pathSlowKernel = wireguard.RekeyTimeout
	// (Longer than the 12 s without a send after which the path selector
	// takes a peer for idle and puts its endpoint to rest, and than the time
	// between two retries of a handshake.)
	pathHot    = 15 * time.Second
	pathProbed = 3 * time.Second
	pathAnswer = relaynet.AnswerWait + 50*time.Millisecond
)

// pathTimes are the path loop's waits for one session (tests shorten them;
// a zero value is the constant).
type pathTimes struct {
	fast, slow, hot, probed, answer time.Duration
}

func (t pathTimes) orDefault(kernel bool) pathTimes {
	or := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	or(&t.fast, pathFast)
	if kernel {
		or(&t.slow, pathSlowKernel)
	}
	or(&t.slow, pathSlow)
	or(&t.hot, pathHot)
	or(&t.probed, pathProbed)
	or(&t.answer, pathAnswer)
	return t
}

// pathPace keeps the path loop's time: what its last look saw, and when the
// next ones are due. Only the loop uses it.
type pathPace struct {
	times    pathTimes
	epoch    time.Time                              // when the loop began
	last     time.Time                              // the last look
	hotUntil time.Time                              // looks are times.fast apart until then
	seen     map[wireguard.PublicKey]datapath.Stats // the datapath's counters at the last look
	answers  []time.Time                            // looks owed to handshakes begun, in order
	silent   silentPeers                            // kernel datapath only
}

func newPathPace(times pathTimes, now time.Time) *pathPace {
	return &pathPace{times: times, epoch: now, silent: silentPeers{}}
}

// began notes that a handshake was begun at now and returns when the look
// that it is owed is due: when its answer is.
func (p *pathPace) began(now time.Time) time.Time {
	// The next mark of a grid after that moment, never before it: handshakes
	// begun together (a new map, a wake) share a look, and each of them has
	// had its time by then.
	grid := max(p.times.fast/10, time.Millisecond)
	at := p.epoch.Add((now.Add(p.times.answer).Sub(p.epoch)/grid + 1) * grid)
	if n := len(p.answers); n == 0 || at.After(p.answers[n-1]) {
		p.answers = append(p.answers, at)
	}
	return at
}

// fastDue is when the next look is due once data has passed: times.fast
// after the last one.
func (p *pathPace) fastDue() time.Time { return p.last.Add(p.times.fast) }

// look records a look at now and returns the wait until the next (0: none
// is due until something happens). stats is what the datapath reported;
// traffic says that data passed since the last look, as far as anything
// said so; probed that this look sent punch probes; trying that a peer
// rests on a direct address on trial.
func (p *pathPace) look(now time.Time, stats map[wireguard.PublicKey]datapath.Stats, traffic, probed, trying bool) time.Duration {
	t := p.times
	// (With what a sleep left out of the monotonic clock: the last look was
	// not a second ago then.)
	since := wireguard.Elapsed(now, p.last)
	for k, st := range stats {
		if was, ok := p.seen[k]; ok && busy(was, st, since, t.fast) {
			traffic = true
		}
	}
	p.seen, p.last = stats, now
	if traffic {
		p.hotUntil = now.Add(t.hot)
	}
	if until := now.Add(t.probed); probed && until.After(p.hotUntil) {
		p.hotUntil = until
	}
	// This was the look for every handshake whose answer was due.
	for len(p.answers) > 0 && !p.answers[0].After(now) {
		p.answers = p.answers[1:]
	}
	if len(stats) == 0 {
		p.answers = nil
		return 0 // nobody to look at until a map brings a peer
	}
	wait := t.slow
	if trying || now.Before(p.hotUntil) {
		wait = t.fast
	}
	if len(p.answers) > 0 {
		wait = min(wait, p.answers[0].Sub(now))
	}
	return wait
}

// busy reports whether a peer's counters grew, between two looks elapsed
// apart, by more than a session with nothing to say accounts for.
//
// Between looks a moment apart that is anything beyond one keepalive: the
// looks stay fast while even a trickle goes on (the keystrokes of an SSH
// session), and a rekey among them costs a few fast looks more. Over a
// longer time a quiet session's own messages add up: a keepalive every
// natKeepalive at the most and, where the datapath counts handshake
// messages (the kernel does), a rekey, which is an initiation and the
// keepalive that confirms the session one way and a response the other.
// More than that was data. So was an initiation's worth sent with nothing
// at all coming back: a handshake, or packets, that nobody answered.
func busy(was, st datapath.Stats, elapsed, fast time.Duration) bool {
	if st.TxBytes < was.TxBytes || st.RxBytes < was.RxBytes {
		// The counters started over: the kernel's do when a peer's sessions
		// are dropped (the peer is removed and added again).
		return false
	}
	tx, rx := st.TxBytes-was.TxBytes, st.RxBytes-was.RxBytes
	const keepalive = wireguard.MessageTransportMinSize
	if elapsed <= 2*fast {
		return tx > keepalive || rx > keepalive
	}
	quiet := uint64(wireguard.MessageInitiationSize+keepalive) + keepalive*uint64(1+elapsed/natKeepalive)
	return tx > quiet || rx > quiet || (tx >= wireguard.MessageInitiationSize && rx == 0)
}

// pathStats is what the datapath says of a peer, for the path selector.
// With the byte counters the selector judges a path by what is sent and
// what comes back, and a peer nothing is sent to is idle, not broken; with
// the handshake's age alone it walked every idle peer's endpoint through
// its candidates and the relay around the clock (finding P3). The device
// keeps no times of the last message each way, so those stay empty and the
// counters' growth between two looks stands for them.
func pathStats(st datapath.Stats) relaynet.PeerStats {
	return relaynet.PeerStats{Endpoint: st.Endpoint, LastHandshake: st.LastHandshake, RxBytes: st.RxBytes, TxBytes: st.TxBytes}
}

// pathLoop runs the looks (see pathFast) until ctx ends.
func (s *session) pathLoop(ctx context.Context) {
	l := s.links
	pace := newPathPace(s.pathTimes.orDefault(s.dp.Kind() == "kernel"), time.Now())
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	var due time.Time // when t goes off (zero: it is not set)
	// by makes the next look due at at, if it isn't due before.
	by := func(at, now time.Time) {
		if due.IsZero() || at.Before(due) {
			due = at
			t.Reset(max(at.Sub(now), 0))
		}
	}
	look := true // the first one at once
	for {
		if look {
			now := time.Now()
			wait := s.pathLook(pace, now)
			t.Stop()
			if due = (time.Time{}); wait > 0 {
				by(now.Add(wait), now)
			}
		}
		look = true
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.pathPoke:
		case <-l.wake:
			// The socket has something to say (noteBegan, noteTraffic).
			look = false
			now := time.Now()
			if l.began.Swap(false) {
				by(pace.began(now), now)
			}
			if l.traffic.Load() {
				// Data, and the looks were slow: fast from here on, which is
				// now if the last one is that long ago.
				if at := pace.fastDue(); at.After(now) {
					by(at, now)
				} else {
					look = true
				}
			}
		}
	}
}

// pathLook is one look of the path loop. It returns the wait until the next
// one (pathPace.look).
func (s *session) pathLook(pace *pathPace, now time.Time) time.Duration {
	s.pathLooks.Add(1)
	// (Cleared before the datapath is asked: what passes from here on is
	// the next look's.)
	traffic := s.links.traffic.Swap(false)
	stats := s.dp.Stats()
	seen := make(map[relaynet.Key]relaynet.PeerStats, len(stats))
	for k, st := range stats {
		seen[relaynet.Key(k)] = pathStats(st)
	}
	// The key exchange is told where each peer's WireGuard packets come
	// from: what vouches for an address it only heard a message from.
	if m := s.links.pq.Load(); m != nil {
		m.SetLive(s.live(stats))
	}
	for k, ep := range s.paths.Evaluate(seen, now) {
		if err := s.dp.SetEndpoint(wireguard.PublicKey(k), ep); err != nil {
			s.d.log.Debug("set endpoint", "err", err)
		} else if s.paths.Follow(k) && !relaynet.IsVirtual(ep) {
			// The peer follows to the route its order chose.
			datapath.Nudge(s.dp, wireguard.PublicKey(k))
		}
	}
	if s.dp.Kind() == "kernel" {
		s.remakeSilent(pace.silent, stats, now)
	}
	probed := false
	if s.sock != nil {
		// Hole-punch probes to the relayed peers whose next round is due
		// (the path selector spaces the rounds), and a punch call to those
		// that take one: the peer's probes of this node, which follow it,
		// get out of a NAT that ours don't get into.
		for k, r := range s.paths.Rounds() {
			if len(r.Probe) > 0 {
				s.sock.Probe(k, r.Probe)
			}
			if r.Call {
				s.sock.Call(k)
			}
			probed = true
		}
		// Whether what goes to a peer arrives, when it is heard by another way:
		// it has something to say yes to.
		for k, to := range s.paths.Doubts(now) {
			datapath.Nudge(s.dp, wireguard.PublicKey(k))
			s.sock.AskArrival(k, to)
		}
		// The routes to the peers this node is talking to (order.go).
		for k, routes := range s.paths.RouteRounds(now) {
			s.sock.Measure(k, routes)
			probed = true
		}
		for k, to := range s.paths.PackRoutes(now) {
			s.sock.AskPacks(k, to, now)
		}
	}
	return pace.look(now, stats, traffic, probed, s.paths.Trying())
}

// live lists the peers with a direct endpoint and its address. With kernel
// WireGuard a loopback endpoint is a forwarder's, this process's or an earlier
// one's, and stands for a relay.
func (s *session) live(stats map[wireguard.PublicKey]datapath.Stats) map[wireguard.PublicKey]netip.Addr {
	kernel := s.dp.Kind() == "kernel"
	live := make(map[wireguard.PublicKey]netip.Addr, len(stats))
	for k, st := range stats {
		if a := st.Endpoint.Addr(); a.IsValid() && !relaynet.IsVirtual(st.Endpoint) && !(kernel && a.IsLoopback()) {
			live[k] = a
		}
	}
	return live
}

// trafficMessage reports whether a WireGuard message that passed says its
// peer is being talked to: a transport message with data in it. A keepalive
// has none, and a session with nothing to say still sends those.
func trafficMessage(msg []byte) bool {
	return len(msg) > wireguard.MessageTransportMinSize && msg[0] == wireguard.MessageTransportType
}

// noteTraffic tells the path loop that data passed. It is called per
// packet, and is one atomic load for all but the first after each look.
func (l *links) noteTraffic() {
	if !l.traffic.Load() && l.traffic.CompareAndSwap(false, true) {
		poke(l.wake)
	}
}

// noteBegan tells the path loop that a handshake was begun.
func (l *links) noteBegan() {
	if l.began.CompareAndSwap(false, true) {
		poke(l.wake)
	}
}

// watchedConn is the userspace device's socket with an eye on what passes,
// for the path loop: data either way, and the handshakes this node begins.
type watchedConn struct {
	wgdev.PacketConn
	l *links
}

func (c watchedConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, from, err := c.PacketConn.ReadFromUDPAddrPort(b)
	if err == nil && trafficMessage(b[:n]) {
		c.l.noteTraffic()
	}
	return n, from, err
}

func (c watchedConn) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	n, err := c.PacketConn.WriteToUDPAddrPort(b, to)
	// (After the write: the socket below has noted the send by then, which
	// is what a look that follows at once goes by.)
	switch {
	case trafficMessage(b):
		c.l.noteTraffic()
	case len(b) == wireguard.MessageInitiationSize && b[0] == wireguard.MessageInitiationType:
		c.l.noteBegan()
	}
	return n, err
}

// Batches implements wgdev.BatchConn.
func (c watchedConn) Batches() bool {
	bc, ok := c.PacketConn.(wgdev.BatchConn)
	return ok && bc.Batches()
}

// WriteBatch implements wgdev.BatchConn: only transport messages come in
// batches, so there is no handshake to note.
func (c watchedConn) WriteBatch(ds []udpio.Datagram) {
	c.PacketConn.(wgdev.BatchConn).WriteBatch(ds)
	for i := range ds {
		if trafficMessage(ds[i].B) {
			c.l.noteTraffic()
			return
		}
	}
}
