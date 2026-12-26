// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net/netip"
	"slices"
	"sync/atomic"
	"time"
)

// The routes to a peer are the direct addresses it can be reached at: on a
// LAN, over a cable, through its NAT. Left to itself, Paths takes the first
// that works and stays there for as long as it does. A user who knows better
// (a cable beside the LAN) gives the peer an order (SetOrder), and from then
// on this node sends on the first route of it that answers: it leaves one
// that stops answering for the next, and goes back up when a better one has
// answered for a while.
//
// Whether a route answers is asked with punch probes while the peer is being
// talked to, so an order works with any peer that answers those. It is this
// node's own: it says where this node sends. The peer's WireGuard follows, as
// it follows any roaming peer, unless the peer has an order as well, and then
// each sends by its own (see MayRoam).
const (
	// routeEvery is the time between two probes of the routes that matter
	// for an order: the one in use and those before it. A peer answers one
	// probe a second, with some to spare (ackPeerRate).
	routeEvery = 4 * time.Second
	// routeAgain is that time while the route in use owes an answer.
	routeAgain = time.Second
	// routeWait is how long an answer may take before it counts as missed.
	routeWait = 900 * time.Millisecond
	// A route that missed routeMisses in a row is down if nothing came from
	// the peer meanwhile, or what did came another way (pathPeer.away), and
	// after routeMissesMost in any case.
	routeMisses, routeMissesMost = 3, 8
	// routeSettle is how long a better route must have answered without a
	// miss before the peer goes back to it. Each time it lets the peer down
	// within settleReset of that, the next wait is twice as long, up to
	// maxSettle: a loose cable must not take the peer along at every turn.
	routeSettle = 10 * time.Second
	maxSettle   = 5 * time.Minute
	settleReset = 5 * time.Minute
	// orderNow is how long after an order was given the first answers are
	// acted on at once: somebody is watching.
	orderNow = 5 * time.Second
	// measureEvery is the time between two probes of every route of a peer
	// that is being talked to, whatever its order, for its latency.
	measureEvery = time.Minute
	// holdFor is how long after its last answer a route keeps the peer's
	// packets from moving this node elsewhere (MayRoam). While the peer is
	// being talked to there is an answer every routeEvery; without one the
	// route may be gone, and nothing says so when little is said.
	holdFor = 2*routeEvery + routeWait + 2*time.Second
	// doubtFor: a peer that is heard by another way than the one it is sent to
	// may have an order of its own, or hear nothing of what this node sends. It
	// is asked which, every doubtEvery, and the route is left when it hasn't
	// said for that long that packets arrive there.
	doubtEvery, doubtFor = 3 * time.Second, 12 * time.Second
	// A route that was barred is on trial for onTrial after the peer went back
	// to it: trialQuiet without a packet from a peer that was being heard, or
	// trialDoubt of the doubt above, and it is barred again. What it costs to
	// find out that nothing has changed is seconds then, not half a minute.
	onTrial, trialQuiet, trialDoubt = 30 * time.Second, 4 * time.Second, 5 * time.Second
	// arrivedFor is how recent a packet must be to have arrived, for the peer
	// that is asked.
	arrivedFor = 10 * time.Second
	// maxRouteProbes is how many routes a round probes.
	maxRouteProbes = 4
	// quietFrom and quietTo: a peer that was sent to and has said nothing
	// for that long may have lost its route: it is asked now, not at the
	// next round.
	quietFrom, quietTo = 1500 * time.Millisecond, 6 * time.Second
)

// MaxOrder is how many addresses an order may have.
const MaxOrder = 8

// route is what is known of one direct address of a peer.
type route struct {
	asked   time.Time     // the probe that is waited for (zero: none)
	sent    time.Time     // the last probe
	last    time.Time     // the last answer
	heard   time.Time     // when a packet of the peer's last took this node to it
	upSince time.Time     // the first of the answers without a miss between them
	rtt     time.Duration // of the last answers, smoothed
	missed  int           // probes in a row without an answer
	settle  time.Duration // how long it has to answer before the peer goes back to it
	taken   time.Time     // when the peer last went up to it
	barred  time.Time     // it answers probes, and carried nothing else: not used before then
	suspect bool          // it was barred, and has not carried anything for long since
	heardAt bool          // the peer was being heard when it was last gone back to
}

// up reports whether the route answered the last time it was asked.
func (r *route) up() bool { return r != nil && !r.upSince.IsZero() && r.missed == 0 }

// good reports whether the peer can be moved to the route: it answers now, and
// isn't barred.
func (r *route) good(now time.Time) bool {
	return r.up() && now.Sub(r.last) <= 2*routeEvery && !now.Before(r.barred)
}

// left notes that the peer had to leave the route: it waits twice as long to
// go back as the last time, if that was a short while ago.
func (r *route) left(now time.Time) {
	if !r.taken.IsZero() && now.Sub(r.taken) >= settleReset {
		r.settle, r.suspect = routeSettle, false
	} else if !r.taken.IsZero() {
		r.settle = min(2*r.settle, maxSettle)
	}
}

// bar keeps the peer off a route that answers probes and carries nothing else.
// Whoever is on the way can make one, and going by the probes alone the peer
// would be back on it at once.
func (r *route) bar(now time.Time) {
	r.left(now)
	r.barred, r.upSince = now.Add(r.settle), time.Time{}
	r.taken, r.suspect = now, true // so that the next time is longer
}

// trial reports whether the route is on trial (onTrial).
func (r *route) trial(now time.Time) bool {
	return r.suspect && !now.Before(r.barred) && now.Sub(r.taken) < onTrial
}

// expire counts the probe that is waited for as missed if its answer is late.
func (r *route) expire(now time.Time) {
	if !r.asked.IsZero() && now.Sub(r.asked) >= routeWait {
		r.asked, r.upSince = time.Time{}, time.Time{}
		r.missed++
	}
}

func unmapPort(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// orderOf is the place of a in the peer's order; an address that is not in it
// comes after all that are.
func (pp *pathPeer) orderOf(a netip.AddrPort) int {
	if i := slices.Index(pp.order, a.Addr().Unmap()); i >= 0 {
		return i
	}
	return len(pp.order)
}

// ordered puts the addresses c, which arrange put in order of use, in the
// order the user gave. all has those too that the user named and arrange left
// out, as leading nowhere from here (all the peer has are in raw): they are
// asked, now and then, but no handshake is tried there.
func (pp *pathPeer) ordered(c []netip.AddrPort) (use, all []netip.AddrPort) {
	if len(pp.order) == 0 {
		return c, c
	}
	for _, o := range pp.order {
		for _, a := range pp.raw {
			if a.Addr().Unmap() == o {
				all = append(all, a)
				if slices.Contains(c, a) {
					use = append(use, a)
				}
			}
		}
	}
	for _, a := range c {
		if !slices.Contains(use, a) {
			use = append(use, a)
		}
		if !slices.Contains(all, a) {
			all = append(all, a)
		}
	}
	return use, all
}

// SetOrders sets the orders of all peers: addresses of theirs, first choice
// first. A peer that is not in orders has none. An address the peer doesn't
// have (any more) is passed over. now marks an order that changed: the routes
// are asked at once, and the first answers count.
func (p *Paths) SetOrders(orders map[Key][]netip.Addr, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.orders = orders
	for k, pp := range p.peers {
		p.orderLocked(k, pp, now)
	}
	p.noteHoldsLocked(now)
}

// orderLocked gives pp the order p.orders has for it.
func (p *Paths) orderLocked(k Key, pp *pathPeer, now time.Time) {
	o := p.orders[k]
	if slices.Equal(pp.order, o) {
		return
	}
	pp.order = slices.Clone(o)
	pp.orderAt, pp.routeAt = time.Time{}, time.Time{}
	if len(o) > 0 {
		pp.orderAt = now
	}
	for _, r := range pp.routes { // the user has thought again: so do the routes
		r.barred, r.settle = time.Time{}, routeSettle
	}
	p.arrangeLocked(pp)
}

func (pp *pathPeer) route(a netip.AddrPort) *route {
	a = unmapPort(a)
	r := pp.routes[a]
	if r == nil {
		if pp.routes == nil {
			pp.routes = map[netip.AddrPort]*route{}
		}
		if len(pp.routes) >= 64 { // addresses come and go
			clear(pp.routes)
		}
		r = &route{settle: routeSettle}
		pp.routes[a] = r
	}
	return r
}

// routeIfOrdered is route for a direct address of a peer that has an order;
// without one nothing is kept but what probes find.
func (pp *pathPeer) routeIfOrdered(a netip.AddrPort) *route {
	if len(pp.order) == 0 || IsVirtual(a) || !a.IsValid() {
		return pp.routes[unmapPort(a)]
	}
	return pp.route(a)
}

// current is the direct address the peer is sent to, if it is one.
func (pp *pathPeer) current() (netip.AddrPort, bool) {
	if !pp.endpoint.IsValid() || IsVirtual(pp.endpoint) || pp.endpoint.Addr().IsLoopback() && pp.mode == ModeRelay {
		return netip.AddrPort{}, false
	}
	return unmapPort(pp.endpoint), true
}

// talking reports whether the peer is being sent to: more than a keepalive
// now and then.
func (pp *pathPeer) talking(now time.Time) bool {
	return !pp.lastTx.IsZero() && now.Sub(pp.lastTx) < idleAfter && pp.lastTx.Sub(pp.prevTx) < trickle
}

// asked notes that a probe goes to a peer's address, answered that one was
// answered after rtt. answered reports whether that is news Evaluate should
// hear of now.
func (p *Paths) asked(peer Key, a netip.AddrPort, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pp := p.peers[peer]; pp != nil {
		r := pp.route(a)
		r.expire(now)
		r.sent = now
		if r.asked.IsZero() {
			r.asked = now
		}
	}
}

func (p *Paths) answered(peer Key, a netip.AddrPort, rtt time.Duration, now time.Time) {
	p.mu.Lock()
	pp := p.peers[peer]
	if pp == nil {
		p.mu.Unlock()
		return
	}
	r := pp.route(a)
	news := len(pp.order) > 0 && (r.upSince.IsZero() || now.Sub(pp.orderAt) < orderNow)
	r.asked, r.last, r.missed = time.Time{}, now, 0
	if r.upSince.IsZero() {
		r.upSince = now
	}
	if r.rtt == 0 {
		r.rtt = rtt
	} else {
		r.rtt += (rtt - r.rtt) / 4
	}
	notify := p.notify
	p.mu.Unlock()
	if news && notify != nil {
		notify()
	}
}

// answeredSince reports whether a route answered a probe after t.
func (p *Paths) answeredSince(peer Key, a netip.AddrPort, t time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	pp := p.peers[peer]
	return pp != nil && pp.route(a).last.After(t)
}

// onLink reports whether a is a private address on a network this node is on:
// what is sent there passes no router, and nobody pays for it.
func (p *Paths) onLink(a netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.onLinkLocked(a)
}

func (p *Paths) onLinkLocked(a netip.Addr) bool {
	return private(a) && p.local != nil && slices.ContainsFunc(p.local.Subnets, func(s netip.Prefix) bool { return s.Contains(a) })
}

// RouteRounds returns the peers whose routes are to be asked now, each with
// the addresses to probe (Sock.Measure). Call it at every look: nothing is due
// for a peer that nothing is said to.
func (p *Paths) RouteRounds(now time.Time) map[Key][]netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out map[Key][]netip.AddrPort
	for k, pp := range p.peers {
		if !p.punches || p.info[k].NoPunch {
			continue
		}
		fresh := now.Sub(pp.orderAt) < orderNow
		if !pp.talking(now) && !fresh {
			continue
		}
		var probe []netip.AddrPort
		cur, direct := pp.current()
		if len(pp.order) > 0 {
			due, owes, quiet := !now.Before(pp.routeAt), false, false
			if direct {
				r := pp.route(cur)
				r.expire(now)
				owes = now.Before(r.barred) || r.missed > 0 && r.missed <= routeMissesMost
				since := pp.lastTx.Sub(pp.lastRx)
				quiet = since >= quietFrom && since < quietTo
				// (Where to go next, should the trial fail.)
				owes = owes || r.trial(now) && r.heardAt && now.Sub(pp.lastRx) >= quietFrom
			}
			switch again := now.Sub(pp.routeLast) >= routeAgain-50*time.Millisecond; {
			case due || owes && again:
				for _, a := range pp.probe {
					if r := pp.route(a); r.missed > routeMissesMost && !p.nearLocked(a) && now.Sub(r.sent) < measureEvery {
						continue // an address of another network, most likely
					}
					// Those before the one in use; all of them when it owes
					// an answer, for one of them is where to go next.
					if pp.orderOf(a) < len(pp.order) && (!direct || pp.orderOf(a) < pp.orderOf(cur)) || owes || fresh {
						probe = append(probe, a)
					}
				}
				probe = pp.inTurn(probe)
				pp.routeAt, pp.routeLast = now.Add(routeEvery-50*time.Millisecond), now
			case quiet && again:
				// Only the route in use: silence is all there is against it,
				// and is what traffic that is one-way sounds like. The peer
				// answers so many probes and no more, and those it doesn't
				// would speak against routes that work.
				probe = pp.inTurn(nil)
				pp.routeLast = now
			}
		}
		if pp.mode != ModeRelay && !now.Before(pp.measureAt) { // (a relayed peer has its rounds)
			probe = pp.inTurn(pp.probe)
			pp.measureAt = now.Add(measureEvery)
		}
		if len(probe) > 0 {
			if out == nil {
				out = map[Key][]netip.AddrPort{}
			}
			out[k] = probe
		}
	}
	return out
}

// inTurn is what of the routes a round asks: the one in use, and of the others
// those that were not asked for the longest, up to maxRouteProbes.
func (pp *pathPeer) inTurn(routes []netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	cur, direct := pp.current()
	if direct {
		out = append(out, cur)
	}
	others := make([]netip.AddrPort, 0, len(routes))
	for _, a := range routes {
		if !direct || unmapPort(a) != cur {
			others = append(others, a)
		}
	}
	if n := maxRouteProbes - len(out); len(others) > n {
		slices.SortStableFunc(others, func(a, b netip.AddrPort) int { return pp.route(a).sent.Compare(pp.route(b).sent) })
		others = others[:n]
	}
	return append(out, others...)
}

// roamed notes that the datapath went to another endpoint than it was told, as
// it follows the peer. relayed: to the relay.
func (pp *pathPeer) roamed(relayed bool, now time.Time) {
	if cur, direct := pp.current(); direct && relayed && pp.orderOf(cur) < len(pp.order) {
		// The peer has left the route for the relay, which nobody prefers:
		// what it sent there didn't arrive, or what this node did. This node
		// may not notice when it has little to say itself, and would take the
		// peer back at once, and every time.
		if r := pp.routes[cur]; r != nil {
			r.bar(now)
		}
	}
	// A doubt is about the route it began on.
	pp.away.Store(nil)
	pp.doubtAt = time.Time{}
}

// byOrder moves a peer that has an order to the route it should be on, if it
// is on another, and reports whether it did.
func (p *Paths) byOrder(pp *pathPeer, now time.Time, move func(netip.AddrPort)) bool {
	if len(pp.order) == 0 || !p.punches {
		return false
	}
	for _, r := range pp.routes {
		r.expire(now)
	}
	cur, direct := pp.current()
	at := len(pp.order) + 1 // a relay comes after every direct route
	if direct {
		at = pp.orderOf(cur)
	}
	// Up: the first route before this one that has answered for long enough.
	for _, a := range pp.probe {
		if pp.orderOf(a) >= min(at, len(pp.order)) {
			continue
		}
		r := pp.routes[unmapPort(a)]
		if !r.good(now) {
			continue
		}
		if now.Sub(pp.orderAt) < orderNow && r.last.After(pp.orderAt) || now.Sub(r.upSince) >= r.settle {
			r.taken, r.heardAt = now, now.Sub(pp.lastRx) < 2*routeAgain
			move(a)
			return true
		}
	}
	if !direct {
		return false
	}
	// Down: this one no longer answers, or what goes there doesn't arrive, and
	// another answers.
	r := pp.routes[cur]
	if r == nil {
		return false
	}
	from := pp.awayFrom(now, 2*routeAgain)
	switch {
	case now.Before(r.barred): // and there was nowhere to go
	case pp.doubted(now, r.trial(now)), r.trial(now) && r.heardAt && now.Sub(pp.lastRx) >= trialQuiet:
		r.bar(now)
	case r.missed < routeMisses:
		return false
	case now.Sub(pp.lastRx) < 2*routeAgain && !from.IsValid() && r.missed < routeMissesMost:
		return false
	}
	for _, a := range pp.probe {
		if o := pp.routes[unmapPort(a)]; unmapPort(a) != cur && o.good(now) {
			if !now.Before(r.barred) {
				r.left(now)
			}
			move(a)
			return true
		}
	}
	return false
}

// away is where a packet of the peer's came from that didn't take this node
// there (MayRoam), and when.
type away struct {
	from netip.AddrPort
	at   time.Time
}

// awayFrom is where that was, if it was within the last d.
func (pp *pathPeer) awayFrom(now time.Time, d time.Duration) netip.AddrPort {
	if a := pp.away.Load(); a != nil && now.Sub(a.at) < d {
		return a.from
	}
	return netip.AddrPort{}
}

// doubted reports whether the peer has been heard by another way for doubtFor
// (trialDoubt on trial) without having said that what goes out on the route in
// use arrives.
func (pp *pathPeer) doubted(now time.Time, trial bool) bool {
	if from := pp.awayFrom(now, doubtFor); !from.IsValid() || from == unmapPort(pp.endpoint) {
		pp.doubtAt = time.Time{}
		return false
	}
	if pp.doubtAt.IsZero() {
		pp.doubtAt = now
	}
	if trial {
		return now.Sub(pp.doubtAt) >= trialDoubt
	}
	return now.Sub(pp.doubtAt) >= doubtFor
}

// Doubts returns the peers to ask whether this node's packets arrive on the
// route it uses, each with that route (Sock.AskArrival).
func (p *Paths) Doubts(now time.Time) map[Key]netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out map[Key]netip.AddrPort
	for k, pp := range p.peers {
		cur, direct := pp.current()
		if !direct || pp.doubtAt.IsZero() || now.Sub(pp.doubtAsk) < doubtEvery {
			continue
		}
		pp.doubtAsk = now
		if out == nil {
			out = map[Key]netip.AddrPort{}
		}
		out[k] = cur
	}
	return out
}

// arrives takes the peer's word that this node's packets arrive on a route.
func (p *Paths) arrives(peer Key, a netip.AddrPort, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pp := p.peers[peer]; pp != nil && !pp.doubtAt.IsZero() {
		if cur, direct := pp.current(); direct && cur == unmapPort(a) {
			pp.doubtAt = now
		}
	}
}

// arrived is the answer to a peer that asks the same: whether its packets came
// from a lately. This node is there itself, following them, or was kept by its
// own order from going there.
func (p *Paths) arrived(peer Key, a netip.AddrPort, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	pp := p.peers[peer]
	if pp == nil {
		return false
	}
	cur, direct := pp.current()
	return direct && cur == unmapPort(a) && now.Sub(pp.lastRx) < arrivedFor || pp.awayFrom(now, arrivedFor) == unmapPort(a)
}

// leave notes that the datapath's attempts leave cur though it answers
// probes.
func (pp *pathPeer) leave(now time.Time) {
	if cur, direct := pp.current(); direct && len(pp.order) > 0 {
		if r := pp.routes[cur]; r.up() {
			r.bar(now)
		}
	}
}

// nearLocked reports whether an address is on a network this node is on.
// p.mu is held.
func (p *Paths) nearLocked(a netip.AddrPort) bool {
	return p.local == nil || slices.ContainsFunc(p.local.Subnets, func(s netip.Prefix) bool { return s.Contains(a.Addr().Unmap()) })
}

// hold is the route a peer with an order is on, for as long as it answers.
type hold struct {
	order []netip.Addr
	at    int       // the route's place in order
	until time.Time // holdFor after the last sign that it works
	away  *atomic.Pointer[away]
	// barred are the routes it is not to go back to, and until when. A peer
	// that is on one (it has the same order, and nothing against the route)
	// would take this node there with every packet.
	barred map[netip.AddrPort]time.Time
	pin    netip.AddrPort // the only route, while the peer is pinned to it
}

// noteHoldsLocked makes p.holds what the peers' states say. p.mu is held.
func (p *Paths) noteHoldsLocked(now time.Time) {
	var h map[Key]hold
	for k, pp := range p.peers {
		if pp.pin.IsValid() && now.Before(pp.pinUntil) {
			if h == nil {
				h = map[Key]hold{}
			}
			h[k] = hold{until: pp.pinUntil, away: &pp.away, pin: pp.pin}
			continue
		}
		cur, direct := pp.current()
		if len(pp.order) == 0 || !direct {
			continue
		}
		r := pp.routes[cur]
		if r == nil || r.missed >= routeMisses || now.Before(r.barred) {
			continue
		}
		works := r.last
		if r.heard.After(works) {
			works = r.heard
		}
		if works.IsZero() {
			continue
		}
		var barred map[netip.AddrPort]time.Time
		for a, o := range pp.routes {
			if now.Before(o.barred) {
				if barred == nil {
					barred = map[netip.AddrPort]time.Time{}
				}
				barred[a] = o.barred
			}
		}
		if barred == nil && pp.orderOf(cur) == len(pp.order) {
			continue // nothing for it to be kept from
		}
		if h == nil {
			h = map[Key]hold{}
		}
		h[k] = hold{order: pp.order, at: pp.orderOf(cur), until: works.Add(holdFor), away: &pp.away, barred: barred}
	}
	if h == nil {
		p.holds.Store(nil)
		return
	}
	p.holds.Store(&h)
}

// MayRoam reports whether the datapath may move peer's endpoint to from,
// where a packet of the peer's came from. It may, as WireGuard does, unless
// the peer has an order and is on a route of it that answers: then a packet
// that took a route further down (the peer has an order of its own, or was
// sent before the peer followed this node) doesn't take this node there, nor
// does one on a route that carries nothing the other way (route.bar). It takes
// no lock: it is asked per packet.
func (p *Paths) MayRoam(peer Key, from netip.AddrPort) bool {
	if p == nil || p.holds.Load() == nil {
		return true
	}
	return p.mayRoam(peer, from, time.Now())
}

func (p *Paths) mayRoam(peer Key, from netip.AddrPort, now time.Time) bool {
	hs := p.holds.Load()
	if hs == nil {
		return true
	}
	h, ok := (*hs)[peer]
	if !ok || now.After(h.until) {
		return true
	}
	from = unmapPort(from)
	if h.pin.IsValid() {
		return from == h.pin
	}
	if !now.Before(h.barred[from]) {
		if h.at == len(h.order) {
			return true // not on a route of the order: any other will do
		}
		if i := slices.Index(h.order, from.Addr()); i >= 0 && i <= h.at {
			return true
		}
	}
	// (Not for every packet: this may be a transfer at full speed.)
	if a := h.away.Load(); a == nil || a.from != from || now.Sub(a.at) > 100*time.Millisecond {
		h.away.Store(&away{from, now})
	}
	return false
}

// pinSettle is how long a peer is held to the route it goes back to after Pin:
// the other end lets go a moment sooner or later, and until then sends on the
// route that was tested, which would take this node back there, and that one
// with it.
const pinSettle = 2 * time.Second

// Pin has a peer sent to at a, one of its routes, until then, and heard there
// without being followed elsewhere, whatever its order and what answers: for a
// test of that route through the tunnel. Unpin, or the end of the time, lets it
// go back to where it was.
func (p *Paths) Pin(peer Key, a netip.AddrPort, until time.Time) { p.pinAt(peer, a, until, time.Now()) }

func (p *Paths) pinAt(peer Key, a netip.AddrPort, until, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pp := p.peers[peer]; pp != nil {
		switch {
		case !pp.pin.IsValid():
			pp.unpinned = pp.endpoint
		case !pp.unpinned.IsValid():
			pp.unpinned = pp.pin // it was going back there
		}
		pp.pin, pp.pinUntil = unmapPort(a), until
		p.noteHoldsLocked(now)
	}
}

// Unpin ends Pin.
func (p *Paths) Unpin(peer Key) { p.unpinAt(peer, time.Now()) }

func (p *Paths) unpinAt(peer Key, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pp := p.peers[peer]; pp != nil && pp.unpinned.IsValid() {
		pp.unpin(now)
		p.noteHoldsLocked(now)
	}
}

// unpin pins the peer to where it was before Pin, for pinSettle.
func (pp *pathPeer) unpin(now time.Time) {
	pp.pin, pp.unpinned, pp.pinUntil = unmapPort(pp.unpinned), netip.AddrPort{}, now.Add(pinSettle)
}

// pinned moves a peer to the route it is pinned to, or back from it, and
// reports whether it is held to one.
func (pp *pathPeer) pinned(now time.Time, move func(netip.AddrPort)) bool {
	if pp.pin.IsValid() && !now.Before(pp.pinUntil) {
		if pp.unpinned.IsValid() {
			pp.unpin(now)
		} else {
			pp.pin = netip.AddrPort{}
		}
	}
	if !pp.pin.IsValid() {
		return false
	}
	if unmapPort(pp.endpoint) != pp.pin {
		move(pp.pin)
	}
	return true
}

// Follow reports whether a peer that was moved is to be sent a keepalive, so
// that it follows: it has an order, or is pinned to a route.
func (p *Paths) Follow(peer Key) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	pp := p.peers[peer]
	return pp != nil && (len(pp.order) > 0 || pp.pin.IsValid())
}

// HasOrder reports whether the user put the routes to peer in an order.
func (p *Paths) HasOrder(peer Key) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	pp := p.peers[peer]
	return pp != nil && len(pp.order) > 0
}

// RelayName is the relay a peer is reached through while no direct route
// works. Unlike RelayFor, asking changes nothing.
func (p *Paths) RelayName(peer Key) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pp := p.peers[peer]
	if pp == nil {
		return "", false
	}
	us := p.rel.Usable(peer)
	if pp.mode == ModeRelay && slices.Contains(us, pp.relay) {
		return pp.relay, true
	}
	if n := pp.pick(us, time.Now()); n != "" {
		return n, true
	}
	if len(us) > 0 {
		return us[0], true
	}
	return "", false
}

// RouteInfo is one route to a peer, for display.
type RouteInfo struct {
	Addr netip.AddrPort `json:"addr"`
	// Order is the route's place in the peer's order, from 1; 0: it is not
	// in it.
	Order int  `json:"order,omitempty"`
	InUse bool `json:"in_use,omitempty"`
	// Answers: the route answered the last probe sent on it. Asked is false
	// if none was sent yet.
	Answers bool          `json:"answers,omitempty"`
	Asked   bool          `json:"asked,omitempty"`
	RTT     time.Duration `json:"rtt,omitempty"`
	Last    time.Time     `json:"last,omitzero"` // the last answer
}

// Routes lists the direct routes to peer in the order they are preferred.
// endpoint is where the datapath sends to the peer.
func (p *Paths) Routes(peer Key, endpoint netip.AddrPort, now time.Time) []RouteInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	pp := p.peers[peer]
	if pp == nil {
		return nil
	}
	addrs := slices.Clone(pp.probe)
	if endpoint.IsValid() {
		endpoint = unmapPort(endpoint)
		if !IsVirtual(endpoint) && endpoint != unmapPort(p.relayEndpoint(peer)) && !slices.Contains(addrs, endpoint) {
			addrs = append(addrs, endpoint) // one its NAT made for this path
		}
	}
	var out []RouteInfo
	for _, a := range addrs {
		i := RouteInfo{Addr: a, InUse: unmapPort(a) == endpoint}
		if o := pp.orderOf(a); o < len(pp.order) {
			i.Order = o + 1
		}
		if r := pp.routes[unmapPort(a)]; r != nil {
			r.expire(now)
			i.Answers, i.RTT, i.Last = r.up(), r.rtt, r.last
			i.Asked = r.missed > 0 || !r.last.IsZero() || !r.asked.IsZero()
		}
		out = append(out, i)
	}
	return out
}
