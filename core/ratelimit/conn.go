// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"crypto/tls"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Limits are the connection limits of a Listener. A zero count is no
// limit; a zero duration never expires anything.
//
// Every connection starts out pending: accepted, its handshake and first
// request still to come. At its first request it is classified. One whose
// TLS handshake ended with a client certificate that Node accepts goes to
// the node pool; every other one (a browser, a client enrolling, anyone) is
// anonymous.
//
// Per-client limits count an IPv4 address or an IPv6 /64, with twice as
// many for a /56 and four times as many for a /48 or an IPv4 /24, so one
// network can't take every slot by spreading out. An allocation (WideKey:
// an IPv4 /16, an IPv6 /32) has no limit of its own, so that a fleet in one
// provider's range is not capped; it counts where a full pool decides who
// makes room (pendingYieldsLocked, anonCrowdedLocked).
type Limits struct {
	// Pending connections: in total, and per client (0: PerClient). Every
	// node behind one address reconnects at once after a restart, so where
	// nodes connect PendingPerClient is at least NodePerClient.
	Pending, PendingPerClient int
	// NodeReserve of the Pending slots are kept for client addresses
	// (ClientKey) that hold a node pool connection, or held one within
	// NodeRecent: no other connection takes them, and a connection in one
	// gives way only to another from such an address.
	NodeReserve int
	NodeRecent  time.Duration
	// Anonymous connections past their first request: in total, and per
	// client.
	Total, PerClient int
	// Idle closes an anonymous connection idle for this long, and a pending
	// one that hasn't made its first request in this time.
	Idle time.Duration
	// MaxAge closes an anonymous connection at its first idle moment past
	// this age; past it, an active one may also make room for a newcomer.
	MaxAge time.Duration
	// HardAge closes an anonymous connection whatever it is doing.
	HardAge time.Duration
	// WriteStall closes an anonymous connection when one write of a
	// response on it makes no progress for this long (CutStalls).
	WriteStall time.Duration
	// BodyWait is how long the rest of an HTTP/1 request body may take to
	// arrive once the handler has returned without reading it to its end;
	// after that the answer is sent and the connection closed (CutStalls).
	BodyWait time.Duration
	// Node pool: connections that showed a client certificate. Anonymous
	// connections can't take these slots. A certificate connection that
	// doesn't fit is served as an anonymous one.
	NodeTotal, NodePerClient int
	// NodePerNode bounds the node pool connections of one node (the id
	// Node returns), wherever they come from, and NodePerOwner those of
	// all the nodes of one owner (the owner Node returns) together. One
	// over either is served as an anonymous connection.
	NodePerNode, NodePerOwner int
	// Node judges the client certificate of a connection at its first
	// request: id is the node it authenticates as it stands now (not one
	// revoked, deleted or good for renewing only), owner the user who
	// owns that node, and ok whether it goes to the node pool at all. Nil
	// takes every certificate, with no id or owner.
	Node func(tls.ConnectionState) (id, owner string, ok bool)
	// NodeRecheck is how often Node judges the node pool's connections
	// again. One it no longer accepts (its node deleted, its certificate
	// retired or past its end) leaves the node pool and is served as an
	// anonymous connection from then on. Zero judges a connection once,
	// at its first request.
	NodeRecheck time.Duration
	// NodeWriteStall is WriteStall for node pool connections. Zero does
	// not time their writes.
	NodeWriteStall time.Duration
	// AcceptEvery and AcceptBurst rate-limit new connections per client
	// address (Tiered: an IPv4 /24 or an IPv6 /48 gets four times as
	// many): one closed on arrival over its rate takes no slot, and
	// displaces nobody's. A zero AcceptEvery is no limit.
	AcceptEvery time.Duration
	AcceptBurst int
	// ReadEvery and ReadBurst pace what the clients of anonymous connections
	// send: of what comes from one address ReadBurst KiB are read as they come,
	// and one more every ReadEvery (Tiered, as for AcceptEvery). Past that, 2 KiB
	// of each of its connections are read every ReadWait. While no more than
	// ReadCalm of these connections are open, it is four times as much each
	// time. A request costs the server time and memory as soon as it is read,
	// before any handler can refuse it. Pending connections and those of the node
	// pool are read as fast as they send. A zero ReadEvery is no limit.
	ReadCalm  int
	ReadEvery time.Duration
	ReadBurst int
	ReadWait  time.Duration
}

// Stats counts what a Listener did since it started, and what it holds.
type Stats struct {
	// Refused: closed on arrival (over the accept rate, or with no room
	// to make) or at classification, with no room to make. Evicted: closed
	// to make room for a newcomer. Expired: closed by Idle, MaxAge or
	// HardAge. NodeOverflow: certificate connections served
	// as anonymous ones because the node pool was full.
	Refused, Evicted, Expired, NodeOverflow uint64
	Pending, Anonymous, Nodes               int
}

type pool int

const (
	poolPending pool = iota
	poolAnon
	poolNode
	numPools
)

// Listener is a net.Listener that bounds how many connections are open at
// once, in three pools (Limits). Wrap the TCP listener with it, not the TLS
// one (the handshake is the expensive part), and set the server's
// ConnState to its ConnState method, through which it learns what each
// connection is and does.
//
// A full pool makes room rather than refusing: a newcomer replaces the
// longest-idle connection of its pool (one from the same client, when it is
// that client's limit that is reached), so idle connections can't keep
// everyone else out; with none idle, a full anonymous pool makes room from
// the allocation, then the network, holding the most of it, for a newcomer
// whose own holds fewer (anonCrowdedLocked). Only node connections are never
// displaced. The pending pool makes room from the allocation, then the
// network, holding the most pending slots, and only for a newcomer whose
// own holds fewer, or as many and has left fewer connections unused lately
// (pendingYieldsLocked).
type Listener struct {
	net.Listener
	lim Limits
	now func() time.Time

	accept *Tiered // AcceptEvery; nil if none
	reads  *Tiered // ReadEvery, a token for each KiB; nil if none

	anons atomic.Int64 // how many conns[poolAnon] holds, for Read, which takes no lock

	mu     sync.Mutex
	conns  [numPools]map[*limitedConn]struct{}
	by     [numPools]map[string]int // connections per prefix key (ClientPrefixes)
	byWide [numPools]map[string]int // connections per allocation (WideKey)
	byNode map[string]int           // node pool connections per node id
	// byOwner: node pool connections per owner; rechecked: when Node last
	// judged them again (NodeRecheck).
	byOwner   map[string]int
	rechecked time.Time
	seq       uint64 // orders accepts and idle moments (ties in time)

	// NodeReserve: pending connections from node addresses; when each
	// address (ClientKey) last held a node pool connection, and as which
	// node of which owner; and each node's and each owner's remembered
	// addresses, oldest first.
	reserved   int
	nodeRecent map[string]*nodeSeen
	nodeAddrs  map[string][]string
	ownerAddrs map[string][]string

	// history: pending connections opened per network (the widest prefix
	// key), decaying (pendingHistory); wideHistory: the same per
	// allocation (WideKey).
	history     *netHistory
	wideHistory *netHistory

	refused, evicted, expired, overflow atomic.Uint64

	stop     chan struct{}
	stopOnce sync.Once
}

// NewListener wraps l with the limits lim. Its expiry goroutine runs until the
// listener is closed.
func NewListener(l net.Listener, lim Limits) *Listener {
	return newListener(l, lim, time.Now)
}

// acceptKeys bounds the client prefixes the accept rate tracks, per prefix
// length.
const acceptKeys = 1 << 14

func newListener(l net.Listener, lim Limits, now func() time.Time) *Listener {
	ll := &Listener{Listener: l, lim: lim, now: now, stop: make(chan struct{}), byNode: map[string]int{}, byOwner: map[string]int{},
		rechecked: now(), nodeRecent: map[string]*nodeSeen{}, nodeAddrs: map[string][]string{}, ownerAddrs: map[string][]string{},
		history: newNetHistory(historyKeys), wideHistory: newNetHistory(wideHistoryKeys)}
	if lim.AcceptEvery > 0 {
		burst := max(lim.AcceptBurst, 1)
		// New keys start full: after a restart every client is new, and
		// the nodes behind one address all reconnect at once.
		ll.accept = NewTiered(lim.AcceptEvery, burst, burst, acceptKeys)
	}
	if lim.ReadEvery > 0 {
		burst := max(lim.ReadBurst, 1)
		ll.reads = NewTiered(lim.ReadEvery, burst, burst, acceptKeys)
	}
	for p := range numPools {
		ll.conns[p] = map[*limitedConn]struct{}{}
		ll.by[p] = map[string]int{}
		ll.byWide[p] = map[string]int{}
	}
	if tick := ll.tick(); tick > 0 {
		go ll.expireLoop(tick)
	}
	return ll
}

// Stats returns the listener's counters and current pool sizes.
func (l *Listener) Stats() Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Stats{Refused: l.refused.Load(), Evicted: l.evicted.Load(), Expired: l.expired.Load(), NodeOverflow: l.overflow.Load(),
		Pending: len(l.conns[poolPending]), Anonymous: len(l.conns[poolAnon]), Nodes: len(l.conns[poolNode])}
}

// Refused returns how many connections have been closed for being over a
// limit with no room to make, for logging.
func (l *Listener) Refused() uint64 { return l.refused.Load() }

// Close stops the expiry goroutine and closes the inner listener.
func (l *Listener) Close() error {
	l.stopOnce.Do(func() { close(l.stop) })
	return l.Listener.Close()
}

// ClosePending closes the connections that have made no request yet. A
// server that stops calls it: http.Server.Shutdown gives each of them five
// seconds to make one, and nobody is served meanwhile, so one silent
// connection, a scanner's or a browser's that connected ahead of need, held
// up every restart by that long.
func (l *Listener) ClosePending() {
	l.mu.Lock()
	victims := make([]*limitedConn, 0, len(l.conns[poolPending]))
	for c := range l.conns[poolPending] {
		victims = append(victims, c)
	}
	for _, c := range victims {
		l.removeLocked(c)
	}
	l.mu.Unlock()
	closeAll(victims)
}

// Accept returns the next connection, as a pending one.
func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		now := l.now()
		if l.accept != nil {
			if ok, _ := l.accept.Allow(c.RemoteAddr().String(), now); !ok {
				l.refused.Add(1)
				c.Close()
				continue
			}
		}
		remote := c.RemoteAddr().String()
		lc := &limitedConn{Conn: c, l: l, closed: make(chan struct{}), keys: ClientPrefixes(remote), wide: WideKey(remote), accepted: now, idleSince: now}
		l.mu.Lock()
		l.seq++
		lc.acceptSeq, lc.idleSeq = l.seq, l.seq
		lc.nodeAddr = l.nodeAddrLocked(lc.keys[0], now)
		victims, ok := l.admitLocked(lc, poolPending, now)
		if ok {
			l.addHistoryLocked(lc, now)
		}
		l.mu.Unlock()
		closeAll(victims)
		if !ok {
			l.refused.Add(1)
			c.Close()
			continue
		}
		return lc, nil
	}
}

// limitsOf returns the total and per-client limits of pool p.
func (l *Listener) limitsOf(p pool) (total, perClient int) {
	switch p {
	case poolPending:
		if l.lim.PendingPerClient > 0 {
			return l.lim.Pending, l.lim.PendingPerClient
		}
		return l.lim.Pending, l.lim.PerClient
	case poolAnon:
		return l.lim.Total, l.lim.PerClient
	}
	return l.lim.NodeTotal, l.lim.NodePerClient
}

// capFor is the cap for the i-th of n prefix keys (narrowest first).
func capFor(perClient, i, n int) int {
	switch {
	case i == 0:
		return perClient
	case i == n-1:
		return 4 * perClient
	}
	return 2 * perClient
}

// fitsLocked reports whether c fits in pool p as it is.
func (l *Listener) fitsLocked(c *limitedConn, p pool) bool {
	total, per := l.limitsOf(p)
	if total > 0 && len(l.conns[p]) >= total {
		return false
	}
	if per > 0 {
		for i, k := range c.keys {
			if l.by[p][k] >= capFor(per, i, len(c.keys)) {
				return false
			}
		}
	}
	return true
}

// admitLocked puts c into pool p, making room if it has to: for each limit
// c would go over, the pool's best victim under that limit is removed (and
// returned, to be closed once the lock is released). ok is false if some
// limit has no victim, or (pending pool) none that gives way to c; c is
// then in no pool.
func (l *Listener) admitLocked(c *limitedConn, p pool, now time.Time) (victims []*limitedConn, ok bool) {
	room := func(full func() bool, key string, from class) bool {
		for full() {
			v := l.victimLocked(p, key, from, now)
			if v == nil && p == poolAnon && key == "" {
				v = l.anonCrowdedLocked(c)
			}
			if v != nil && p == poolPending && !l.pendingYieldsLocked(v, c, now) {
				// The best victim is young and ties: one that has been
				// pending past Idle/3 still gives way to anyone.
				v = l.agedPendingLocked(key, from, now)
			}
			if v == nil {
				return false
			}
			l.removeLocked(v)
			l.evicted.Add(1)
			victims = append(victims, v)
		}
		return true
	}
	total, per := l.limitsOf(p)
	if per > 0 {
		for i, k := range c.keys {
			if !room(func() bool { return l.by[p][k] >= capFor(per, i, len(c.keys)) }, k, anyClass) {
				return victims, false
			}
		}
	}
	from := anyClass
	if p == poolPending && l.lim.NodeReserve > 0 && l.lim.NodeReserve < total && !c.nodeAddr {
		// Outside the reserve. Past that, room comes from node addresses
		// only, and only from those holding more than the reserve (as
		// everyone else holds at most the rest).
		general := total - l.lim.NodeReserve
		if !room(func() bool { return len(l.conns[p])-l.reserved >= general }, "", generalClass) {
			return victims, false
		}
		from = reservedClass
	}
	if total > 0 && !room(func() bool { return len(l.conns[p]) >= total }, "", from) {
		return victims, false
	}
	l.addLocked(c, p)
	return victims, true
}

// agedPendingLocked returns the oldest pending connection (with prefix key
// key, if not "", and of class from) that has been pending for Idle/3 or
// more, or nil. pendingBefore ranks a young connection from a network not
// counted yet first, so without this the give-way of an old one was never
// reached while such connections kept arriving.
func (l *Listener) agedPendingLocked(key string, from class, now time.Time) *limitedConn {
	if l.lim.Idle <= 0 {
		return nil
	}
	var best *limitedConn
	for c := range l.conns[poolPending] {
		if key != "" && !c.hasKey(key) {
			continue
		}
		if (from == generalClass && c.nodeAddr) || (from == reservedClass && !c.nodeAddr) {
			continue
		}
		if now.Sub(c.accepted) >= l.lim.Idle/3 && (best == nil || c.acceptSeq < best.acceptSeq) {
			best = c
		}
	}
	return best
}

// class narrows the pending connections victimLocked may pick: any, only
// those from addresses outside NodeReserve, or only those inside it.
type class int

const (
	anyClass class = iota
	generalClass
	reservedClass
)

// victimLocked picks the connection of pool p (with prefix key key, if not
// "", and of class from) to close for room: a pending one of the network
// that holds the most pending slots (pendingBefore); the anonymous one idle
// longest, or if none is idle, the oldest active one past MaxAge. Node
// connections are never picked.
func (l *Listener) victimLocked(p pool, key string, from class, now time.Time) *limitedConn {
	if p == poolNode {
		return nil
	}
	var best *limitedConn
	for c := range l.conns[p] {
		if key != "" && !c.hasKey(key) {
			continue
		}
		if (from == generalClass && c.nodeAddr) || (from == reservedClass && !c.nodeAddr) {
			continue
		}
		switch {
		case p == poolPending:
			if best == nil || l.pendingBefore(c, best, now) {
				best = c
			}
		case !c.active:
			if best == nil || best.active || c.idleSeq < best.idleSeq {
				best = c
			}
		case l.lim.MaxAge > 0 && now.Sub(c.accepted) >= l.lim.MaxAge:
			if best == nil || (best.active && c.acceptSeq < best.acceptSeq) {
				best = c
			}
		}
	}
	return best
}

// anonCrowdedLocked picks the anonymous connection to close for newcomer
// c when the pool is full and none is idle or past MaxAge: the oldest of
// the allocation, and in it the network, that holds the most anonymous
// connections (the allocation first, then the widest prefix, then the
// narrower ones), if c's would hold fewer than that one even with c
// counted; nil if there is none. Without it, connections that
// stayed active (a response the client never reads, on HTTP/2 a stream it
// gives no flow-control window) and were replaced before MaxAge held the
// whole pool from 32 /24s, each at its per-network cap, and every browser
// was refused. Counted per network only, one connection in each of as
// many /48s as the pool has slots did the same from one routed IPv6
// prefix, since any way to keep a connection busy will do (a request body
// sent slowly, a stream opened in time). Now holding the pool takes as
// many allocations as it has slots, each holding one.
func (l *Listener) anonCrowdedLocked(c *limitedConn) *limitedConn {
	by, wide := l.by[poolAnon], l.byWide[poolAnon]
	var best *limitedConn
	for v := range l.conns[poolAnon] {
		if best == nil {
			best = v
			continue
		}
		before, decided := false, false
		if nv, nb := wide[v.wide], wide[best.wide]; nv != nb {
			before, decided = nv > nb, true
		}
		for i, j := len(v.keys)-1, len(best.keys)-1; !decided && i >= 0 && j >= 0; i, j = i-1, j-1 {
			if nv, nb := by[v.keys[i]], by[best.keys[j]]; nv != nb {
				before, decided = nv > nb, true
			}
		}
		if !decided {
			before = v.acceptSeq < best.acceptSeq
		}
		if before {
			best = v
		}
	}
	if best == nil {
		return nil
	}
	if c.wide != best.wide {
		if wide[c.wide]+1 < wide[best.wide] {
			return best
		}
		return nil
	}
	for i, j := len(c.keys)-1, len(best.keys)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if c.keys[i] != best.keys[j] {
			if by[c.keys[i]]+1 < by[best.keys[j]] {
				return best
			}
			return nil
		}
	}
	return nil // the same address: its own active connections stay
}

// pendingBefore reports whether pending connection a is to be closed for
// room before b. Oldest-first alone let anyone push out every connection
// still in its handshake by opening enough new ones from elsewhere (round-6
// #179). So it is the prefix holding the most pending connections that
// gives way: the allocation first (an IPv4 /16, an IPv6 /32), then the
// widest prefix in it (a /24 or /48), then within that the narrower ones;
// within one client address, a connection that has sent nothing yet (not
// even a TLS ClientHello) before one that has; then the oldest.
//
// Between allocations that hold as many, and then between networks that
// do, the one that has opened the most pending connections that went
// nowhere lately (pendingHistory) gives way first: a network that holds
// its slots by closing and reopening connections ranks before one whose
// connection is a handshake it opened once (round-8 #209).
func (l *Listener) pendingBefore(a, b *limitedConn, now time.Time) bool {
	by := l.by[poolPending]
	if a.wide != b.wide {
		if na, nb := l.byWide[poolPending][a.wide], l.byWide[poolPending][b.wide]; na != nb {
			return na > nb
		}
		if ha, hb := l.wideHistoryLocked(a.wide, now), l.wideHistoryLocked(b.wide, now); ha != hb {
			return ha > hb
		}
	}
	for i, j := len(a.keys)-1, len(b.keys)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if na, nb := by[a.keys[i]], by[b.keys[j]]; na != nb {
			return na > nb
		}
	}
	if wa, wb := a.keys[len(a.keys)-1], b.keys[len(b.keys)-1]; wa != wb {
		if ha, hb := l.historyLocked(wa, now), l.historyLocked(wb, now); ha != hb {
			return ha > hb
		}
	}
	if ha, hb := a.heard.Load(), b.heard.Load(); ha != hb {
		return !ha
	}
	return a.acceptSeq < b.acceptSeq
}

// pendingYieldsLocked reports whether pending connection v, the victim
// pendingBefore chose, gives way to newcomer c. At the widest prefix where
// the two differ, c's must hold fewer pending connections than v's even
// with c counted (as midway's gate does for sites), so two networks
// can't take turns closing each other's. Ranking alone fell back to
// oldest-first once every connection sat alone in its own /24 or /48, and
// whoever opened enough of them closed every handshake (round-7 #187): a
// newcomer that ties is refused instead. Within one address c takes v's
// slot (a client's own connections make room for each other). A pending
// connection past a third of Idle gives way to anyone: a handshake takes
// far less, so it is one held open, not one in progress.
//
// Refusing every tie handed the pool to whoever held one young connection
// in each of enough networks: by closing and reopening each one before it
// was Idle/3 old, 192 /24s kept every browser, enrollment and (after a
// restart) every node out (round-8 #209). So two networks that tie on
// what they hold are judged by what they have opened lately: the
// newcomer's network, its own connection counted, must have opened fewer
// pending connections that held their slot (pendingHistory) than the
// victim's. Holding a slot by redialling builds that count up (a
// connection that makes its first request soon after it was accepted is
// taken back off it, refundHistoryLocked): from its second connection in
// the table's memory on, a network that redials counts more than one, and
// a newcomer from a network that opened nothing lately makes room. To tie
// with such a newcomer, an attacker must open every connection from a
// network not counted yet: it holds the slots for as long as it has
// networks it hasn't used, and for good only with more networks than the
// table keeps (historyKeys).
//
// Networks alone left that open to whoever has networks to spare: one
// routed IPv6 /32 is 65,536 /48s, each a network not counted yet, and a
// few of them are more than the table keeps. So the two are compared by
// allocation first (WideKey: an IPv6 /32, an IPv4 /16), by the same rule:
// c's must hold fewer pending connections than v's with c counted, or as
// many and have opened fewer that held their slot. One allocation, however
// many networks it has, then holds what it holds only until someone from
// another comes, and an address inside it is not a newcomer however new
// its network: the pool's room comes from the allocation holding the most
// (pendingBefore), which is its own. Within one allocation the networks
// are compared as before. Holding the pool against everyone now takes as
// many allocations as it has slots, and each of them counted afresh.
//
// What this costs: when the pool is full, the clients of one allocation
// (one provider's range, one site's) share its room with as many others
// as are waiting, allocation by allocation, where they used to share it
// network by network. Addresses nodes connect from have NodeReserve.
func (l *Listener) pendingYieldsLocked(v, c *limitedConn, now time.Time) bool {
	if l.lim.Idle > 0 && now.Sub(v.accepted) >= l.lim.Idle/3 {
		return true
	}
	if c.wide != v.wide {
		if nc, nv := l.byWide[poolPending][c.wide]+1, l.byWide[poolPending][v.wide]; nc != nv {
			return nc < nv
		}
		return l.wideHistoryLocked(c.wide, now)+1 < l.wideHistoryLocked(v.wide, now)
	}
	by := l.by[poolPending]
	for i, j := len(c.keys)-1, len(v.keys)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if c.keys[i] == v.keys[j] {
			continue
		}
		nc, nv := by[c.keys[i]]+1, by[v.keys[j]]
		if nc != nv || i != len(c.keys)-1 || j != len(v.keys)-1 {
			return nc < nv
		}
		return l.historyLocked(c.keys[i], now)+1 < l.historyLocked(v.keys[j], now)
	}
	return true
}

// pendingHistory is the half-life of a network's count of pending
// connections that held their slot (Listener.history); historyKeys bounds
// the networks counted.
//
// historyKeys is also how many networks an attacker needs to hold the
// pending pool for good against newcomers that have no count of their
// own: with more than that, each of its networks is forgotten before it
// opens its next connection, so it counts one, as a newcomer does, and
// ties are refused. With fewer, it holds the pool only until it has used
// every network once (at the slowest redial that holds the general slots,
// 192 connections each held about 14 s, about 15 networks a second): from then on each is still
// counted when it redials, at more than one, and a newcomer from a
// network that opened nothing lately makes room. At about 50 bytes a
// network (and nothing for the garbage collector to scan), 2^18 networks
// cost about 16 MB, taken only as networks are seen. It was 2^14: about
// 17,000 IPv6 /48s were enough.
//
// wideHistoryKeys bounds the allocations counted, in a table of their
// own so that no number of networks pushes an allocation out of it: every
// IPv4 /16 there is fits.
const (
	pendingHistory  = 10 * time.Minute
	historyKeys     = 1 << 18
	wideHistoryKeys = 1 << 16
)

// handshakeTime is how long a pending connection takes at most to reach
// its first request when it is not holding its slot on purpose: a TCP
// and TLS handshake over a slow path. A connection answered (or admitted
// to the node pool) at once is taken back off its network's history in
// full, one that took half of handshakeTime by half, and one that took
// longer not at all (refundHistoryLocked).
const handshakeTime = 2 * time.Second

// historyLocked is how many pending connections network key (a widest
// prefix key) opened lately and held, each counted less as it ages.
func (l *Listener) historyLocked(key string, now time.Time) float64 {
	return l.history.get(key, now)
}

// wideHistoryLocked is historyLocked for allocation key (a WideKey).
func (l *Listener) wideHistoryLocked(key string, now time.Time) float64 {
	return l.wideHistory.get(key, now)
}

// addHistoryLocked counts one more pending connection opened by c's
// network and by its allocation.
func (l *Listener) addHistoryLocked(c *limitedConn, now time.Time) {
	l.addNetHistoryLocked(c.keys[len(c.keys)-1], now)
	l.wideHistory.add(c.wide, now)
}

// addNetHistoryLocked counts one more pending connection opened by network
// key. With the table full, the network counted least recently is
// forgotten: one that keeps redialling keeps its count.
func (l *Listener) addNetHistoryLocked(key string, now time.Time) {
	l.history.add(key, now)
}

// refundHistoryLocked takes back part of the count of connection c, of
// its network and of its allocation, which waited pending for waited and
// then made its first request. What is to be counted is slots held, not connections used, so
// that the nodes and browsers of one busy network don't build it up by
// reconnecting. The part is the share of handshakeTime the connection did
// not wait: one that makes its request at once is not counted, one that
// waited handshakeTime or longer is counted in full. So a network that
// holds slots counts at least one connection per handshakeTime per slot,
// whatever it does with its connections.
//
// The whole count used to be taken back at a connection's first byte of
// a request, so a network that sent one byte on each connection it held
// and closed it kept its count near nothing (round-8 #209). Taking back
// only at the first answer kept for later (an idle moment) counted every
// client that closes after its answer (HTTP/1 "Connection: close"), and
// every connection refused at the anonymous pool, in full: with the time
// rule, when it is taken back makes no difference to what a holder is
// counted.
func (l *Listener) refundHistoryLocked(c *limitedConn, waited time.Duration, now time.Time) {
	if part := 1 - float64(waited)/float64(handshakeTime); part > 0 {
		l.history.sub(c.keys[len(c.keys)-1], min(part, 1), now)
		l.wideHistory.sub(c.wide, min(part, 1), now)
	}
}

func (l *Listener) addLocked(c *limitedConn, p pool) {
	c.pool = p
	c.paced.Store(p == poolAnon && l.reads != nil)
	l.conns[p][c] = struct{}{}
	if p == poolAnon {
		l.anons.Add(1)
	}
	if p == poolPending && c.nodeAddr {
		l.reserved++
	}
	for _, k := range c.keys {
		l.by[p][k]++
	}
	l.byWide[p][c.wide]++
	if p == poolNode && c.nodeID != "" {
		l.byNode[c.nodeID]++
	}
	if p == poolNode && c.nodeOwner != "" {
		l.byOwner[c.nodeOwner]++
	}
}

// removeLocked takes c out of its pool, once.
func (l *Listener) removeLocked(c *limitedConn) {
	if c.removed {
		return
	}
	c.removed = true
	delete(l.conns[c.pool], c)
	if c.pool == poolAnon {
		l.anons.Add(-1)
	}
	for _, k := range c.keys {
		if l.by[c.pool][k]--; l.by[c.pool][k] <= 0 {
			delete(l.by[c.pool], k)
		}
	}
	if l.byWide[c.pool][c.wide]--; l.byWide[c.pool][c.wide] <= 0 {
		delete(l.byWide[c.pool], c.wide)
	}
	if c.pool == poolNode && c.nodeID != "" {
		if l.byNode[c.nodeID]--; l.byNode[c.nodeID] <= 0 {
			delete(l.byNode, c.nodeID)
		}
	}
	if c.pool == poolNode && c.nodeOwner != "" {
		if l.byOwner[c.nodeOwner]--; l.byOwner[c.nodeOwner] <= 0 {
			delete(l.byOwner, c.nodeOwner)
		}
	}
	if c.pool == poolPending && c.nodeAddr {
		l.reserved--
	}
	if c.pool == poolNode && l.lim.NodeReserve > 0 && l.lim.NodeRecent > 0 && !c.demoted {
		l.rememberNodeLocked(c.keys[0], c.nodeID, c.nodeOwner, l.now())
	}
}

// nodeRecentKeys bounds the addresses NodeRecent remembers, and
// nodeAddrsPerNode those it remembers for one node (Limits.Node's id). A
// node that roams uses a few; one node's certificate presented from many
// addresses made each of them a node address for an hour, and with 64 of
// them an insider held the whole reserve (round-8 #209). One owner's nodes
// together keep at most addrsPerOwnerLocked addresses: a user with
// sixteen nodes, four addresses each, held it all the same.
const (
	nodeRecentKeys   = 1 << 14
	nodeAddrsPerNode = 4
)

// addrsPerOwnerLocked is how many node addresses owner's nodes keep at
// most: one for each of its nodes with a remembered address, up to half
// of NodeReserve, and at least a quarter of it (and nodeAddrsPerNode).
// An owner holding more reserved slots than its addresses holds more than
// one in some network, and a newcomer from a network that holds fewer
// makes room there (pendingYieldsLocked), so the rest of the reserve stays
// for others. A flat quarter left an owner with more nodes than that (an
// operator who owns every server, say) with only that many protected
// after a restart (round-8 #209 follow-up).
func (l *Listener) addrsPerOwnerLocked(owner string) int {
	return max(l.lim.NodeReserve/4, nodeAddrsPerNode, min(len(l.ownerNodesLocked(owner)), l.lim.NodeReserve/2))
}

// ownerNodesLocked counts owner's remembered addresses per node.
func (l *Listener) ownerNodesLocked(owner string) map[string]int {
	n := map[string]int{}
	for _, a := range l.ownerAddrs[owner] {
		if s := l.nodeRecent[a]; s != nil {
			for id, o := range s.nodes {
				if o == owner {
					n[id]++
				}
			}
		}
	}
	return n
}

// ownerVictimLocked is what owner gives up when it has more addresses
// than addrsPerOwnerLocked: the oldest address of its node with the most
// of them, so a node that roams gives up its old ones before another node
// its only one. The address goes for that node only (unlistLocked).
func (l *Listener) ownerVictimLocked(owner string) (addr, node string) {
	n := l.ownerNodesLocked(owner)
	most := 0
	for _, c := range n {
		most = max(most, c)
	}
	for _, a := range l.ownerAddrs[owner] {
		found := false
		if s := l.nodeRecent[a]; s != nil {
			for id, o := range s.nodes {
				if o == owner && n[id] == most && (!found || id < node) {
					addr, node, found = a, id, true
				}
			}
		}
		if found {
			return addr, node
		}
	}
	return "", ""
}

// nodeSeen is an address that held node pool connections: when it last
// did (took one or left one), and the nodes seen there that still keep
// it, each with its owner ("" if Limits.Node named none; node "" is every
// connection Limits.Node gave no id). Several nodes share an address (an
// office, a home), and each keeps it under its own cap and its owner's:
// it is a node address for as long as one of them keeps it.
type nodeSeen struct {
	at    time.Time
	nodes map[string]string
}

// rememberNodeLocked notes that address key (ClientKey) held a node pool
// connection of node id, owned by owner, at now. A node keeps its latest
// nodeAddrsPerNode addresses and an owner's nodes addrsPerOwnerLocked
// between them (ownerVictimLocked), whether or not one of their
// connections is in the node pool now; an address none of its nodes
// keeps any more is forgotten. Past nodeRecentKeys addresses, the expired
// ones go and then the oldest.
func (l *Listener) rememberNodeLocked(key, id, owner string, now time.Time) {
	s := l.nodeRecent[key]
	if s == nil {
		if len(l.nodeRecent) >= nodeRecentKeys {
			for k, s := range l.nodeRecent {
				if now.Sub(s.at) >= l.lim.NodeRecent && l.by[poolNode][k] == 0 {
					l.forgetNodeAddrLocked(k)
				}
			}
			for len(l.nodeRecent) >= nodeRecentKeys {
				var oldest string
				for k, s := range l.nodeRecent {
					if oldest == "" || s.at.Before(l.nodeRecent[oldest].at) {
						oldest = k
					}
				}
				l.forgetNodeAddrLocked(oldest)
			}
		}
		s = &nodeSeen{nodes: map[string]string{}}
		l.nodeRecent[key] = s
	} else if was, ok := s.nodes[id]; ok {
		// Here before: listed again below, as its node's and its owner's
		// latest address.
		delete(s.nodes, id)
		dropAddr(l.nodeAddrs, id, key)
		if !l.ownerKeepsLocked(was, key) {
			dropAddr(l.ownerAddrs, was, key)
		}
	}
	if now.After(s.at) {
		s.at = now
	}
	s.nodes[id] = owner
	if id != "" {
		l.nodeAddrs[id] = append(l.nodeAddrs[id], key)
		for len(l.nodeAddrs[id]) > nodeAddrsPerNode {
			l.unlistLocked(l.nodeAddrs[id][0], id)
		}
	}
	if owner != "" {
		dropAddr(l.ownerAddrs, owner, key)
		l.ownerAddrs[owner] = append(l.ownerAddrs[owner], key)
		for len(l.ownerAddrs[owner]) > l.addrsPerOwnerLocked(owner) {
			a, n := l.ownerVictimLocked(owner)
			if a == "" {
				break
			}
			l.unlistLocked(a, n)
		}
	}
}

// dropAddr takes address key off the list m[k].
func dropAddr(m map[string][]string, k, key string) {
	if k == "" || !slices.Contains(m[k], key) {
		return
	}
	if addrs := slices.DeleteFunc(slices.Clone(m[k]), func(a string) bool { return a == key }); len(addrs) == 0 {
		delete(m, k)
	} else {
		m[k] = addrs
	}
}

// ownerKeepsLocked reports whether one of owner's nodes keeps address key.
func (l *Listener) ownerKeepsLocked(owner, key string) bool {
	if s := l.nodeRecent[key]; s != nil && owner != "" {
		for _, o := range s.nodes {
			if o == owner {
				return true
			}
		}
	}
	return false
}

// unlistLocked takes address key from node id. The address stays a node
// address while another node keeps it, and is forgotten with its last
// one: a node that moves on does not take away the address of the nodes
// it shared it with.
func (l *Listener) unlistLocked(key, id string) {
	s := l.nodeRecent[key]
	if s == nil {
		return
	}
	owner, ok := s.nodes[id]
	if !ok {
		return
	}
	delete(s.nodes, id)
	dropAddr(l.nodeAddrs, id, key)
	if !l.ownerKeepsLocked(owner, key) {
		dropAddr(l.ownerAddrs, owner, key)
	}
	if len(s.nodes) == 0 {
		delete(l.nodeRecent, key)
	}
}

// forgetNodeAddrLocked drops address key from NodeRecent, for every node.
func (l *Listener) forgetNodeAddrLocked(key string) {
	if s := l.nodeRecent[key]; s != nil {
		for id := range s.nodes {
			l.unlistLocked(key, id)
		}
		delete(l.nodeRecent, key)
	}
}

// NodeAddr is an address that held a node pool connection (NodeRecent),
// as NodeAddrs lists them and RestoreNodeAddrs takes them back: one for
// each node that keeps the address.
type NodeAddr struct {
	Addr  string    `json:"addr"` // ClientKey
	Node  string    `json:"node,omitempty"`
	Owner string    `json:"owner,omitempty"`
	Seen  time.Time `json:"seen"`
}

// NodeAddrs lists the addresses that may take NodeReserve slots now: those
// with a node pool connection (seen now) and those that held one within
// NodeRecent, as far as their nodes' and owners' caps keep them. A server
// saves them and hands them to its next listener (RestoreNodeAddrs), so
// that the reserve is not empty after a restart, which is when every node
// reconnects.
func (l *Listener) NodeAddrs() []NodeAddr {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []NodeAddr
	for k, s := range l.nodeRecent {
		seen := s.at
		if l.by[poolNode][k] > 0 {
			seen = now
		}
		if now.Sub(seen) < l.lim.NodeRecent {
			for id, owner := range s.nodes {
				out = append(out, NodeAddr{Addr: k, Node: id, Owner: owner, Seen: seen})
			}
		}
	}
	return out
}

// RestoreNodeAddrs remembers addrs (an earlier listener's NodeAddrs) as
// addresses that held node pool connections, each as of its Seen time,
// oldest first; those older than NodeRecent or in the future are left
// out, and the per-node and per-owner caps apply as they did when they
// were first seen. (An address saved with no owner, by a version that
// did not save owners, is under its node's cap only until it is seen
// again.)
func (l *Listener) RestoreNodeAddrs(addrs []NodeAddr) {
	if l.lim.NodeReserve <= 0 || l.lim.NodeRecent <= 0 {
		return
	}
	now := l.now()
	addrs = slices.Clone(addrs)
	slices.SortStableFunc(addrs, func(a, b NodeAddr) int { return a.Seen.Compare(b.Seen) })
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, a := range addrs {
		if a.Addr == "" || a.Seen.After(now) || now.Sub(a.Seen) >= l.lim.NodeRecent {
			continue
		}
		if s := l.nodeRecent[a.Addr]; s != nil && !s.at.Before(a.Seen) {
			if _, listed := s.nodes[a.Node]; listed {
				continue
			}
		}
		l.rememberNodeLocked(a.Addr, a.Node, a.Owner, a.Seen)
	}
}

// nodeAddrLocked reports whether a new connection from address key
// (ClientKey) may take a NodeReserve slot: it is one of the addresses a
// node and its owner keep (rememberNodeLocked), with a connection in the
// node pool now or one that left it within NodeRecent. An address pushed
// out by its nodes' later ones takes none even while a node is connected
// from it: the caps count connected addresses too.
func (l *Listener) nodeAddrLocked(key string, now time.Time) bool {
	if l.lim.NodeReserve <= 0 {
		return false
	}
	s := l.nodeRecent[key]
	return s != nil && (l.by[poolNode][key] > 0 || now.Sub(s.at) < l.lim.NodeRecent)
}

// nodeFitsLocked reports whether node id, of owner, may have one more
// connection in the node pool: under NodePerNode for the node, and under
// NodePerOwner for all of the owner's nodes together.
func (l *Listener) nodeFitsLocked(id, owner string) bool {
	if id != "" && l.lim.NodePerNode > 0 && l.byNode[id] >= l.lim.NodePerNode {
		return false
	}
	return owner == "" || l.lim.NodePerOwner <= 0 || l.byOwner[owner] < l.lim.NodePerOwner
}

// ConnState is an http.Server ConnState hook. At a connection's first
// request it moves it out of the pending pool: to the node pool if its TLS
// handshake ended with a client certificate that Limits.Node accepts and
// there is room (in the pool, and for that node), otherwise to the
// anonymous pool (making room there, or closing it if there is none).
// After that it tracks whether the connection is idle.
//
// A connection that leaves the pending pool by its first request takes
// back part of what it added to its network's history, by how much less
// than handshakeTime it waited pending (refundHistoryLocked), wherever it
// goes from there: to the node pool, to the anonymous pool, or (no room
// there) closed. One closed while pending takes back nothing.
//
// With a nil Limits.Node, a client certificate counts only because the
// server's TLS configuration refuses a handshake whose certificate does
// not verify (with VerifyPeerCertificate, or ClientAuth
// VerifyClientCertIfGiven).
func (l *Listener) ConnState(nc net.Conn, st http.ConnState) {
	c := unwrap(nc)
	if c == nil {
		return
	}
	if st == http.StateIdle && c.writeDeadline.Swap(false) {
		c.Conn.SetWriteDeadline(time.Time{}) // CutStalls': the response is out
	}
	var cert bool
	var nodeID, owner string
	var state func() tls.ConnectionState
	if st == http.StateActive || st == http.StateIdle {
		l.mu.Lock()
		pending := c.pool == poolPending && !c.removed
		l.mu.Unlock()
		if t, ok := nc.(interface{ ConnectionState() tls.ConnectionState }); ok && pending {
			if cs := t.ConnectionState(); len(cs.PeerCertificates) > 0 {
				cert = true
				if l.lim.Node != nil {
					nodeID, owner, cert = l.lim.Node(cs)
					state = t.ConnectionState
				}
			}
		}
	}
	now := l.now()
	var victims []*limitedConn
	refuse := false
	l.mu.Lock()
	if !c.removed {
		switch st {
		case http.StateActive, http.StateHijacked:
			c.active = true
		case http.StateIdle:
			l.seq++
			c.active, c.idleSince, c.idleSeq = false, now, l.seq
		}
		if c.pool == poolPending && (st == http.StateActive || st == http.StateIdle) {
			l.removeLocked(c)
			c.removed = false
			// Out of the pending pool, by its first request: whatever
			// comes next (a node slot, an anonymous one, or none), the
			// slot it held is given back now.
			l.refundHistoryLocked(c, now.Sub(c.accepted), now)
			if cert && l.fitsLocked(c, poolNode) && l.nodeFitsLocked(nodeID, owner) {
				c.nodeID, c.nodeOwner, c.tlsState = nodeID, owner, state
				l.addLocked(c, poolNode)
				if l.lim.NodeReserve > 0 {
					l.rememberNodeLocked(c.keys[0], nodeID, owner, now)
				}
			} else {
				if cert {
					l.overflow.Add(1)
				}
				var ok bool
				if victims, ok = l.admitLocked(c, poolAnon, now); !ok {
					c.removed, refuse = true, true
				}
			}
		}
	}
	l.mu.Unlock()
	closeAll(victims)
	if refuse {
		l.refused.Add(1)
		c.shut()
	}
}

// NodeCert reports whether a connection in TLS state cs shows a client
// certificate that the node pool takes (Limits.Node), whether or not there
// is room there for it. A server can go by it before the connection's
// first request, which is when ConnState places it.
func (l *Listener) NodeCert(cs tls.ConnectionState) bool {
	if len(cs.PeerCertificates) == 0 {
		return false
	}
	if l.lim.Node == nil {
		return true
	}
	_, _, ok := l.lim.Node(cs)
	return ok
}

// unwrap finds the limitedConn under a connection the server was handed
// (a *tls.Conn around it, typically).
func unwrap(nc net.Conn) *limitedConn {
	for range 4 {
		switch c := nc.(type) {
		case *limitedConn:
			return c
		case interface{ NetConn() net.Conn }:
			nc = c.NetConn()
		default:
			return nil
		}
	}
	return nil
}

// tick is how often expiry runs: a quarter of the shortest duration set,
// between 5 ms and a second; 0 if none is set.
func (l *Listener) tick() time.Duration {
	var d time.Duration
	for _, x := range []time.Duration{l.lim.Idle, l.lim.MaxAge, l.lim.HardAge, l.lim.NodeRecheck} {
		if x > 0 && (d == 0 || x < d) {
			d = x
		}
	}
	if d == 0 {
		return 0
	}
	return min(max(d/4, 5*time.Millisecond), time.Second)
}

func (l *Listener) expireLoop(tick time.Duration) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-t.C:
		}
		l.expire(l.now())
	}
}

// expire closes the pending and anonymous connections that are past
// Idle, MaxAge or HardAge, and has the node pool's connections judged
// again when that is due (NodeRecheck).
func (l *Listener) expire(now time.Time) {
	lim := l.lim
	var victims []*limitedConn
	l.mu.Lock()
	recheck := lim.NodeRecheck > 0 && now.Sub(l.rechecked) >= lim.NodeRecheck
	if recheck {
		l.rechecked = now
	}
	for c := range l.conns[poolPending] {
		if lim.Idle > 0 && now.Sub(c.accepted) >= lim.Idle {
			victims = append(victims, c)
		}
	}
	for c := range l.conns[poolAnon] {
		age := now.Sub(c.accepted)
		switch {
		case lim.HardAge > 0 && age >= lim.HardAge,
			!c.active && lim.Idle > 0 && now.Sub(c.idleSince) >= lim.Idle,
			!c.active && lim.MaxAge > 0 && age >= lim.MaxAge:
			victims = append(victims, c)
		}
	}
	for _, c := range victims {
		l.removeLocked(c)
	}
	l.mu.Unlock()
	l.expired.Add(uint64(len(victims)))
	closeAll(victims)
	if recheck {
		l.RecheckNodes()
	}
}

// RecheckNodes has Limits.Node judge every node pool connection again, as
// NodeRecheck does in its time. A connection is given its place in the
// node pool at its first request, for the node its certificate named
// then. When that node is deleted, or the certificate is retired or runs
// out, each request on the connection is refused by whoever serves it,
// and the place is given back too, however long the client keeps the
// connection open: the connection leaves the node pool and is served as
// an anonymous connection from here on (its age counted from now), under
// the limits and expiry of one, or closed if there is no room for it
// there. It is not closed outright: the request that replaces a retired
// certificate may be in progress on it. A node whose owner has changed is
// counted under the new one.
func (l *Listener) RecheckNodes() {
	if l.lim.Node == nil {
		return
	}
	type judged struct {
		c     *limitedConn
		state func() tls.ConnectionState
	}
	var all []judged
	l.mu.Lock()
	for c := range l.conns[poolNode] {
		if c.tlsState != nil {
			all = append(all, judged{c, c.tlsState})
		}
	}
	l.mu.Unlock()
	for _, j := range all {
		// Outside the lock: Node reads the caller's records.
		id, owner, ok := l.lim.Node(j.state())
		now := l.now()
		var victims []*limitedConn
		closed := false
		l.mu.Lock()
		switch c := j.c; {
		case c.removed || c.pool != poolNode:
		case ok && id == c.nodeID:
			if owner != c.nodeOwner {
				c.demoted = true
				l.removeLocked(c)
				c.removed, c.demoted, c.nodeOwner = false, false, owner
				l.addLocked(c, poolNode)
				if l.lim.NodeReserve > 0 {
					l.rememberNodeLocked(c.keys[0], c.nodeID, owner, now)
				}
			}
		default:
			// Not remembered as a node address by leaving this way: the
			// address keeps what it had when the connection was taken in.
			c.demoted = true
			l.removeLocked(c)
			c.removed, c.nodeID, c.nodeOwner, c.tlsState, c.accepted = false, "", "", nil, now
			if victims, ok = l.admitLocked(c, poolAnon, now); !ok {
				c.removed, closed = true, true
			}
		}
		l.mu.Unlock()
		closeAll(victims)
		if closed {
			l.refused.Add(1)
			j.c.shut()
		}
	}
}

func closeAll(cs []*limitedConn) {
	for _, c := range cs {
		c.shut()
	}
}

// limitedConn gives its slot back when it is closed.
type limitedConn struct {
	net.Conn
	l    *Listener
	keys []string // ClientPrefixes, narrowest first
	wide string   // WideKey: the allocation

	// closed is closed with the connection, by whoever closes it here.
	closed chan struct{}
	once   sync.Once
	// heard: the client has sent something (its TLS ClientHello).
	heard atomic.Bool
	// writeDeadline: CutStalls left a write deadline on the connection
	// for the end of an HTTP/1 response, to be cleared when it is idle.
	writeDeadline atomic.Bool

	// paced: what the client sends is read no faster than ReadEvery allows;
	// owed: the bytes read since then that its address had no room for yet
	// (only Read uses it).
	paced atomic.Bool
	owed  int

	// Guarded by l.mu.
	nodeID, nodeOwner string // in the node pool: the node and its owner, if Limits.Node named them
	// tlsState is the connection's TLS state, for Limits.Node to judge a
	// node pool connection again (RecheckNodes); demoted: it has left the
	// node pool that way.
	tlsState            func() tls.ConnectionState
	demoted             bool
	nodeAddr            bool // from a node address: may take a NodeReserve slot
	pool                pool
	removed             bool
	active              bool
	accepted, idleSince time.Time
	acceptSeq, idleSeq  uint64 // order of the accept and of the last idle moment
}

func (c *limitedConn) hasKey(k string) bool {
	for _, x := range c.keys {
		if x == k {
			return true
		}
	}
	return false
}

func (c *limitedConn) Read(p []byte) (int, error) {
	paced := c.paced.Load()
	if paced {
		// unit is what one token of the address stands for.
		unit := 1 << 10
		if c.l.anons.Load() <= int64(c.l.lim.ReadCalm) {
			unit = 4 << 10
		}
		for c.owed >= unit {
			if ok, _ := c.l.reads.Allow(c.RemoteAddr().String(), c.l.now()); !ok {
				time.Sleep(c.l.lim.ReadWait)
				break
			}
			c.owed -= unit
		}
		p = p[:min(len(p), 2*unit)]
	}
	n, err := c.Conn.Read(p)
	if n > 0 && !c.heard.Load() {
		c.heard.Store(true)
	}
	if paced {
		c.owed += n
	}
	return n, err
}

func (c *limitedConn) Close() error {
	c.l.mu.Lock()
	c.l.removeLocked(c)
	c.l.mu.Unlock()
	return c.shut()
}

func (c *limitedConn) shut() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// CloseWrite passes on what net/http asks of a TCP connection before it
// closes one it has answered (so the client reads the answer, not a reset).
func (c *limitedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
