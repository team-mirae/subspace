// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"crypto/tls"
	"net"
	"net/http"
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
// network can't take every slot by spreading out.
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
	// Node pool: connections that showed a client certificate. Anonymous
	// connections can't take these slots. A certificate connection that
	// doesn't fit is served as an anonymous one.
	NodeTotal, NodePerClient int
	// NodePerNode bounds the node pool connections of one node (the id
	// Node returns), wherever they come from.
	NodePerNode int
	// Node judges the client certificate of a connection at its first
	// request: id is the node it authenticates as it stands now (not one
	// revoked, deleted or good for renewing only), and ok whether it goes
	// to the node pool at all. Nil takes every certificate, with no id.
	Node func(tls.ConnectionState) (id string, ok bool)
	// AcceptEvery and AcceptBurst rate-limit new connections per client
	// address (Tiered: an IPv4 /24 or an IPv6 /48 gets four times as
	// many): one closed on arrival over its rate takes no slot, and
	// displaces nobody's. A zero AcceptEvery is no limit.
	AcceptEvery time.Duration
	AcceptBurst int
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
// everyone else out. Only node connections are never displaced. The pending
// pool makes room from the network holding the most pending slots, and
// only for a newcomer whose network holds fewer (pendingYieldsLocked).
type Listener struct {
	net.Listener
	lim Limits
	now func() time.Time

	accept *Tiered // AcceptEvery; nil if none

	mu     sync.Mutex
	conns  [numPools]map[*limitedConn]struct{}
	by     [numPools]map[string]int // connections per prefix key (ClientPrefixes)
	byNode map[string]int           // node pool connections per node id
	seq    uint64                   // orders accepts and idle moments (ties in time)

	// NodeReserve: pending connections from node addresses, and when each
	// address (ClientKey) last left the node pool.
	reserved   int
	nodeRecent map[string]time.Time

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
	ll := &Listener{Listener: l, lim: lim, now: now, stop: make(chan struct{}), byNode: map[string]int{},
		nodeRecent: map[string]time.Time{}}
	if lim.AcceptEvery > 0 {
		burst := max(lim.AcceptBurst, 1)
		// New keys start full: after a restart every client is new, and
		// the nodes behind one address all reconnect at once.
		ll.accept = NewTiered(lim.AcceptEvery, burst, burst, acceptKeys)
	}
	for p := range numPools {
		ll.conns[p] = map[*limitedConn]struct{}{}
		ll.by[p] = map[string]int{}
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
		lc := &limitedConn{Conn: c, l: l, keys: ClientPrefixes(c.RemoteAddr().String()), accepted: now, idleSince: now}
		l.mu.Lock()
		l.seq++
		lc.acceptSeq, lc.idleSeq = l.seq, l.seq
		lc.nodeAddr = l.nodeAddrLocked(lc.keys[0], now)
		victims, ok := l.admitLocked(lc, poolPending, now)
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
			if v == nil || (p == poolPending && !l.pendingYieldsLocked(v, c, now)) {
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
			if best == nil || l.pendingBefore(c, best) {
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

// pendingBefore reports whether pending connection a is to be closed for
// room before b. Oldest-first alone let anyone push out every connection
// still in its handshake by opening enough new ones from elsewhere (round-6
// #179). So it is the prefix holding the most pending connections that
// gives way: the widest prefix first (a /24 or /48), then within it the
// narrower ones; within one client address, a connection that has sent
// nothing yet (not even a TLS ClientHello) before one that has; then the
// oldest.
func (l *Listener) pendingBefore(a, b *limitedConn) bool {
	by := l.by[poolPending]
	for i, j := len(a.keys)-1, len(b.keys)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if na, nb := by[a.keys[i]], by[b.keys[j]]; na != nb {
			return na > nb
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
// with c counted (as zeropoint's gate does for sites), so two networks
// can't take turns closing each other's. Ranking alone fell back to
// oldest-first once every connection sat alone in its own /24 or /48, and
// whoever opened enough of them closed every handshake (round-7 #187): a
// newcomer that ties is refused instead. Within one address c takes v's
// slot (a client's own connections make room for each other). A pending
// connection past a third of Idle gives way to anyone: a handshake takes
// far less, so it is one held open, not one in progress.
func (l *Listener) pendingYieldsLocked(v, c *limitedConn, now time.Time) bool {
	if l.lim.Idle > 0 && now.Sub(v.accepted) >= l.lim.Idle/3 {
		return true
	}
	by := l.by[poolPending]
	for i, j := len(c.keys)-1, len(v.keys)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if c.keys[i] != v.keys[j] {
			return by[c.keys[i]]+1 < by[v.keys[j]]
		}
	}
	return true
}

func (l *Listener) addLocked(c *limitedConn, p pool) {
	c.pool = p
	l.conns[p][c] = struct{}{}
	if p == poolPending && c.nodeAddr {
		l.reserved++
	}
	for _, k := range c.keys {
		l.by[p][k]++
	}
	if p == poolNode && c.nodeID != "" {
		l.byNode[c.nodeID]++
	}
}

// removeLocked takes c out of its pool, once.
func (l *Listener) removeLocked(c *limitedConn) {
	if c.removed {
		return
	}
	c.removed = true
	delete(l.conns[c.pool], c)
	for _, k := range c.keys {
		if l.by[c.pool][k]--; l.by[c.pool][k] <= 0 {
			delete(l.by[c.pool], k)
		}
	}
	if c.pool == poolNode && c.nodeID != "" {
		if l.byNode[c.nodeID]--; l.byNode[c.nodeID] <= 0 {
			delete(l.byNode, c.nodeID)
		}
	}
	if c.pool == poolPending && c.nodeAddr {
		l.reserved--
	}
	if c.pool == poolNode && l.lim.NodeReserve > 0 && l.lim.NodeRecent > 0 {
		l.rememberNodeLocked(c.keys[0], l.now())
	}
}

// nodeRecentKeys bounds the addresses NodeRecent remembers.
const nodeRecentKeys = 1 << 14

// rememberNodeLocked notes that address key (ClientKey) held a node pool
// connection at now.
func (l *Listener) rememberNodeLocked(key string, now time.Time) {
	if _, ok := l.nodeRecent[key]; !ok && len(l.nodeRecent) >= nodeRecentKeys {
		for k, t := range l.nodeRecent {
			if now.Sub(t) >= l.lim.NodeRecent {
				delete(l.nodeRecent, k)
			}
		}
		for k := range l.nodeRecent { // all recent: any one goes
			if len(l.nodeRecent) < nodeRecentKeys {
				break
			}
			delete(l.nodeRecent, k)
		}
	}
	l.nodeRecent[key] = now
}

// nodeAddrLocked reports whether a new connection from address key
// (ClientKey) may take a NodeReserve slot: one of the address's
// connections is in the node pool, or left it within NodeRecent.
func (l *Listener) nodeAddrLocked(key string, now time.Time) bool {
	if l.lim.NodeReserve <= 0 {
		return false
	}
	if l.by[poolNode][key] > 0 {
		return true
	}
	t, ok := l.nodeRecent[key]
	return ok && now.Sub(t) < l.lim.NodeRecent
}

// nodeFitsLocked reports whether node id may have one more connection in
// the node pool.
func (l *Listener) nodeFitsLocked(id string) bool {
	return id == "" || l.lim.NodePerNode <= 0 || l.byNode[id] < l.lim.NodePerNode
}

// ConnState is an http.Server ConnState hook. At a connection's first
// request it moves it out of the pending pool: to the node pool if its TLS
// handshake ended with a client certificate that Limits.Node accepts and
// there is room (in the pool, and for that node), otherwise to the
// anonymous pool (making room there, or closing it if there is none).
// After that it tracks whether the connection is idle.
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
	var cert bool
	var nodeID string
	if st == http.StateActive || st == http.StateIdle {
		l.mu.Lock()
		pending := c.pool == poolPending && !c.removed
		l.mu.Unlock()
		if t, ok := nc.(interface{ ConnectionState() tls.ConnectionState }); ok && pending {
			if cs := t.ConnectionState(); len(cs.PeerCertificates) > 0 {
				cert = true
				if l.lim.Node != nil {
					nodeID, cert = l.lim.Node(cs)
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
			if cert && l.fitsLocked(c, poolNode) && l.nodeFitsLocked(nodeID) {
				c.nodeID = nodeID
				l.addLocked(c, poolNode)
			} else {
				if cert {
					l.overflow.Add(1)
				}
				var ok bool
				victims, ok = l.admitLocked(c, poolAnon, now)
				if !ok {
					c.removed, refuse = true, true
				}
			}
		}
	}
	l.mu.Unlock()
	closeAll(victims)
	if refuse {
		l.refused.Add(1)
		c.Conn.Close()
	}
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
	for _, x := range []time.Duration{l.lim.Idle, l.lim.MaxAge, l.lim.HardAge} {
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
// Idle, MaxAge or HardAge.
func (l *Listener) expire(now time.Time) {
	lim := l.lim
	var victims []*limitedConn
	l.mu.Lock()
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
}

func closeAll(cs []*limitedConn) {
	for _, c := range cs {
		c.Conn.Close()
	}
}

// limitedConn gives its slot back when it is closed.
type limitedConn struct {
	net.Conn
	l    *Listener
	keys []string

	// heard: the client has sent something (its TLS ClientHello).
	heard atomic.Bool

	// Guarded by l.mu.
	nodeID              string // in the node pool: the node, if Limits.Node named it
	nodeAddr            bool   // from a node address: may take a NodeReserve slot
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
	n, err := c.Conn.Read(p)
	if n > 0 && !c.heard.Load() {
		c.heard.Store(true)
	}
	return n, err
}

func (c *limitedConn) Close() error {
	c.l.mu.Lock()
	c.l.removeLocked(c)
	c.l.mu.Unlock()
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
