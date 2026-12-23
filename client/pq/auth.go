// SPDX-License-Identifier: BSD-2-Clause

package pq

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/team-mirae/subspace/client/meshtime"
	"github.com/team-mirae/subspace/core/ahead"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Authenticated Init framing: TypeInitAuth | timestamp (8, unix ns) |
// MAC (16) | a v2 Init. MAC = HMAC-SHA256(K, sender WG key | timestamp |
// Init)[:16], K = HKDF(X25519(our WG key, peer WG key), both keys sorted).
const (
	TypeInitAuth  = 7
	initAuthExtra = 1 + 8 + 16
	maxInitSkew   = 2 * time.Minute
	// firstContactSkew is how far apart the clocks may be at the first
	// Init this node takes from a peer since it started (or since the peer
	// was added). After that the peer's Inits need only be newer than the
	// last one taken, whatever our clock says: two clocks drifting or set
	// apart don't end the PSKs of a pair that already agree (R10-PQ-a). A
	// replay gets no PSK either way; the window only bounds which recorded
	// Inits a restarted node answers.
	firstContactSkew = time.Hour
)

// Finding who sent an Init means trying one HMAC over the whole 3.5 kB
// message per peer. An Init from an address a peer is expected at is tried
// against that peer first, which costs one or two; the scan over every
// peer, for an Init from anywhere else, has a budget (findings #45).
const (
	// trialsPerSource and trialBurst: scans per second for one source (an
	// IPv4 address, an IPv6 /64, or a peer's relay address).
	trialsPerSource = 4
	trialBurst      = 8
	// trialsTotal and trialTotalBurst: scans per second in all. Sources can
	// be forged, so this is what bounds the CPU: at 500 peers a scan is
	// about 0.6 ms.
	trialsTotal     = 32
	trialTotalBurst = 64
	maxTrialSources = 1024
	// maxKnownPerSource is how many peers are remembered per address (peers
	// behind one NAT); the rest are found by the scan.
	maxKnownPerSource = 8
	// skewLogEvery: how often a peer's wrong clock is reported.
	skewLogEvery = time.Hour
)

// authKey is what one peer's messages are recognized by: its Init MAC key,
// and the keys of its sealed frames.
type authKey struct {
	wg     wireguard.PublicKey
	key    []byte
	frames *frameKeys
}

// bucket is a token bucket.
type bucket struct {
	tokens float64
	last   time.Time
}

// take takes one token from a bucket refilled at rate per second up to
// burst, and reports whether there was one.
func (b *bucket) take(now time.Time, rate, burst float64) bool {
	if b.last.IsZero() {
		b.tokens = burst
	} else if d := now.Sub(b.last); d > 0 {
		b.tokens = min(burst, b.tokens+d.Seconds()*rate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// full reports whether the bucket would be full at now: nothing was taken
// from it for a while, so forgetting it changes nothing.
func (b *bucket) full(now time.Time, rate, burst float64) bool {
	return b.tokens+now.Sub(b.last).Seconds()*rate >= burst
}

// trialBudget bounds the scans over every peer's key.
type trialBudget struct {
	mu      sync.Mutex
	total   bucket
	sources map[netip.Addr]*bucket
	swept   time.Time
}

func (t *trialBudget) allow(src netip.Addr, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sources == nil {
		t.sources = map[netip.Addr]*bucket{}
	}
	b := t.sources[src]
	if b == nil {
		if len(t.sources) >= maxTrialSources {
			// Forget the sources that have been quiet; under a flood from
			// forged addresses there are none, and new ones wait.
			if now.Sub(t.swept) < time.Second {
				return false
			}
			t.swept = now
			for a, x := range t.sources {
				if x.full(now, trialsPerSource, trialBurst) {
					delete(t.sources, a)
				}
			}
			if len(t.sources) >= maxTrialSources {
				return false
			}
		}
		b = &bucket{}
		t.sources[src] = b
	}
	// The source's own budget first: one host must not use up everyone's.
	return b.take(now, trialsPerSource, trialBurst) && t.total.take(now, trialsTotal, trialTotalBurst)
}

// SetIdentity gives the manager this node's WireGuard private key, used
// to authenticate Inits (findings #25). Call before SetPeers.
func (m *Manager) SetIdentity(priv wireguard.PrivateKey) error {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.wgPriv = k
	for wg, st := range m.peers {
		st.authKey, st.frames = m.pairKeys(wg)
	}
	m.reindex()
	m.schedule()
	m.mu.Unlock()
	return nil
}

// initKey is a peer's Init MAC key (m.mu held or during setup).
func (m *Manager) initKey(peer wireguard.PublicKey) []byte {
	k, _ := m.pairKeys(peer)
	return k
}

// reindex rebuilds what openInit and openFrame read without the lock: every
// peer's keys, and the peers expected at each source address (their endpoints from
// the map, where each last answered directly, and its relay address); and
// what reassembly reads: the addresses and ports peers are known at (those,
// and where a message of each came from since its last exchange). m.mu is
// held. All are made anew, never changed in place.
func (m *Manager) reindex() {
	auth := make([]authKey, 0, len(m.peers))
	known := map[netip.Addr][]authKey{}
	exact := map[netip.AddrPort]struct{}{}
	for wg, st := range m.peers {
		if st.authKey == nil {
			continue
		}
		k := authKey{wg, st.authKey, st.frames}
		auth = append(auth, k)
		note := func(a netip.AddrPort) {
			if !a.IsValid() {
				return
			}
			exact[netip.AddrPortFrom(a.Addr().Unmap(), a.Port())] = struct{}{}
			// An endpoint is listed as it is and as a source would count:
			// a relay's virtual address is matched whole, any other IPv6
			// address by its /64.
			for _, src := range [...]netip.Addr{a.Addr().Unmap(), sourceOf(a, false)} {
				if l := known[src]; len(l) < maxKnownPerSource && (len(l) == 0 || l[len(l)-1].wg != wg) {
					known[src] = append(l, k)
				}
			}
		}
		for _, e := range st.Endpoints {
			note(e)
		}
		note(st.WGPath)
		note(st.lastDirect)
		note(st.viaRelay)
		if st.heard.IsValid() {
			exact[st.heard] = struct{}{}
		}
	}
	m.auth, m.known = auth, known
	m.knownSrc.Store(&known)
	m.allPeers.Store(&auth)
	m.exactSrc.Store(&exact)
}

// sourceKnown reports whether from is an address and port a peer is known
// at: one of the map's, where a peer last answered directly or was last
// heard from, or a relay's virtual address for a peer (relayed). Fragment
// reassembly counts each such source for itself and keeps room for them
// (fragTable.known). It takes no lock.
func (m *Manager) sourceKnown(from netip.AddrPort, relayed bool) bool {
	if relayed {
		return true
	}
	k := m.exactSrc.Load()
	if k == nil {
		return false
	}
	_, ok := (*k)[netip.AddrPortFrom(from.Addr().Unmap(), from.Port())]
	return ok
}

// sourceNear reports whether a peer is known at from's address (an IPv6
// /64), whatever the port: a peer behind a NAT that gave the exchange a
// port of its own, before its first message is through, or someone else
// behind that address (fragTable.near). It takes no lock.
func (m *Manager) sourceNear(from netip.AddrPort) bool {
	k := m.knownSrc.Load()
	if k == nil {
		return false
	}
	return len((*k)[from.Addr().Unmap()]) > 0 || len((*k)[sourceOf(from, false)]) > 0
}

func initMAC(key []byte, sender wireguard.PublicKey, ts []byte, init []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(sender[:])
	h.Write(ts)
	h.Write(init)
	return h.Sum(nil)[:16]
}

// SetDate sets the clock Inits are dated by, and the peers' held against
// (client/meshtime). Without it that is the one ages are counted on, the
// system's.
func (m *Manager) SetDate(f func() time.Time) { m.date.Store(&f) }

// Date is that clock's time as far as an Init can carry it.
func (m *Manager) Date() time.Time { return time.Unix(0, m.today()) }

// today is Date in nanoseconds since 1970: from 0 to math.MaxInt64, whatever
// the clock shows.
func (m *Manager) today() int64 {
	if f := m.date.Load(); f != nil {
		return int64(meshtime.Nanos((*f)()))
	}
	return int64(meshtime.Nanos(m.now()))
}

// sentWindow: how far the clock must have been set back for the next Init to
// carry its time rather than the one after the last Init's. A little more
// than maxInitSkew, or a peer whose clock is ahead of this one's by a second
// would still hold the last Init against it (openInit).
//
// takenWindow: how far ahead of our clock the last Init taken from a peer
// must be to be forgotten. More than maxInitSkew, or a correction by a
// second would have the Inits of a peer that is almost that far ahead taken
// again; and less than sentWindow, by what the two clocks may differ, or a
// peer's times could go back while we still hold the last one against them.
const (
	sentWindow  = maxInitSkew + 10*time.Second
	takenWindow = maxInitSkew + 5*time.Second
)

// initTime is the time for an Init: later than that of every Init before,
// for the peers take it for a replay if it isn't, though the clock was set
// back a little.
func (m *Manager) initTime() uint64 {
	now := uint64(m.today())
	for {
		last := m.sentTime.Load()
		if t := meshtime.Next(now, last, uint64(sentWindow)); m.sentTime.CompareAndSwap(last, t) {
			return t
		}
	}
}

// sealInit wraps a v2 Init for peer.
func (m *Manager) sealInit(key []byte, init []byte) []byte {
	ts := binary.BigEndian.AppendUint64(nil, m.initTime())
	out := make([]byte, 0, initAuthExtra+len(init))
	out = append(out, TypeInitAuth)
	out = append(out, ts...)
	out = append(out, initMAC(key, m.static.WG, ts, init)...)
	return append(out, init...)
}

// opened is what openInit found.
type opened struct {
	peer  wireguard.PublicKey
	inner []byte // the v2 Init, if it is to be answered
	// dup: another copy of the Init last accepted from the peer (the
	// initiator sends one per candidate path: relay and direct addresses).
	// The caller answers that copy on its own path with the response it
	// already made, so the exchange completes over whichever path works
	// both ways.
	dup bool
	// ts and mac are the Init's; was is the peer's state from before it was
	// taken, put back by unopen if the Init is not answered after all.
	ts  int64
	mac []byte
	was initState
}

// initState is what taking a fresh Init changes in a peer's state.
type initState struct {
	ts, newest      int64
	at              time.Time
	apart           bool
	mac, resp       []byte
	dupFrom, respTo []netip.AddrPort
}

// unopen undoes openInit for a fresh Init that was not answered after all
// (its peer's lane of the worker queue was full): if nothing came of it
// since, the peer's state is put back. Left as it was, the Init counted as
// taken, and other copies of it as copies of an Init being answered, which
// were never answered (round-6 #186).
func (m *Manager) unopen(o opened) {
	if o.dup {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.peers[o.peer]
	if p == nil || p.lastTS != o.ts || !hmac.Equal(p.lastMAC, o.mac) || p.lastResp != nil {
		return
	}
	w := o.was
	p.lastTS, p.lastInit, p.lastApart, p.lastMAC = w.ts, w.at, w.apart, w.mac
	if p.newest == o.ts {
		p.newest = w.newest
	}
	p.ahead.Remove(o.ts)
	p.lastResp, p.dupFrom, p.respTo = w.resp, w.dupFrom, w.respTo
}

// openInit finds which peer sent an authenticated Init (a MAC per peer
// tried, before any KEM work), checks its timestamp against our clock
// and against replays, and returns the inner v2 Init. by is who sealed the
// frames it came in (nil: it came in the clear): then it is that peer's or
// nobody's, and there is nothing to search.
func (m *Manager) openInit(msg []byte, from netip.AddrPort, relayed bool, by *frameKeys) (opened, bool) {
	// (The size is part of the form: junk that is to cost a search has to be
	// as long as an Init.)
	if len(msg) != initAuthExtra+keyx.InitSize || msg[0] != TypeInitAuth {
		return opened{}, false
	}
	ts, mac, inner := msg[1:9], msg[9:25], msg[25:]
	src := sourceOf(from, relayed)
	m.mu.Lock()
	known, all := m.known[src], m.auth
	if by != nil {
		known = slices.DeleteFunc(slices.Clone(known), func(k authKey) bool { return k.wg != by.peer })
		all = nil
		if st := m.peers[by.peer]; st != nil && st.authKey != nil {
			all = []authKey{{by.peer, st.authKey, st.frames}}
		}
	}
	m.mu.Unlock()

	// The MACs are computed without the manager's lock: under a flood of
	// junk the timer and the other handlers must not wait for them.
	var who wireguard.PublicKey
	found := false
	for _, k := range known {
		if hmac.Equal(initMAC(k.key, k.wg, ts, inner), mac) {
			who, found = k.wg, true
			break
		}
	}
	atKnown := found // from an address the peer is known at
	if !found {
		if by == nil && !m.trials.allow(src, m.now()) {
			return opened{}, false
		}
		for _, k := range all {
			if hmac.Equal(initMAC(k.key, k.wg, ts, inner), mac) {
				who, found = k.wg, true
				break
			}
		}
	}
	if !found {
		return opened{}, false
	}

	t := int64(binary.BigEndian.Uint64(ts))
	if t < 0 {
		return opened{}, false // no time there is: it would be before 1970
	}
	now, date := m.now(), m.today()
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.peers[who]
	if p == nil {
		return opened{}, false // removed meanwhile
	}
	d := time.Duration(date - t) // (neither is negative: this can't overflow)
	skewed := d > maxInitSkew || d < -maxInitSkew
	later := t > p.newest && !p.ahead.Has(t)
	if skewed && later && atKnown && t > p.skewTS {
		// The message is the peer's own, newer than any taken, and the
		// clocks are more than two minutes apart, which until findings
		// #126 nothing said. One message doesn't blame the clocks: anyone
		// who recorded an Init can send it again later, and its age then
		// reads as skew (R10-PQ-c). Two in a row from where the peer is
		// known, each newer than the last, do; and not more than once an
		// hour.
		p.skewTS = t
		p.skewSeen++
		if p.skewSeen >= 2 && (p.skewLogged.IsZero() || m.since(now, p.skewLogged) >= skewLogEvery) {
			p.skewLogged = now
			off := d.Round(time.Second).String() + " behind this node's"
			if d < 0 {
				off = (-d).Round(time.Second).String() + " ahead of this node's"
			}
			m.log.Warn("the peer's clock and this node's are more than 2 minutes apart", "peer", who.String(), "peer_clock", off)
		}
	} else if !skewed && later {
		p.skewSeen = 0
	}
	// Another copy of the Init we took last, while the exchange it started
	// can still complete. After that it is a replay like any other: it used
	// to count as a copy for as long as the peer sent no newer Init, which
	// for a peer that never starts the exchange is for ever.
	if t == p.lastTS && hmac.Equal(mac, p.lastMAC) && m.since(now, p.lastInit) < confirmTTL {
		return opened{peer: who, dup: true}, true
	}
	// Which Inits are taken: once the peer has one taken in this run, any
	// newer one, so a skew that comes up while the pair agree doesn't stop
	// their renewals. The first needs the clocks within firstContactSkew.
	if p.lastTS == 0 && (d > firstContactSkew || d < -firstContactSkew) {
		return opened{}, false
	}
	// The newest one taken stops counting once it is more than takenWindow
	// ahead of our clock: the peer's clock was ahead and has been put right
	// (or ours back), and its Inits, rightly dated now, would otherwise be
	// replays until our clock caught up (R10-PQ-b). Then an Init dated
	// within maxInitSkew of now is taken as well. Those dated well ahead
	// never are the newest: they are counted apart (core/ahead) until they
	// are that much behind, and what the peer dates now is taken beside
	// them.
	if time.Duration(p.newest-date) > takenWindow && t <= p.newest && !skewed {
		p.ahead.Add(p.newest)
		p.newest = 0
	}
	p.newest = max(p.newest, p.ahead.Passed(date-int64(maxInitSkew)-1))
	if t <= p.newest || p.ahead.Has(t) || (skewed && t <= p.ahead.Last()) {
		return opened{}, false // replay
	}
	// One a second. But an Init dated now doesn't wait for one that was
	// not: after a start, Inits recorded in the hour before get through,
	// and sent again one a second they kept the peer's own from being
	// taken for as long as they lasted. (So two a second, at most: of
	// those dated now each still waits for the one before it.)
	wellAhead := d < -ahead.Well
	if m.since(now, p.lastInit) < minInitInterval && (skewed || wellAhead || !p.lastApart) {
		return opened{}, false
	}
	was := initState{ts: p.lastTS, newest: p.newest, at: p.lastInit, apart: p.lastApart, mac: p.lastMAC, resp: p.lastResp, dupFrom: p.dupFrom, respTo: p.respTo}
	p.lastTS, p.lastInit, p.lastApart, p.lastMAC = t, now, skewed || wellAhead, append([]byte(nil), mac...)
	if wellAhead {
		p.ahead.Add(t)
	} else {
		p.newest = t
	}
	p.lastResp, p.dupFrom, p.respTo = nil, nil, nil
	return opened{peer: who, inner: inner, ts: t, mac: p.lastMAC, was: was}, true
}
