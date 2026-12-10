// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"errors"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/ratelimit"
)

// A ceremony is a challenge the server issued and is waiting to see signed:
// a sign-in, a registration, an added key, an approval. They are kept in
// memory until taken or expired, so the table is what a flood of begin
// calls aims at (finding #42): filling it used to push out the oldest
// entry, and a real user needs seconds to touch a key, so enough begins a
// second pushed out every real ceremony before it could finish.
//
// The table is therefore bounded per owner, not only in total, and what it
// drops to make room is never young unless whoever holds it holds more
// than the newcomer:
//
//   - ceremonies started without a session count against their client's
//     address (IPv4 address or IPv6 /64), against the network around it
//     (/24 or /48), against its allocation (IPv4 /16 or IPv6 /32), and
//     against one total for all of them;
//   - ceremonies started with a session count against that user only, so a
//     flood from outside can't stop a signed-in user's step-up or approval;
//   - an address, a network or a user at its cap loses its own oldest
//     ceremony, and only if that one is older than CeremonyGrace. If it
//     isn't, the new ceremony is refused (ErrBusy): someone who started
//     seconds ago keeps theirs;
//   - an allocation at its cap, and the table when it is full, make room
//     as the table of enrollment requests does (master/coord): from the
//     network (the allocation, for the table) holding the most, then the
//     address there holding the most, its oldest ceremony first. At any
//     age for a newcomer whose own would hold fewer even with the new
//     ceremony counted; only once past CeremonyGrace for one whose own
//     would hold as many; and not at all for one whose own would hold
//     more.
//
// The allocation is counted because a network is not the widest thing one
// client may have: a routed IPv6 /32 has 65,536 /48s, and the caps per
// address and network bound none of them together. One allocation holds
// MaxPendingPerWide at most, and a full table takes as many allocations as
// it has room for ceremonies, each holding one, to keep a newcomer out.
const (
	MaxPendingAnon     = 10000                // all ceremonies started without a session
	MaxPendingPerHost  = 16                   // per client address
	MaxPendingPerNet   = 64                   // per /24 or /48
	MaxPendingPerWide  = 4 * MaxPendingPerNet // per /16 or /32
	MaxPendingPerUser  = 8                    // per signed-in user
	maxPendingNoClient = 1000                 // callers that name no client (host tools, tests)

	// CeremonyGrace is how long a ceremony is safe from being dropped for
	// room by anyone who holds as many as its own client does: the time a
	// person needs to touch their key and type its PIN, with margin.
	CeremonyGrace = time.Minute
)

// ErrBusy means too many ceremonies are pending for the caller (or, under
// a flood, in all) and none makes room.
var ErrBusy = errors.New("too many sign-in attempts are in progress; wait a minute and try again")

// Client says who starts a ceremony, for the caps above.
type Client struct {
	// Host and Net are the address keys of a caller without a session
	// (the first and last of ratelimit.ClientPrefixes), and Wide its
	// allocation (ratelimit.WideKey).
	Host, Net, Wide string
	// UserID is set instead for a signed-in caller.
	UserID string
}

// ClientAt is the Client for a request without a session from remoteAddr
// (an http.Request.RemoteAddr).
func ClientAt(remoteAddr string) Client {
	p := ratelimit.ClientPrefixes(remoteAddr)
	return Client{Host: p[0], Net: p[len(p)-1], Wide: ratelimit.WideKey(remoteAddr)}
}

// where is the address, network and allocation a ceremony counts under, as
// owner keys; all empty for a ceremony that counts under none (a signed-in
// user's, or one of a caller that names no client).
type where struct{ host, net, wide string }

// where returns c's keys. A client that names an address and no network
// or allocation is its own.
func (c Client) where() where {
	if c.UserID != "" || c.Host == "" {
		return where{}
	}
	net, wide := c.Net, c.Wide
	if net == "" {
		net = c.Host
	}
	if wide == "" {
		wide = net
	}
	return where{"host " + c.Host, "net " + net, "wide " + wide}
}

// owners returns the caps a ceremony started by c counts against,
// narrowest first: each owner's ceremonies are among those of the next.
func (c Client) owners() []ownerCap {
	switch {
	case c.UserID != "":
		return []ownerCap{{"user " + c.UserID, MaxPendingPerUser, ownOldest}}
	case c.Host == "":
		return []ownerCap{{"no client", maxPendingNoClient, ownOldest}, {anonOwner, MaxPendingAnon, inTable}}
	}
	at := c.where()
	return []ownerCap{{at.host, MaxPendingPerHost, ownOldest}, {at.net, MaxPendingPerNet, ownOldest},
		{at.wide, MaxPendingPerWide, inAllocation}, {anonOwner, MaxPendingAnon, inTable}}
}

// anonOwner owns every ceremony started without a session.
const anonOwner = "anon"

// room is how an owner at its cap makes room.
type room int

const (
	ownOldest    room = iota // its oldest ceremony, once past CeremonyGrace
	inAllocation             // roomIn, among the allocation's own
	inTable                  // roomInTable
)

type ownerCap struct {
	key  string
	max  int
	room room
}

type ceremony struct {
	purpose   string // "register", "login", "addkey", or "bound:" and a caller's purpose
	challenge []byte
	userID    string
	linkID    string // register
	binding   []byte // bound ceremonies: what the challenge commits to
	created   time.Time
	expires   time.Time
	owners    []string
	at        where
	// counterSeq is where the signature counters stood when the challenge
	// was issued (counterLog).
	counterSeq uint64
}

// ceremonies is the table of pending ceremonies.
type ceremonies struct {
	mu sync.Mutex
	m  map[string]*ceremony
	// order holds ids oldest first. Ids of ceremonies already taken or
	// dropped stay until they reach the front (or the list is compacted).
	order []string
	by    map[string]*ownerQueue
	// wides[n] are the allocations that hold n ceremonies: the fullest is
	// found without going through them all, which a begin into a full
	// table would otherwise cost.
	wides [MaxPendingPerWide + 1]map[string]struct{}
}

// ownerQueue is one owner's ceremonies: how many are pending, and their ids
// oldest first (with stale ids, as in ceremonies.order).
type ownerQueue struct {
	live int
	ids  []string
	wide bool // an allocation: listed in ceremonies.wides
}

// count is how many ceremonies owner key holds.
func (t *ceremonies) count(key string) int {
	if q := t.by[key]; q != nil {
		return q.live
	}
	return 0
}

// setLive sets how many ceremonies owner key (with queue q) holds.
func (t *ceremonies) setLive(key string, q *ownerQueue, n int) {
	if q.wide {
		if q.live > 0 {
			delete(t.wides[min(q.live, MaxPendingPerWide)], key)
		}
		if n > 0 {
			i := min(n, MaxPendingPerWide)
			if t.wides[i] == nil {
				t.wides[i] = map[string]struct{}{}
			}
			t.wides[i][key] = struct{}{}
		}
	}
	if q.live = n; n <= 0 {
		delete(t.by, key)
	}
}

func (t *ceremonies) remove(id string) {
	c, ok := t.m[id]
	if !ok {
		return
	}
	delete(t.m, id)
	for _, o := range c.owners {
		if q := t.by[o]; q != nil {
			t.setLive(o, q, q.live-1)
		}
	}
}

// oldest returns the id of the owner's oldest pending ceremony, dropping
// stale ids from the front of its queue.
func (t *ceremonies) oldest(q *ownerQueue) (string, *ceremony) {
	for q != nil && len(q.ids) > 0 {
		if c, ok := t.m[q.ids[0]]; ok {
			return q.ids[0], c
		}
		q.ids = q.ids[1:]
	}
	return "", nil
}

// yields reports whether pending ceremony v makes room for a newcomer at
// p: at the widest of allocation, network and address where the two
// differ, p's would hold fewer than v's even with the newcomer counted.
// Two that tie keep what they hold, so two crowds can't take turns
// pushing each other's ceremonies out, unless v is past CeremonyGrace
// (old): then p's may hold as many, and it may be v's own client.
func (t *ceremonies) yields(v *ceremony, p where, old bool) bool {
	fewer := func(np, nv int) bool { return np+1 < nv || old && np+1 == nv }
	switch {
	case p.wide != v.at.wide:
		return fewer(t.count(p.wide), t.count(v.at.wide))
	case p.net != v.at.net:
		return fewer(t.count(p.net), t.count(v.at.net))
	case p.host != v.at.host:
		return fewer(t.count(p.host), t.count(v.at.host))
	}
	return old
}

// before reports whether ceremony a makes room before b: the one whose
// allocation holds more, then network, then address; then the older.
func (t *ceremonies) before(a, b *ceremony) bool {
	for _, k := range [][2]string{{a.at.wide, b.at.wide}, {a.at.net, b.at.net}, {a.at.host, b.at.host}} {
		if na, nb := t.count(k[0]), t.count(k[1]); na != nb {
			return na > nb
		}
	}
	return a.created.Before(b.created)
}

// roomIn picks the ceremony of owner q that makes room for a newcomer at
// p: of those that give way to it (yields), the first to go (before).
func (t *ceremonies) roomIn(q *ownerQueue, p where, now time.Time) (string, bool) {
	if q == nil {
		return "", false
	}
	var best string
	for _, id := range q.ids {
		v, ok := t.m[id]
		if !ok || !t.yields(v, p, now.Sub(v.created) >= CeremonyGrace) {
			continue
		}
		if best == "" || t.before(v, t.m[best]) {
			best = id
		}
	}
	return best, best != ""
}

// roomInTable picks the ceremony that makes room in a full table for a
// newcomer at p, by the same rule over all allocations: one of an
// allocation that holds more than p's would, the fullest first; failing
// that, one past CeremonyGrace of an allocation that holds as many as p's
// would; failing that, one of p's own allocation.
func (t *ceremonies) roomInTable(p where, now time.Time) (string, bool) {
	own := t.count(p.wide)
	for n := MaxPendingPerWide; n > own+1; n-- {
		for key := range t.wides[n] {
			return t.roomIn(t.by[key], p, now)
		}
	}
	// As many: only a ceremony past the grace gives way, and if the
	// table's oldest is not, none is.
	if _, c := t.oldest(t.by[anonOwner]); c != nil && now.Sub(c.created) >= CeremonyGrace && own < MaxPendingPerWide {
		for key := range t.wides[own+1] {
			if id, ok := t.roomIn(t.by[key], p, now); ok {
				return id, true
			}
		}
	}
	return t.roomIn(t.by[p.wide], p, now)
}

// add stores c under a new id for client by, or refuses with ErrBusy.
func (t *ceremonies) add(c *ceremony, by Client, now time.Time) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m, t.by = map[string]*ceremony{}, map[string]*ownerQueue{}
	}
	// Expired ones first: every ceremony lives equally long, so they are
	// at the front.
	for len(t.order) > 0 {
		if x, ok := t.m[t.order[0]]; ok {
			if !now.After(x.expires) {
				break
			}
			t.remove(t.order[0])
		}
		t.order = t.order[1:]
	}
	// Room under every cap, or no ceremony: decided before anything is
	// dropped, so a refused begin costs nobody theirs. The narrowest
	// owner at its cap says who goes; its ceremonies are among those of
	// every wider owner, so the one that goes makes room under their
	// caps too.
	owners, at := by.owners(), by.where()
	for _, o := range owners {
		q := t.by[o.key]
		if q == nil || q.live < o.max {
			continue
		}
		var id string
		var ok bool
		switch o.room {
		case inAllocation:
			id, ok = t.roomIn(q, at, now)
		case inTable:
			id, ok = t.roomInTable(at, now)
		default:
			var old *ceremony
			id, old = t.oldest(q)
			ok = old != nil && now.Sub(old.created) >= CeremonyGrace
		}
		if !ok {
			return "", ErrBusy
		}
		t.remove(id)
		break
	}
	id := randToken(16)
	c.created, c.expires, c.at = now, now.Add(ChallengeTTL), at
	for _, o := range owners {
		c.owners = append(c.owners, o.key)
		q := t.by[o.key]
		if q == nil {
			q = &ownerQueue{wide: o.room == inAllocation}
			t.by[o.key] = q
		}
		t.setLive(o.key, q, q.live+1)
		if len(q.ids) > 2*q.live+16 { // mostly stale ids: keep the pending ones
			kept := q.ids[:0]
			for _, x := range q.ids {
				if _, ok := t.m[x]; ok {
					kept = append(kept, x)
				}
			}
			q.ids = kept
		}
		q.ids = append(q.ids, id)
	}
	t.m[id] = c
	if len(t.order) > 2*len(t.m)+16 {
		kept := t.order[:0]
		for _, x := range t.order {
			if _, ok := t.m[x]; ok {
				kept = append(kept, x)
			}
		}
		t.order = kept
	}
	t.order = append(t.order, id)
	return id, nil
}

// take removes and returns a pending ceremony: every challenge is single
// use, whether the attempt succeeds or not.
func (t *ceremonies) take(id, purpose string, now time.Time) (*ceremony, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.m[id]
	t.remove(id)
	if !ok || c.purpose != purpose || now.After(c.expires) {
		return nil, errors.New("the request expired; please try again")
	}
	return c, nil
}

// pending returns how many ceremonies are waiting (for tests).
func (t *ceremonies) pending() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}
