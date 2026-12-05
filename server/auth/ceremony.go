// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"errors"
	"sync"
	"time"

	"github.com/team-mirae/subspace/server/ratelimit"
)

// A ceremony is a challenge the server issued and is waiting to see signed:
// a sign-in, a registration, an added key, an approval. They are kept in
// memory until taken or expired, so the table is what a flood of begin
// calls aims at (finding #42): filling it used to push out the oldest
// entry, and a real user needs seconds to touch a key, so enough begins a
// second pushed out every real ceremony before it could finish.
//
// The table is therefore bounded per owner, not only in total, and what it
// drops to make room is never young:
//
//   - ceremonies started without a session count against their client's
//     address (IPv4 address or IPv6 /64) and against the network around it
//     (/24 or /48), and against one total for all of them;
//   - ceremonies started with a session count against that user only, so a
//     flood from outside can't stop a signed-in user's step-up or approval;
//   - an owner at its cap loses its own oldest ceremony, and only if that
//     one is older than CeremonyGrace. If it isn't, the new ceremony is
//     refused (ErrBusy): someone who started seconds ago keeps theirs.
const (
	MaxPendingAnon     = 10000 // all ceremonies started without a session
	MaxPendingPerHost  = 16    // per client address
	MaxPendingPerNet   = 64    // per /24 or /48
	MaxPendingPerUser  = 8     // per signed-in user
	maxPendingNoClient = 1000  // callers that name no client (host tools, tests)

	// CeremonyGrace is how long a ceremony is safe from being dropped for
	// room: the time a person needs to touch their key and type its PIN,
	// with margin.
	CeremonyGrace = time.Minute
)

// ErrBusy means too many ceremonies are pending for the caller (or, under
// a flood, in all) and none is old enough to drop.
var ErrBusy = errors.New("too many sign-in attempts are in progress; wait a minute and try again")

// Client says who starts a ceremony, for the caps above.
type Client struct {
	// Host and Net are the address keys of a caller without a session:
	// the first and last of ratelimit.ClientPrefixes.
	Host, Net string
	// UserID is set instead for a signed-in caller.
	UserID string
}

// ClientAt is the Client for a request without a session from remoteAddr
// (an http.Request.RemoteAddr).
func ClientAt(remoteAddr string) Client {
	p := ratelimit.ClientPrefixes(remoteAddr)
	return Client{Host: p[0], Net: p[len(p)-1]}
}

// owners returns the caps a ceremony started by c counts against.
func (c Client) owners() []ownerCap {
	switch {
	case c.UserID != "":
		return []ownerCap{{"user " + c.UserID, MaxPendingPerUser}}
	case c.Host == "":
		return []ownerCap{{"anon", MaxPendingAnon}, {"no client", maxPendingNoClient}}
	}
	out := []ownerCap{{"anon", MaxPendingAnon}, {"host " + c.Host, MaxPendingPerHost}}
	if c.Net != "" && c.Net != c.Host {
		out = append(out, ownerCap{"net " + c.Net, MaxPendingPerNet})
	}
	return out
}

type ownerCap struct {
	key string
	max int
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
}

// ownerQueue is one owner's ceremonies: how many are pending, and their ids
// oldest first (with stale ids, as in ceremonies.order).
type ownerQueue struct {
	live int
	ids  []string
}

func (t *ceremonies) remove(id string) {
	c, ok := t.m[id]
	if !ok {
		return
	}
	delete(t.m, id)
	for _, o := range c.owners {
		if q := t.by[o]; q != nil {
			if q.live--; q.live <= 0 {
				delete(t.by, o)
			}
		}
	}
}

// oldest returns the id of the owner's oldest pending ceremony, dropping
// stale ids from the front of its queue.
func (t *ceremonies) oldest(q *ownerQueue) (string, *ceremony) {
	for len(q.ids) > 0 {
		if c, ok := t.m[q.ids[0]]; ok {
			return q.ids[0], c
		}
		q.ids = q.ids[1:]
	}
	return "", nil
}

// add stores c under a new id for its owners, or refuses with ErrBusy.
func (t *ceremonies) add(c *ceremony, owners []ownerCap, now time.Time) (string, error) {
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
	// dropped, so a refused begin costs nobody theirs.
	var drop []string
	for _, o := range owners {
		q := t.by[o.key]
		if q == nil || q.live < o.max {
			continue
		}
		id, old := t.oldest(q)
		if old == nil || now.Sub(old.created) < CeremonyGrace {
			return "", ErrBusy
		}
		drop = append(drop, id)
	}
	for _, id := range drop {
		t.remove(id)
	}
	id := randToken(16)
	c.created, c.expires = now, now.Add(ChallengeTTL)
	for _, o := range owners {
		c.owners = append(c.owners, o.key)
		q := t.by[o.key]
		if q == nil {
			q = &ownerQueue{}
			t.by[o.key] = q
		}
		q.live++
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
