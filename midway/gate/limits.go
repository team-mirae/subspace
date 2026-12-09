// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"container/list"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits are counted per route and per client, never across routes: what a
// client does on one route can't cost it another (finding #114).
//
// A client is an IPv4 address or an IPv6 /64 (one subscriber usually holds
// a whole /64). An IPv6 client is also counted as its /56 and its /48, each
// with a wider allowance: a /48 is 65,536 /64s, and without the wider
// counts whoever holds one has that many times every limit (finding #73).

// maxTracked bounds each client table (rate buckets, strikes, jail); the
// least recently used entry is evicted beyond it.
const maxTracked = 100000

// levelFactor is how much more than one client a wider IPv6 prefix may
// do: the /64 itself, then its /56 (a home or office delegation) and its
// /48 (a site).
var levelFactor = [3]float64{1, 4, 16}

func clientIP(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ap.Addr().Unmap().String()
}

// clientKeys returns what an address is counted as, narrowest first: the
// address itself for IPv4, the /64, /56 and /48 for IPv6. A 6to4 or
// NAT64 address counts as the IPv4 address it carries. The array's first
// n entries are set.
func clientKeys(ip string) (keys [3]string, n int) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return [3]string{ip}, 1
	}
	a = embeddedIPv4(a.Unmap().WithZone(""))
	if !a.Is6() {
		return [3]string{a.String()}, 1
	}
	for i, bits := range [3]int{64, 56, 48} {
		p, _ := a.Prefix(bits)
		keys[i] = p.String()
	}
	return keys, 3
}

// limitKeys are a request's client keys on one route.
func (rt *route) limitKeys(ip string) []string {
	keys, n := clientKeys(ip)
	out := make([]string, n)
	for i := range out {
		out[i] = rt.key() + "|" + keys[i]
	}
	return out
}

// key is what a route's limits are filed under: its id, which stays the
// same when its rules change.
func (rt *route) key() string {
	if rt.ID != "" {
		return rt.ID
	}
	return rt.Host
}

// lru is a bounded map that evicts the least recently used entry. Not safe
// for concurrent use.
type lru[V any] struct {
	max int
	ll  *list.List // front = most recent; values are *lruEntry[V]
	m   map[string]*list.Element
}

type lruEntry[V any] struct {
	key string
	val V
}

func newLRU[V any](max int) *lru[V] {
	return &lru[V]{max: max, ll: list.New(), m: map[string]*list.Element{}}
}

func (c *lru[V]) get(k string) (V, bool) {
	if e, ok := c.m[k]; ok {
		c.ll.MoveToFront(e)
		return e.Value.(*lruEntry[V]).val, true
	}
	var zero V
	return zero, false
}

func (c *lru[V]) put(k string, v V) {
	if e, ok := c.m[k]; ok {
		e.Value.(*lruEntry[V]).val = v
		c.ll.MoveToFront(e)
		return
	}
	c.m[k] = c.ll.PushFront(&lruEntry[V]{k, v})
	for c.ll.Len() > c.max {
		old := c.ll.Back()
		c.ll.Remove(old)
		delete(c.m, old.Value.(*lruEntry[V]).key)
	}
}

func (c *lru[V]) del(k string) {
	if e, ok := c.m[k]; ok {
		c.ll.Remove(e)
		delete(c.m, k)
	}
}

func (c *lru[V]) len() int { return c.ll.Len() }

type rateSpec struct {
	per   float64 // tokens per second
	burst float64
}

// parseRate reads "N/s", "N/m" or "N/h" (empty = 20/s). N is a positive,
// finite number; anything else is an error, never a default (finding #74:
// "5/min" used to mean 20/s, and "NaN/s" no limit at all).
func parseRate(s string) (rateSpec, error) {
	if s == "" {
		return rateSpec{per: 20, burst: 40}, nil
	}
	n, unit, ok := strings.Cut(s, "/")
	v, err := strconv.ParseFloat(n, 64)
	if !ok || err != nil || !(v > 0) || math.IsInf(v, 0) {
		return rateSpec{}, fmt.Errorf("bad rate %q (want N/s, N/m or N/h)", s)
	}
	d := map[string]float64{"s": 1, "m": 60, "h": 3600}[unit]
	if d == 0 {
		return rateSpec{}, fmt.Errorf("bad rate %q (want N/s, N/m or N/h)", s)
	}
	return rateSpec{per: v / d, burst: max(v, 1)}, nil
}

// inFlight is how many requests of one client a route serves at a time:
// twice its burst, and at least 16. A rate alone doesn't bound this: slow
// request bodies, slow readers and long-lived streams each hold an upstream
// connection for as long as they like (finding #73).
func (r rateSpec) inFlight() int {
	return int(min(max(2*r.burst, 16), 1<<20))
}

type jailSpec struct {
	strikes int
	window  time.Duration
}

// parseJail reads "N/duration" (N strikes within duration jail the client
// for that duration; empty = 30/10m). N and the duration must be positive;
// anything else is an error, never a default ("5/1d" used to mean 30/10m,
// and "5/0s" no jail at all).
func parseJail(s string) (jailSpec, error) {
	if s == "" {
		return jailSpec{30, 10 * time.Minute}, nil
	}
	n, d, ok := strings.Cut(s, "/")
	v, err1 := strconv.Atoi(n)
	dur, err2 := time.ParseDuration(d)
	if !ok || err1 != nil || err2 != nil || v <= 0 || dur <= 0 {
		return jailSpec{}, fmt.Errorf("bad jail %q (want N/duration, like 30/10m)", s)
	}
	return jailSpec{v, dur}, nil
}

type bucket struct {
	tokens float64
	last   time.Time
}

// strikes counts one key's violations over a sliding window in constant
// space: the count of the current window plus the part of the previous
// one that still overlaps the last window's worth of time.
type strikes struct {
	start     time.Time // start of the current window
	cur, prev float64
	rateAt    time.Time // the last strike that came from a rate refusal
}

func (s *strikes) add(now time.Time, window time.Duration) float64 {
	switch el := now.Sub(s.start); {
	case s.start.IsZero() || el < 0 || el >= 2*window:
		s.start, s.cur, s.prev = now, 0, 0
	case el >= window:
		s.start, s.prev, s.cur = s.start.Add(window), s.cur, 0
	}
	s.cur++
	return s.cur + s.prev*(1-float64(now.Sub(s.start))/float64(window))
}

// limits holds every route's client tables.
type limits struct {
	mu       sync.Mutex
	buckets  *lru[*bucket]
	strikes  *lru[*strikes]
	jailed   *lru[time.Time] // until when
	inflight map[string]int  // requests being served; an entry leaves at zero
}

func newLimits() *limits {
	return &limits{buckets: newLRU[*bucket](maxTracked), strikes: newLRU[*strikes](maxTracked),
		jailed: newLRU[time.Time](maxTracked), inflight: map[string]int{}}
}

type verdict int

const (
	admitted    verdict = iota
	refusedJail         // the client, or a prefix it is in, is jailed on this route
	refusedRate         // over the route's rate
	refusedBusy         // too many requests in flight
)

// admit decides whether a request is served. keys are the client's keys on
// the route, narrowest first (limitKeys). An admitted request holds one
// in-flight slot per key until release.
func (l *limits) admit(rt *route, keys []string, now time.Time) verdict {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		if u, ok := l.jailed.get(k); ok {
			if !now.After(u) {
				return refusedJail
			}
			l.jailed.del(k)
		}
	}
	var bs [len(levelFactor)]*bucket
	v := admitted
	for i, k := range keys {
		f := levelFactor[i]
		b, ok := l.buckets.get(k)
		if !ok {
			b = &bucket{tokens: rt.rate.burst * f, last: now}
			l.buckets.put(k, b)
		}
		b.tokens = min(rt.rate.burst*f, b.tokens+now.Sub(b.last).Seconds()*rt.rate.per*f)
		b.last = now
		if b.tokens < 1 {
			v = refusedRate
		}
		bs[i] = b
	}
	if v != admitted {
		return v
	}
	for i, k := range keys {
		if float64(l.inflight[k]) >= float64(rt.inflight)*levelFactor[i] {
			return refusedBusy
		}
	}
	// Tokens are taken only from a request that is served: a refusal at one
	// level costs the others nothing.
	for i, k := range keys {
		bs[i].tokens--
		l.inflight[k]++
	}
	return admitted
}

// release returns an admitted request's in-flight slots.
func (l *limits) release(keys []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		if l.inflight[k] <= 1 {
			delete(l.inflight, k)
		} else {
			l.inflight[k]--
		}
	}
}

// strike counts a violation against each of the client's keys and returns
// the keys it jailed. A strike from a rate refusal counts at most once per
// window: a burst of allowed requests that overruns the rate is one
// offence, not one per refused request, so a busy page can't jail its own
// user.
func (l *limits) strike(rt *route, keys []string, now time.Time, rate bool) (jailed []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, k := range keys {
		s, ok := l.strikes.get(k)
		if !ok {
			s = &strikes{}
			l.strikes.put(k, s)
		}
		if rate {
			if !s.rateAt.IsZero() && now.Sub(s.rateAt) >= 0 && now.Sub(s.rateAt) < rt.jail.window {
				continue
			}
			s.rateAt = now
		}
		if s.add(now, rt.jail.window) >= float64(rt.jail.strikes)*levelFactor[i] {
			l.jailed.put(k, now.Add(rt.jail.window))
			l.strikes.del(k)
			jailed = append(jailed, k)
		}
	}
	return jailed
}

// JailEntry is one jailed client: an address or IPv6 prefix that one route
// refuses until a time.
type JailEntry struct {
	Route  string // the route's id
	Client string
	Until  time.Time
}

// Jailed lists the jailed clients, by route and client.
func (g *Gate) Jailed() []JailEntry {
	l := g.limits
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []JailEntry
	for e := l.jailed.ll.Front(); e != nil; e = e.Next() {
		ent := e.Value.(*lruEntry[time.Time])
		route, client, _ := strings.Cut(ent.key, "|")
		out = append(out, JailEntry{Route: route, Client: client, Until: ent.val})
	}
	slices.SortFunc(out, func(a, b JailEntry) int {
		return strings.Compare(a.Route+"|"+a.Client, b.Route+"|"+b.Client)
	})
	return out
}
