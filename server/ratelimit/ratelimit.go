// SPDX-License-Identifier: BSD-2-Clause

// Package ratelimit bounds what one client can ask of the coordinator: an
// in-memory token bucket per key (a node id, a user id or a client
// address) with a bounded number of keys, the same per address prefix
// (Tiered), connection pools for a listener (NewListener) and a deadline
// for a request body (ReadBody).
package ratelimit

import (
	"container/list"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Limiter allows Burst events at once per key and refills at Every per
// token. At most MaxKeys keys are tracked; the least recently used is
// dropped first.
type Limiter struct {
	Every   time.Duration
	Burst   int
	MaxKeys int
	// Start is how many tokens a key's bucket holds when it is made, or
	// made again after the key was dropped to make room; 0 means Burst.
	// Keep it low wherever a client can make keys at will (addresses): a
	// full bucket per new key is a full burst per address, and one more
	// for every address that was pushed out and came back (finding #42).
	// Keys nobody can invent (node ids, user ids) can start full.
	Start int

	mu  sync.Mutex
	m   map[string]*list.Element
	lru list.List // front = most recently used
}

type bucket struct {
	key    string
	tokens float64
	at     time.Time
}

// New returns a limiter of burst events, one more every every, over at most
// maxKeys keys. New keys start with a full burst (see Limiter.Start).
func New(every time.Duration, burst, maxKeys int) *Limiter {
	return &Limiter{Every: every, Burst: burst, MaxKeys: maxKeys}
}

// Allow takes a token for key at now and reports whether one was there.
// When it returns false, wait is how long until the next token.
func (l *Limiter) Allow(key string, now time.Time) (ok bool, wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.take(l.bucket(key, now))
}

// bucket returns key's bucket, refilled up to now. Caller holds mu.
func (l *Limiter) bucket(key string, now time.Time) *bucket {
	if l.m == nil {
		l.m = map[string]*list.Element{}
	}
	if e, found := l.m[key]; found {
		b := e.Value.(*bucket)
		l.lru.MoveToFront(e)
		if el := now.Sub(b.at); el > 0 {
			b.tokens = min(float64(l.Burst), b.tokens+float64(el)/float64(l.Every))
			b.at = now
		}
		return b
	}
	for l.MaxKeys > 0 && len(l.m) >= l.MaxKeys {
		old := l.lru.Back()
		delete(l.m, old.Value.(*bucket).key)
		l.lru.Remove(old)
	}
	start := l.Burst
	if l.Start > 0 {
		start = min(l.Start, l.Burst)
	}
	b := &bucket{key: key, tokens: float64(start), at: now}
	l.m[key] = l.lru.PushFront(b)
	return b
}

// take takes a token from b if it has one. Caller holds mu.
func (l *Limiter) take(b *bucket) (bool, time.Duration) {
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, l.wait(b)
}

func (l *Limiter) wait(b *bucket) time.Duration {
	return time.Duration((1 - b.tokens) * float64(l.Every))
}

func parseClient(remoteAddr string) (netip.Addr, string) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, host
	}
	return embeddedIPv4(a.Unmap().WithZone("")), host
}

// nat64 is the well-known NAT64 prefix (RFC 6052).
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// embeddedIPv4 returns the IPv4 address a 6to4 (2002::/16, the address in
// bits 16-47) or NAT64 (64:ff9b::/96, the last 32 bits) address stands
// for, and any other address as it is. Each IPv4 address has a /48 of
// 6to4 space of its own: counted as IPv6, one IPv4 /24 was 256 networks
// (round-7 #187).
func embeddedIPv4(a netip.Addr) netip.Addr {
	if !a.Is6() {
		return a
	}
	b := a.As16()
	switch {
	case b[0] == 0x20 && b[1] == 0x02:
		return netip.AddrFrom4([4]byte(b[2:6]))
	case nat64.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16]))
	}
	return a
}

// ClientKey is the rate-limit key for an HTTP client address (an
// http.Request.RemoteAddr): the IPv4 address, or the /64 of an IPv6
// address, since one IPv6 client usually controls a whole /64.
func ClientKey(remoteAddr string) string { return ClientPrefixes(remoteAddr)[0] }

// WideKey is the widest network an HTTP client address is counted in
// where a table shared by everyone must not fill from a few allocations:
// an IPv4 /16 or an IPv6 /32 (a 6to4 or NAT64 address as the IPv4
// address it carries). An address that doesn't parse is its own key.
func WideKey(remoteAddr string) string {
	a, host := parseClient(remoteAddr)
	switch {
	case !a.IsValid():
		return host
	case a.Is4():
		p, _ := a.Prefix(16)
		return p.String()
	}
	p, _ := a.Prefix(32)
	return p.String()
}

// ClientPrefixes are the keys an HTTP client address is limited under,
// narrowest first: an IPv4 address and its /24; the /64, /56 and /48 of
// an IPv6 address. One client often holds more than a /64 (a /56 at home,
// a /48 for a site or a tunnel), and a /48 holds 65,536 /64s, more than
// any limiter tracks: limiting the /64 alone limits nobody who rotates
// through them (finding #42). A 6to4 or NAT64 address counts as the IPv4
// address it carries. The first key is ClientKey. An address that
// doesn't parse is its own single key.
func ClientPrefixes(remoteAddr string) []string {
	a, host := parseClient(remoteAddr)
	switch {
	case !a.IsValid():
		return []string{host}
	case a.Is4():
		p, _ := a.Prefix(24)
		return []string{a.String(), p.String()}
	}
	out := make([]string, 0, 3)
	for _, bits := range []int{64, 56, 48} {
		p, _ := a.Prefix(bits)
		out = append(out, p.String())
	}
	return out
}

// Tiered limits client addresses under every key of ClientPrefixes at
// once: an event is allowed only if each prefix still has a token, and
// then takes one from each. Wider prefixes hold more clients and get more
// room: twice the burst and rate for a /56, four times for a /48 and for
// an IPv4 /24.
type Tiered struct {
	mu   sync.Mutex
	host *Limiter // IPv4 address, IPv6 /64
	site *Limiter // IPv6 /56
	net  *Limiter // IPv6 /48, IPv4 /24
}

// NewTiered returns a tiered limiter. For one address (IPv4) or /64: burst
// events, one more every every, and start tokens in a new bucket; maxKeys
// keys tracked per prefix length.
func NewTiered(every time.Duration, burst, start, maxKeys int) *Tiered {
	tier := func(mul int) *Limiter {
		return &Limiter{Every: every / time.Duration(mul), Burst: burst * mul, Start: start * mul, MaxKeys: maxKeys}
	}
	return &Tiered{host: tier(1), site: tier(2), net: tier(4)}
}

// Allow takes a token for remoteAddr (an http.Request.RemoteAddr) under
// each of its prefixes and reports whether all had one; if not, none is
// taken and wait is how long until all do.
func (t *Tiered) Allow(remoteAddr string, now time.Time) (ok bool, wait time.Duration) {
	keys := ClientPrefixes(remoteAddr)
	tiers := []*Limiter{t.host, t.site, t.net}
	if len(keys) == 2 { // IPv4: the address and its /24
		tiers = []*Limiter{t.host, t.net}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	buckets := make([]*bucket, len(keys))
	ok = true
	for i, k := range keys {
		buckets[i] = tiers[i].bucket(k, now)
		if buckets[i].tokens < 1 {
			ok = false
			wait = max(wait, tiers[i].wait(buckets[i]))
		}
	}
	if !ok {
		return false, wait
	}
	for _, b := range buckets {
		b.tokens--
	}
	return true, 0
}
