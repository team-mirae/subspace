// SPDX-License-Identifier: BSD-2-Clause

// Package ratelimit is an in-memory token bucket per key (a node id or a
// client address), with a bounded number of keys.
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
// dropped first (which only ever makes that key's limit looser).
type Limiter struct {
	Every   time.Duration
	Burst   int
	MaxKeys int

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
// maxKeys keys.
func New(every time.Duration, burst, maxKeys int) *Limiter {
	return &Limiter{Every: every, Burst: burst, MaxKeys: maxKeys}
}

// Allow takes a token for key at now and reports whether one was there.
// When it returns false, wait is how long until the next token.
func (l *Limiter) Allow(key string, now time.Time) (ok bool, wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*list.Element{}
	}
	var b *bucket
	if e, found := l.m[key]; found {
		b = e.Value.(*bucket)
		l.lru.MoveToFront(e)
		if el := now.Sub(b.at); el > 0 {
			b.tokens = min(float64(l.Burst), b.tokens+float64(el)/float64(l.Every))
			b.at = now
		}
	} else {
		for l.MaxKeys > 0 && len(l.m) >= l.MaxKeys {
			old := l.lru.Back()
			delete(l.m, old.Value.(*bucket).key)
			l.lru.Remove(old)
		}
		b = &bucket{key: key, tokens: float64(l.Burst), at: now}
		l.m[key] = l.lru.PushFront(b)
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) * float64(l.Every))
}

// ClientKey is the rate-limit key for an HTTP client address (an
// http.Request.RemoteAddr): the IPv4 address, or the /64 of an IPv6
// address, since one IPv6 client usually controls a whole /64.
func ClientKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}
