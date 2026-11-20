// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"net/netip"
	"time"
)

// limiter is a set of token buckets, one per key, bounded in size. Not
// safe for concurrent use; the Relay's mutex guards it.
type limiter[K comparable] struct {
	rate, burst float64 // tokens per second, bucket size
	max         int     // most buckets kept; new keys are refused beyond it
	m           map[K]*bucket
	pruned      time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter[K comparable](rate, burst float64, max int) *limiter[K] {
	return &limiter[K]{rate: rate, burst: burst, max: max, m: map[K]*bucket{}}
}

// allow takes n tokens from k's bucket, or reports false (taking none).
func (l *limiter[K]) allow(k K, now time.Time, n float64) bool {
	b := l.m[k]
	if b == nil {
		if len(l.m) >= l.max {
			// Full: drop buckets that have refilled (they'd behave like
			// new ones), at most once a second so a flood of new keys
			// can't make every packet scan the map.
			if now.Sub(l.pruned) >= time.Second {
				l.prune(now)
			}
			if len(l.m) >= l.max {
				return false
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.m[k] = b
	} else if d := now.Sub(b.last); d > 0 {
		b.tokens = min(l.burst, b.tokens+d.Seconds()*l.rate)
		b.last = now
	}
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

// prune forgets buckets that are full again.
func (l *limiter[K]) prune(now time.Time) {
	l.pruned = now
	for k, b := range l.m {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.m, k)
		}
	}
}

// sourceKey is the unit of per-address limits: the IPv4 address, or the
// IPv6 /64 (one host can usually pick any address in its /64).
func sourceKey(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.Addr()
	}
	return a
}
