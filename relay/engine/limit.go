// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"hash/maphash"
	"net/netip"
	"time"
)

// limiter is a set of token buckets, one per key, bounded in size. Not
// safe for concurrent use; the Relay's mutex guards it. It is for keys an
// outsider can't make up (node ids from verified certificates): a table
// full of them refuses new keys, which takes more nodes than a relay has
// connections for. Limits per source address use srcLimiter.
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

// srcLimiter is a token bucket per source address, for traffic nobody has
// authenticated yet. Anyone can send from any number of addresses (a /48
// holds 65536 /64s, and UDP sources can be made up), so the buckets are a
// fixed table and a source's bucket is picked by a keyed hash: the table
// can't fill up and shut out sources it hasn't seen (finding #59), it costs
// the same memory under a flood as without one, and nobody outside can aim
// at the bucket of an address that isn't theirs. Sources that hash alike
// share a bucket, so enough sources empty every bucket of a small one
// (Echo's): what must work through a flood can't depend on this table
// alone, which is why a bound node's echoes have their own bucket. Not
// safe for concurrent use; the Relay's mutex guards it.
type srcLimiter struct {
	rate, burst float64
	seed        maphash.Seed
	b           []srcBucket // a power of two
}

// srcBucket is a bucket by what is missing from it, so that the zero value
// is a full one.
type srcBucket struct {
	debt float64
	last int64 // unix nanoseconds of the last change
}

// clockBack is how far behind a bucket's last change a time is to be for the
// clock to have been set back; less is two readers of it passing each other.
const clockBack = int64(time.Second)

// take takes n tokens at time t (unix nanoseconds), or reports false.
func (b *srcBucket) take(rate, burst float64, t int64, n float64) bool {
	if !b.has(rate, burst, t, n) {
		return false
	}
	b.debt += n
	return true
}

// has reports whether n tokens are there at time t, taking none.
func (b *srcBucket) has(rate, burst float64, t int64, n float64) bool {
	if d := t - b.last; d > 0 {
		b.debt = max(0, b.debt-float64(d)/1e9*rate)
		b.last = t
	} else if d < -clockBack {
		b.last = t // refills from here on, not only once the clock has caught up
	}
	return b.debt+n <= burst
}

// give returns n tokens taken for something that didn't happen.
func (b *srcBucket) give(n float64) { b.debt = max(0, b.debt-n) }

func newSrcLimiter(rate, burst float64, size int) *srcLimiter {
	return &srcLimiter{rate: rate, burst: burst, seed: maphash.MakeSeed(), b: make([]srcBucket, size)}
}

// allow takes n tokens from a's bucket, or reports false (taking none).
func (l *srcLimiter) allow(a netip.Addr, now time.Time, n float64) bool {
	x := a.As16()
	return l.b[maphash.Bytes(l.seed, x[:])&uint64(len(l.b)-1)].take(l.rate, l.burst, now.UnixNano(), n)
}

// budget is one token bucket for the whole relay.
type budget struct {
	rate, burst float64
	b           srcBucket
}

func (g *budget) allow(now time.Time, n float64) bool {
	return g.b.take(g.rate, g.burst, now.UnixNano(), n)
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

// aggregateKey is the wider unit some limits also apply to: for IPv6 the
// /48 a site is usually given, whose /64s are all its own to use. The zero
// Addr for IPv4, where an address is the widest unit one party is sure to
// hold.
func aggregateKey(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(48)
		return p.Addr()
	}
	return netip.Addr{}
}

// allocationKey is the widest unit, which only a full pre-handshake budget is
// counted by: the IPv4 /16 or the IPv6 /32, that one party can hold whole.
func allocationKey(a netip.Addr) netip.Addr {
	a = a.Unmap()
	bits := 16
	if a.Is6() {
		bits = 32
	}
	p, _ := a.Prefix(bits)
	return p.Addr()
}
