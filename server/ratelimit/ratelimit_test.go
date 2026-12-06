// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

func TestBucket(t *testing.T) {
	l := New(time.Minute, 3, 100)
	now := time.Unix(1000, 0)
	for i := range 3 {
		if ok, _ := l.Allow("a", now); !ok {
			t.Fatalf("burst token %d refused", i)
		}
	}
	ok, wait := l.Allow("a", now)
	if ok || wait != time.Minute {
		t.Fatalf("over burst: ok=%v wait=%v", ok, wait)
	}
	if ok, _ := l.Allow("b", now); !ok {
		t.Fatal("keys share a bucket")
	}
	if ok, _ := l.Allow("a", now.Add(time.Minute)); !ok {
		t.Fatal("no refill after a minute")
	}
	if ok, _ := l.Allow("a", now.Add(time.Minute)); ok {
		t.Fatal("refilled more than one token")
	}
	if ok, _ := l.Allow("a", now.Add(time.Hour)); !ok {
		t.Fatal("no refill after an hour")
	}
}

func TestMaxKeysEvictsLeastRecent(t *testing.T) {
	l := New(time.Hour, 1, 3)
	now := time.Unix(1000, 0)
	for i := range 3 {
		l.Allow(fmt.Sprint(i), now)
	}
	l.Allow("0", now) // 0 is now the most recent
	l.Allow("new", now)
	if len(l.m) != 3 {
		t.Fatalf("%d keys tracked, max 3", len(l.m))
	}
	if _, ok := l.m["1"]; ok {
		t.Fatal("least recently used key kept")
	}
	if ok, _ := l.Allow("0", now); ok {
		t.Fatal("recently used key was evicted (its bucket reset)")
	}
}

func TestClientKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1:443":              "192.0.2.1",
		"[::ffff:192.0.2.1]:5":       "192.0.2.1",
		"[2001:db8:1:2:3:4:5:6]:443": "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff::1]:443": "2001:db8:1:2::/64",
		"203.0.113.9":                "203.0.113.9",
	} {
		if got := ClientKey(in); got != want {
			t.Errorf("ClientKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// Finding #42: every new key, and every key that was dropped for room and
// came back, used to start with a full burst, so a client that rotates
// through more addresses than the limiter tracks was never limited.
func TestNewAndRecreatedBucketsStartLow(t *testing.T) {
	l := &Limiter{Every: time.Minute, Burst: 30, Start: 2, MaxKeys: 3}
	now := time.Unix(1000, 0)
	take := func(key string) (n int) {
		for {
			if ok, _ := l.Allow(key, now); !ok {
				return n
			}
			n++
		}
	}
	if n := take("a"); n != 2 {
		t.Fatalf("a new key allowed %d events, want Start = 2", n)
	}
	// Push "a" out, then come back: 2 again, not 30.
	for _, k := range []string{"b", "c", "d"} {
		take(k)
	}
	if _, kept := l.m["a"]; kept {
		t.Fatal("a was not dropped")
	}
	if n := take("a"); n != 2 {
		t.Fatalf("a key that was dropped and came back allowed %d events, want 2", n)
	}
	// A key that stays earns its way up to the full burst.
	now = now.Add(time.Hour)
	if n := take("a"); n != 30 {
		t.Fatalf("after an hour: %d events, want the burst of 30", n)
	}
	// Start above Burst is Burst; Start 0 is Burst (New).
	big := &Limiter{Every: time.Minute, Burst: 3, Start: 10}
	if ok, _ := big.Allow("x", now); !ok {
		t.Fatal("first event refused")
	}
	if b := big.m["x"].Value.(*bucket); b.tokens != 2 {
		t.Fatalf("Start above Burst left %v tokens after one event, want 2", b.tokens)
	}
}

func TestClientPrefixes(t *testing.T) {
	for in, want := range map[string][]string{
		"192.0.2.77:443":                 {"192.0.2.77", "192.0.2.0/24"},
		"[::ffff:192.0.2.77]:5":          {"192.0.2.77", "192.0.2.0/24"},
		"[2001:db8:1234:5678:9:a:b:c]:1": {"2001:db8:1234:5678::/64", "2001:db8:1234:5600::/56", "2001:db8:1234::/48"},
		"[fe80::1%eth0]:1":               {"fe80::/64", "fe80::/56", "fe80::/48"},
		"not an address":                 {"not an address"},
		// 6to4 and NAT64 count as the IPv4 address they carry (round-7
		// #187: each IPv4 address was a /48 of its own).
		"[2002:c633:644d::1]:443":    {"198.51.100.77", "198.51.100.0/24"},
		"[2002:c633:644d:ff::9]:443": {"198.51.100.77", "198.51.100.0/24"},
		"[64:ff9b::c633:644d]:443":   {"198.51.100.77", "198.51.100.0/24"},
		"[64:ff9b:1::c633:644d]:443": {"64:ff9b:1::/64", "64:ff9b:1::/56", "64:ff9b:1::/48"},
		"[2003:c633:644d::1]:443":    {"2003:c633:644d::/64", "2003:c633:644d::/56", "2003:c633:644d::/48"},
	} {
		got := ClientPrefixes(in)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("ClientPrefixes(%q) = %v, want %v", in, got, want)
		}
		if got[0] != ClientKey(in) {
			t.Errorf("ClientKey(%q) = %q, not the first prefix %q", in, ClientKey(in), got[0])
		}
	}
}

// One client that walks through the /64s of its /48 (or the addresses of
// its IPv4 /24) is limited as one client.
func TestTieredLimitsRotatingAddresses(t *testing.T) {
	now := time.Unix(1000, 0)
	count := func(l *Tiered, addr func(i int) string, n int) (allowed int) {
		for i := range n {
			if ok, _ := l.Allow(addr(i), now); ok {
				allowed++
			}
		}
		return allowed
	}
	// Per /64: 2 at first, burst 8. So per /56: 4 (burst 16), per /48: 8
	// (burst 32).
	rot64 := func(i int) string { return fmt.Sprintf("[2001:db8:1:%x::1]:443", i) }
	if got := count(NewTiered(time.Minute, 8, 2, 1000), rot64, 5000); got != 8 {
		t.Fatalf("5000 /64s of one /48 got %d events, want what a new /48 starts with (8)", got)
	}
	same56 := func(i int) string { return fmt.Sprintf("[2001:db8:1:%x::1]:443", i%256) }
	if got := count(NewTiered(time.Minute, 8, 2, 1000), same56, 1000); got != 4 {
		t.Fatalf("the /64s of one /56 got %d events, want 4", got)
	}
	rot4 := func(i int) string { return fmt.Sprintf("192.0.2.%d:5", i%256) }
	if got := count(NewTiered(time.Minute, 8, 2, 1000), rot4, 1000); got != 8 {
		t.Fatalf("the addresses of one IPv4 /24 got %d events, want 8", got)
	}
	// One address alone: its own bucket is the tightest.
	one := NewTiered(time.Minute, 8, 2, 1000)
	if got := count(one, func(int) string { return "192.0.2.1:5" }, 100); got != 2 {
		t.Fatalf("one address got %d events, want 2", got)
	}
	// A refusal takes nothing from the wider prefix: neighbours in the
	// same /24 still have the /24's remaining 6.
	if got := count(one, func(i int) string { return fmt.Sprintf("192.0.2.%d:5", 2+i) }, 100); got != 6 {
		t.Fatalf("neighbours of a refused address got %d events, want 6", got)
	}
	ok, wait := one.Allow("192.0.2.1:5", now)
	if ok || wait <= 0 || wait > time.Minute {
		t.Fatalf("refused address: ok=%v wait=%v", ok, wait)
	}
	// Another network is not affected, and time refills.
	if ok, _ := one.Allow("198.51.100.1:5", now); !ok {
		t.Fatal("another /24 was refused")
	}
	if ok, _ := one.Allow("192.0.2.1:5", now.Add(time.Minute)); !ok {
		t.Fatal("no refill after a minute")
	}
}
