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
