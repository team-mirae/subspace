// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

// A holder with one routed IPv6 allocation, or a few, opens every
// connection from a /48 it has not used before: what a network opened
// lately tells none of them from a newcomer, and there are more /48s in a
// few /32s than the history keeps. The general pending slots were its own
// for as long as it had unused /48s. Counted by allocation, it holds the
// most, so it is the one that makes room: strangers get in from the first
// second on, from networks never seen and from one address that keeps
// coming back, with one /32 holding, with two, and with the eight of a
// /29.
func TestListenerPendingOneAllocation(t *testing.T) {
	const (
		workers  = 200 // a few more than the 192 general slots, to refill
		holdFor  = 4500 * time.Millisecond
		step     = holdFor / workers
		measured = 3 * time.Minute
	)
	for _, allocs := range []int{1, 2, 8} {
		p := newPools(t, reserveLimits())
		// The n-th /48 the holder takes, spread over its allocations; one
		// refused at the door was not counted, and is used again.
		used := 0
		var free []int
		at := func(n int) string {
			return fmt.Sprintf("[2001:%x:%x::1]:%d", 0xdb8+n%allocs, n/allocs, 1000+n%60000)
		}
		held := make([]conn, workers)
		next := 0
		redial := func() {
			j := next % workers
			next++
			if c := held[j]; c.server != nil {
				c.server.Close()
			}
			n := used
			if len(free) > 0 {
				n, free = free[0], free[1:]
			} else {
				used++
			}
			held[j] = p.dial(at(n))
			if held[j].server == nil {
				free = append(free, n)
			}
		}
		for range workers { // the first pass
			redial()
			p.advance(step)
		}
		if st := p.stats(); st.Pending != 192 {
			t.Fatalf("%d allocations: the holder has %d pending slots, want the 192 general ones; %+v", allocs, st.Pending, st)
		}
		// One stranger a second of each kind; a handshake takes 300 ms,
		// and the hold goes on meanwhile.
		answered, tries := map[string]int{}, 0
		for sec := 0; sec < int(measured/time.Second); sec++ {
			tries++
			for kind, addr := range map[string]string{
				"a network never seen": fmt.Sprintf("[3fff:0:%x::1]:443", sec+1),
				"one IPv4 address":     fmt.Sprintf("203.0.113.9:%d", 2000+sec),
			} {
				c := p.dial(addr)
				if c.server == nil {
					continue
				}
				heard(c)
				for el := time.Duration(0); el < 300*time.Millisecond; el += step {
					redial()
					p.advance(step)
				}
				p.request(c, false)
				if !isClosed(c.fake) {
					answered[kind]++
					p.idle(c)
				}
				c.server.Close() // "Connection: close"
			}
			for el := time.Duration(0); el < 400*time.Millisecond; el += step {
				redial()
				p.advance(step)
			}
		}
		for _, kind := range []string{"a network never seen", "one IPv4 address"} {
			if answered[kind] != tries {
				t.Errorf("%d allocations, %d /48s used in %v: %d of %d strangers answered from %s; %+v",
					allocs, used, measured, answered[kind], tries, kind, p.stats())
			}
		}
	}
}

// What counting by allocation must not cost the people in one: while one
// allocation holds every general pending slot, the clients of another
// that all come at once (nodes of a fleet in one provider's range, at
// addresses not remembered; and people behind one address) all get in,
// none closed in its handshake, since theirs holds fewer than the
// holder's.
func TestListenerPendingCrowdedAllocation(t *testing.T) {
	p := newPools(t, reserveLimits())
	for i := range 192 {
		heard(p.dial(fmt.Sprintf("[2001:db8:%x::1]:1", i)))
	}
	var crowd []conn
	for i := range 40 { // a fleet: 40 addresses in 40 /24s of one /16
		crowd = append(crowd, p.dial(fmt.Sprintf("198.51.%d.7:4242", i)))
	}
	for i := range 20 { // an office: 20 people behind one address
		crowd = append(crowd, p.dial(fmt.Sprintf("203.0.113.5:%d", 3000+i)))
	}
	for i, c := range crowd {
		if c.server == nil {
			t.Fatalf("client %d of a crowd in one allocation was refused; %+v", i, p.stats())
		}
		heard(c)
	}
	// The holder keeps opening connections during their handshakes, from
	// /48s not used before.
	for i := range 1000 {
		heard(p.dial(fmt.Sprintf("[2001:db8:%x::1]:1", 1000+i)))
		p.advance(time.Millisecond)
	}
	for i, c := range crowd {
		if isClosed(c.fake) {
			t.Fatalf("client %d of a crowd in one allocation was closed in its handshake; %+v", i, p.stats())
		}
		p.request(c, false)
		if isClosed(c.fake) {
			t.Fatalf("client %d of a crowd in one allocation was refused at its first request; %+v", i, p.stats())
		}
		p.idle(c) // answered
	}
}

// The same holder in the anonymous pool: one connection kept busy in each
// of 1,024 /48s of one allocation. Counted per /48, a newcomer tied with
// every one of them and was refused. Its allocation holds the most now,
// and makes room for anyone from another; an address inside it, from a
// /48 of its own, still ties with the rest.
func TestListenerAnonymousOneAllocation(t *testing.T) {
	p := newPools(t, reserveLimits())
	var held []conn
	for n := range 1024 {
		c := p.dial(fmt.Sprintf("[2001:db8:%x::1]:1", 0x4000+n))
		p.request(c, false) // and kept busy
		held = append(held, c)
	}
	if st := p.stats(); st.Anonymous != 1024 {
		t.Fatalf("the hold: %+v", st)
	}
	p.advance(5 * time.Second)
	var strangers []conn
	for i := range 20 {
		strangers = append(strangers, p.dial(fmt.Sprintf("[3fff:0:%x::1]:443", i+1)))
	}
	for i := range 8 { // as many as one address may have
		strangers = append(strangers, p.dial(fmt.Sprintf("203.0.113.9:%d", 2000+i)))
	}
	for i, c := range strangers {
		p.request(c, false)
		if isClosed(c.fake) {
			t.Fatalf("stranger %d refused with the anonymous pool held by one allocation; %+v", i, p.stats())
		}
	}
	gave := 0
	for _, c := range held {
		if isClosed(c.fake) {
			gave++
		}
	}
	if st := p.stats(); gave != len(strangers) || st.Anonymous != 1024 {
		t.Fatalf("%d of the holder's connections made room for %d strangers; %+v", gave, len(strangers), st)
	}
	own := p.dial("[2001:db8:3000::1]:1")
	p.request(own, false)
	if !isClosed(own.fake) {
		t.Fatal("the holder's own newcomer displaced a busy connection")
	}
	for i, c := range strangers {
		if isClosed(c.fake) {
			t.Fatalf("stranger %d lost its connection to the holder's newcomer", i)
		}
	}
}
