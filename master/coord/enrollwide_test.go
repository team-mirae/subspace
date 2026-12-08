// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/master/coord"
)

// A flood spread over many networks, each under its caps, kept the table
// full of requests younger than the grace period, and every other start
// was refused (round-8 #281). Requests now count per allocation (an IPv4
// /16, an IPv6 /32) too, and a full table makes room from the most
// represented allocation for a newcomer whose own holds fewer.
func TestEnrollFloodFromManyNetworks(t *testing.T) {
	w := setup(t)
	var mu sync.Mutex
	now := time.Now()
	w.setClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	step := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	start := func(name, remote string) (string, error) {
		t.Helper()
		req, _ := signedStart(name)
		resp, err := w.c.StartEnrollment(req, remote)
		if err != nil && !errors.Is(err, coord.ErrEnrollBusy) {
			t.Fatal(err)
		}
		return resp.UserCode, err
	}

	// One IPv6 /32 (256 /48s of it): one allocation, held to 160.
	accepted := 0
	for i := range 1000 {
		if _, err := start(fmt.Sprintf("v6-%d", i), fmt.Sprintf("2001:db8:%x:%x::1", 0x100+i%256, i/256)); err == nil {
			accepted++
		}
	}
	if accepted != 160 {
		t.Fatalf("%d requests from one /32 wait, want 160", accepted)
	}

	// 100 IPv4 /16s, ten requests each from ten /24s, fill the rest.
	for i := 0; accepted < 1000; i++ {
		if _, err := start(fmt.Sprintf("v4-%d", i), fmt.Sprintf("10.%d.%d.%d", i%100, (i/100)%10, 1+i/1000)); err == nil {
			accepted++
		}
	}
	step(time.Second)
	// A start from an allocation that holds nothing gets in at once, and
	// stays: newcomers from the allocations holding the most can't push it
	// out, young or old.
	code, err := start("laptop", "192.0.2.7")
	if err != nil {
		t.Fatalf("a start from elsewhere with the table full: %v", err)
	}
	for round := range 3 {
		for i := range 200 {
			start(fmt.Sprintf("again-%d-%d", round, i), fmt.Sprintf("10.%d.%d.%d", i%100, 10+(i/100)%10, 100+round))
		}
		step(time.Minute)
	}
	if _, ok := w.c.LookupEnrollment(code); !ok {
		t.Fatal("the flood pushed out a request from a network holding one")
	}
}

// A few /24s inside one IPv4 /16, each address starting a request every
// 20 s (within the start rate), kept the /16's 160 slots full of young
// requests, and every other start from that /16 got 503 (round-8 #281
// follow-up). Inside an allocation, too, the network holding the most now
// makes room for a newcomer from one holding fewer, and the newcomer's
// request stays.
func TestEnrollNeighboursInsideAllocation(t *testing.T) {
	for _, nets := range []int{4, 8, 16} {
		w := setup(t)
		var mu sync.Mutex
		now := time.Now()
		w.setClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
		step := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
		seq, ok, busy := 0, 0, 0
		var first string
		for sec := range 600 {
			if sec%20 == 0 { // six addresses in each of the /24s
				for n := range nets {
					for h := range 6 {
						seq++
						req, _ := signedStart(fmt.Sprintf("a%d", seq))
						startFrom(w, req, fmt.Sprintf("10.1.%d.%d:5000", n, 10+h))
					}
				}
			}
			if sec >= 240 && sec%10 == 0 { // others in the same /16
				req, _ := signedStart(fmt.Sprintf("legit%d", sec))
				switch code, resp := startFrom(w, req, fmt.Sprintf("10.1.%d.7:4000", 100+sec%100)); code {
				case http.StatusOK:
					ok++
					if first == "" {
						first = resp.UserCode
					}
				case http.StatusServiceUnavailable:
					busy++
				default:
					t.Fatalf("start from the same /16: HTTP %d", code)
				}
			}
			if sec == 420 {
				if _, found := w.c.LookupEnrollment(first); !found {
					t.Errorf("%d /24s: the first other start's request is gone after 3 minutes", nets)
				}
			}
			step(time.Second)
		}
		if busy != 0 {
			t.Errorf("%d /24s in the /16: other starts from it ok=%d busy=%d", nets, ok, busy)
		}
	}
}

// A start that makes room at its address's cap by dropping that address's
// old request is counted without it at the allocation's cap: the counts
// were taken once, before the drop, and the start was refused although
// the allocation had room (round-8 #281 follow-up).
func TestEnrollCountsAfterDrop(t *testing.T) {
	w := setup(t)
	var mu sync.Mutex
	now := time.Now()
	w.setClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	step := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	start := func(name, remote string) (string, error) {
		t.Helper()
		req, _ := signedStart(name)
		resp, err := w.c.StartEnrollment(req, remote)
		if err != nil && !errors.Is(err, coord.ErrEnrollBusy) {
			t.Fatal(err)
		}
		return resp.UserCode, err
	}
	// One address at its cap of 10, one of them old; the rest of the
	// /16's 160 young, one per /24.
	oldCode, _ := start("h-old", "10.1.0.5")
	step(3 * time.Minute)
	for i := range 9 {
		if _, err := start(fmt.Sprintf("h%d", i), "10.1.0.5"); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 150 {
		if _, err := start(fmt.Sprintf("o%d", i), fmt.Sprintf("10.1.%d.9", 1+i)); err != nil {
			t.Fatalf("filling the /16: %v", err)
		}
	}
	if _, err := start("h-new", "10.1.0.5"); err != nil {
		t.Fatalf("a start that made room at its address's cap: %v", err)
	}
	if _, ok := w.c.LookupEnrollment(oldCode); ok {
		t.Fatal("the address's old request is still there")
	}
}
