// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/master/coord"
)

// A crowd in a few allocations fills the table and keeps every one of its
// requests young: each device signs its request again every 100 s, and
// the new one replaces the old. A request from elsewhere got in, as it
// should, and was then the only one to grow old: at two minutes it was
// dropped for the crowd's next start. It now stays for as long as a
// request lives, and so do the others that come from elsewhere meanwhile:
// a newcomer makes room only where more is held than its own allocation
// holds.
func TestEnrollRequestOutlivesGraceUnderFlood(t *testing.T) {
	w := setup(t)
	var mu sync.Mutex
	now := time.Now()
	w.setClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	step := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	// Seven /16s, 143 devices in each (under the allocation's 160): twelve
	// /24s, four addresses, three devices an address.
	type device struct {
		req  api.EnrollStart
		key  *ecdsa.PrivateKey
		addr string
	}
	var crowd []device
	var addrs []string
	for a := range 7 {
		for i := range 143 {
			addr := fmt.Sprintf("10.%d.%d.%d", a, i/12, 1+(i%12)/3)
			req, k := signedStart(fmt.Sprintf("c%d-%d", a, i))
			crowd = append(crowd, device{req, k, addr})
			addrs = append(addrs, addr)
		}
	}
	start := func(name, remote string) (api.EnrollStartResponse, error) {
		t.Helper()
		req, _ := signedStart(name)
		resp, err := w.c.StartEnrollment(req, remote)
		if err != nil && !errors.Is(err, coord.ErrEnrollBusy) {
			t.Fatal(err)
		}
		return resp, err
	}
	const last = 9*time.Minute + 30*time.Second
	var laptop api.EnrollStartResponse
	var others []api.EnrollStartResponse
	held, extra := 0, 0
	for el := time.Duration(0); el <= last; el += time.Second {
		sec := int(el / time.Second)
		if sec%100 == 0 { // every request signed again
			held = 0
			for _, d := range crowd {
				if _, err := w.c.StartEnrollment(signed(d.key, d.req), d.addr); err == nil {
					held++
				} else if !errors.Is(err, coord.ErrEnrollBusy) {
					t.Fatal(err)
				}
			}
		}
		if sec == 20 {
			var err error
			if laptop, err = start("laptop", "198.51.100.7"); err != nil {
				t.Fatalf("a start from elsewhere with the table full: %v", err)
			}
		}
		if sec > 20 && sec%5 == 0 { // the crowd's extra starts, new devices at its addresses
			if _, err := start(fmt.Sprintf("extra%d", sec), addrs[(sec*37)%len(addrs)]); err == nil {
				extra++
			}
		}
		if sec >= 180 && sec%30 == 0 { // other people, each from an allocation that holds nothing
			resp, err := start(fmt.Sprintf("other%d", sec), fmt.Sprintf("172.%d.0.9", 16+len(others)))
			if err != nil {
				t.Fatalf("second %d: a start from an allocation that holds nothing: %v", sec, err)
			}
			others = append(others, resp)
		}
		step(time.Second)
	}
	if held < 900 {
		t.Fatalf("the crowd holds %d requests; the table was to be held full", held)
	}
	if _, ok := w.c.LookupEnrollment(laptop.UserCode); !ok {
		t.Errorf("a request from elsewhere, %v old, was dropped under a flood that keeps itself young (%d of its extra starts accepted)", last-20*time.Second, extra)
	}
	for i, o := range others {
		if _, ok := w.c.LookupEnrollment(o.UserCode); !ok {
			t.Errorf("request %d of %d from elsewhere was dropped", i, len(others))
		}
	}
	// Nothing lost: the first is still its device's to collect.
	if _, err := w.c.PollEnrollment(laptop.DeviceCode); !errors.Is(err, coord.ErrEnrollPending) {
		t.Errorf("poll of the request from elsewhere: %v", err)
	}
}

// With nothing but allocations that hold one request each, an old request
// still makes room for a newcomer that holds as little (the table is not
// frozen), and a young one does not.
func TestEnrollTieGivesWayOnlyWhenOld(t *testing.T) {
	w := setup(t)
	var mu sync.Mutex
	now := time.Now()
	w.setClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	step := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	start := func(name, remote string) (api.EnrollStartResponse, error) {
		req, _ := signedStart(name)
		return w.c.StartEnrollment(req, remote)
	}
	first, err := start("first", "11.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	step(time.Minute)
	for i := 1; i < 1000; i++ { // an allocation each
		if _, err := start(fmt.Sprintf("n%d", i), fmt.Sprintf("%d.%d.0.1", 11+i/250, i%250)); err != nil {
			t.Fatalf("filling the table: %v", err)
		}
	}
	if _, err := start("early", "192.0.2.1"); !errors.Is(err, coord.ErrEnrollBusy) {
		t.Fatalf("a start into a table of young requests, one an allocation: %v, want ErrEnrollBusy", err)
	}
	step(time.Minute + time.Second) // the first is past its two minutes
	if _, err := start("late", "192.0.2.1"); err != nil {
		t.Fatalf("a start once one request of the full table is old: %v", err)
	}
	if _, ok := w.c.LookupEnrollment(first.UserCode); ok {
		t.Fatal("the old request did not make room")
	}
	// A second request from that allocation would hold more than anyone:
	// nothing makes room for it.
	if _, err := start("more", "192.0.3.1"); !errors.Is(err, coord.ErrEnrollBusy) {
		t.Fatalf("a second start from one allocation into the full table: %v, want ErrEnrollBusy", err)
	}
}

// A start that is refused leaves the table as it was: a device that
// starts over where there is no room keeps the request it had (it was
// dropped before the caps were looked at).
func TestEnrollRefusedStartKeepsOwnRequest(t *testing.T) {
	w := setup(t)
	req, k := signedStart("laptop")
	first, err := w.c.StartEnrollment(req, "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 10 { // another address, at its cap, all young
		other, _ := signedStart(fmt.Sprintf("o%d", i))
		if _, err := w.c.StartEnrollment(other, "203.0.113.9"); err != nil {
			t.Fatal(err)
		}
	}
	// The device moved there and starts over.
	if _, err := w.c.StartEnrollment(signed(k, req), "203.0.113.9"); !errors.Is(err, coord.ErrEnrollBusy) {
		t.Fatalf("starting over at an address at its cap: %v, want ErrEnrollBusy", err)
	}
	if info, ok := w.c.LookupEnrollment(first.UserCode); !ok || info.Remote != "198.51.100.7" {
		t.Fatal("the refused start took the device's waiting request with it")
	}
	if _, err := w.c.PollEnrollment(first.DeviceCode); !errors.Is(err, coord.ErrEnrollPending) {
		t.Fatalf("poll of the request it had: %v", err)
	}
	// Where there is room, starting over replaces it, as before.
	second, err := w.c.StartEnrollment(signed(k, req), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := w.c.LookupEnrollment(first.UserCode); ok {
		t.Fatal("the device has two requests waiting")
	}
	if _, ok := w.c.LookupEnrollment(second.UserCode); !ok {
		t.Fatal("the new request is not there")
	}
}
