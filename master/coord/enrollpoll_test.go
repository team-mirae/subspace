// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/master/coord"
)

// pollFrom posts an enrollment poll as a client at addr would, or a browser
// there that shows a page of the site origin; body is the request as it goes
// on the wire. It returns the status and the Retry-After header.
func pollFrom(w *world, body []byte, addr string, origin ...string) (int, string) {
	r, _ := http.NewRequest("POST", w.srv.URL+api.PathEnrollPoll, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Test-Remote-Addr", addr)
	for _, o := range origin {
		r.Header.Set("Origin", o)
	}
	resp, err := w.srv.Client().Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header.Get("Retry-After")
}

func pollBody(device string) []byte {
	b, _ := json.Marshal(api.EnrollPoll{DeviceCode: device})
	return b
}

// Enrollment polls were the one call an address could make with no limit
// at all. They are limited per address and network now, and the limit is
// out of the way of devices: as many as an address may have waiting (ten),
// each polling every three seconds as it was told, for as long as a
// request lives, are never refused, nor are the forty of a network (all in
// one /56 of it), while another address polls faster than they do.
func TestEnrollPollLimited(t *testing.T) {
	w := setup(t)
	var mu sync.Mutex
	now := time.Now()
	w.setClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	step := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	type device struct{ code, addr string }
	var office, site []device
	for i := range 10 { // ten devices behind one IPv4 address
		req, _ := signedStart(fmt.Sprintf("office%d", i))
		resp, err := w.c.StartEnrollment(req, "198.51.100.7")
		if err != nil {
			t.Fatal(err)
		}
		office = append(office, device{resp.DeviceCode, fmt.Sprintf("198.51.100.7:%d", 4000+i)})
	}
	for i := range 40 { // forty in one /48: ten behind each of four /64s
		req, _ := signedStart(fmt.Sprintf("site%d", i))
		host := fmt.Sprintf("2001:db8:5:%x::%x", i%4, 1+i)
		resp, err := w.c.StartEnrollment(req, host)
		if err != nil {
			t.Fatal(err)
		}
		site = append(site, device{resp.DeviceCode, fmt.Sprintf("[%s]:%d", host, 4000+i)})
	}
	var first api.EnrollStartResponse
	{
		req, _ := signedStart("first")
		resp, err := w.c.StartEnrollment(req, "192.0.2.50")
		if err != nil {
			t.Fatal(err)
		}
		first = resp
	}
	if first.Interval != 3 {
		t.Fatalf("devices are told to poll every %d s; the limits are written for 3", first.Interval)
	}

	// A new address's first poll, right after its start, is answered.
	if code, _ := pollFrom(w, pollBody(first.DeviceCode), "192.0.2.50:4000"); code != http.StatusAccepted {
		t.Fatalf("first poll from a new address: %d, want 202", code)
	}

	flood := map[int]int{}
	retryAfter := ""
	for sec := 0; sec < int(coord.EnrollTTL/time.Second); sec++ {
		// Someone else polls faster than any device, with codes that name
		// nothing: twenty a second from one address.
		for range 20 {
			code, ra := pollFrom(w, pollBody("no-such-code"), "203.0.113.66:5000")
			flood[code]++
			if code == http.StatusTooManyRequests {
				retryAfter = ra
			}
		}
		if sec%3 == 0 {
			for _, d := range append(append([]device(nil), office...), site...) {
				if code, _ := pollFrom(w, pollBody(d.code), d.addr); code != http.StatusAccepted {
					t.Fatalf("second %d: a waiting device's poll from %s was answered %d, want 202", sec, d.addr, code)
				}
			}
		}
		step(time.Second)
	}
	// What the fast one got: the tokens a new address has, then eight a
	// second, the rest 429 with a Retry-After a client can follow.
	total := flood[http.StatusGone] + flood[http.StatusTooManyRequests]
	allowed := 20 + 8*int(coord.EnrollTTL/time.Second)
	if len(flood) != 2 || flood[http.StatusGone] > allowed || flood[http.StatusGone] < allowed-16 || flood[http.StatusTooManyRequests] != total-flood[http.StatusGone] {
		t.Fatalf("twenty polls a second from one address: %v, want about %d answered and the rest 429", flood, allowed)
	}
	if secs, err := strconv.Atoi(retryAfter); err != nil || secs < 1 || secs > 5 {
		t.Fatalf("Retry-After %q on a refused poll; want a second or a few", retryAfter)
	}
	step(time.Second)
	if code, _ := pollFrom(w, pollBody(office[0].code), office[0].addr); code != http.StatusGone {
		t.Fatalf("a poll after the request expired: %d, want 410", code)
	}
}

// A page of another site can't use up the polls of the devices behind its
// visitor's address: what it has the browser send is refused, and not counted.
func TestEnrollPollRefusesCrossSite(t *testing.T) {
	w := setup(t)
	req, _ := signedStart("box1")
	start, err := w.c.StartEnrollment(req, "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if code, _ := pollFrom(w, pollBody("no-such-code"), "198.51.100.7:5000", "https://other.example"); code != http.StatusForbidden {
			t.Fatalf("a poll from another site's page was answered %d, want 403", code)
		}
	}
	for _, origin := range [][]string{nil, {w.c.Origin}} {
		if code, _ := pollFrom(w, pollBody(start.DeviceCode), "198.51.100.7:4000", origin...); code != http.StatusAccepted {
			t.Errorf("then the device's poll (Origin %q) was answered %d, want 202", origin, code)
		}
	}
}

// The bodies of the two calls anyone can make are bounded by what they
// carry: a megabyte was read for each, for a poll before anything else.
// A request over the bound is refused as malformed.
func TestEnrollBodyBounds(t *testing.T) {
	w := setup(t)
	req, _ := signedStart("laptop")
	body, _ := json.Marshal(req)
	if len(body) > 4<<10 {
		t.Fatalf("an enrollment start is %d bytes: the bound of 16 KiB leaves too little room", len(body))
	}
	pad := func(b []byte, n int) []byte { // valid JSON of n bytes (spaces count), or b as it is
		return append(bytes.Clone(b), bytes.Repeat([]byte(" "), max(n-len(b), 0))...)
	}
	// Starts: one of each size from an address of its own (a start costs a
	// token of the three a new address has).
	for i, tc := range []struct {
		size, want int
	}{{0, 200}, {16 << 10, 200}, {16<<10 + 1, 400}, {1 << 20, 400}} {
		req, _ := signedStart(fmt.Sprintf("laptop%d", i))
		b, _ := json.Marshal(req)
		r, _ := http.NewRequest("POST", w.srv.URL+api.PathEnrollStart, bytes.NewReader(pad(b, tc.size)))
		r.Header.Set("Test-Remote-Addr", fmt.Sprintf("198.51.100.%d:4000", 10+i))
		resp, err := w.srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("enrollment start of %d bytes: %d, want %d", tc.size, resp.StatusCode, tc.want)
		}
	}
	start, err := w.c.StartEnrollment(req, "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	poll := pollBody(start.DeviceCode)
	if len(poll) > 100 {
		t.Fatalf("a poll is %d bytes", len(poll))
	}
	for _, tc := range []struct {
		size, want int
	}{{0, 202}, {4 << 10, 202}, {4<<10 + 1, 400}, {64 << 10, 400}, {1 << 20, 400}} {
		if code, _ := pollFrom(w, pad(poll, tc.size), "198.51.100.7:4000"); code != tc.want {
			t.Errorf("poll of %d bytes: %d, want %d", tc.size, code, tc.want)
		}
	}
	// Neither took the request with it.
	if code, _ := pollFrom(w, poll, "198.51.100.7:4000"); code != http.StatusAccepted {
		t.Fatalf("the request after oversized polls: %d", code)
	}
	if !strings.Contains(string(poll), start.DeviceCode) {
		t.Fatal("poll body")
	}
}
