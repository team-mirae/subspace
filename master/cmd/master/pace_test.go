// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// A client without a certificate that asks again as soon as it is answered
// gets every answer, at no more than a pace. Another address waits for
// nothing, and neither does a node.
func TestPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var served atomic.Int64
		h := paced(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served.Add(1) }),
			func(r *http.Request) bool { return r.Header.Get("Node") == "" })
		// ask makes one request and returns how long it took.
		ask := func(from string, node bool) time.Duration {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = from
			if node {
				r.Header.Set("Node", "yes")
			}
			start := time.Now()
			h.ServeHTTP(httptest.NewRecorder(), r)
			return time.Since(start)
		}
		const from = "203.0.113.7:4000"
		for i := range paceBurst {
			if d := ask(from, false); d != 0 {
				t.Fatalf("request %d waited %v", i+1, d)
			}
		}
		if d := ask(from, false); d != paceWait {
			t.Fatalf("a request past the first %d waited %v, want %v", paceBurst, d, paceWait)
		}
		time.Sleep(time.Minute)
		served.Store(0)
		start := time.Now()
		for range 32 { // eight connections with four requests each
			go func() {
				for time.Since(start) < time.Minute {
					ask(from, false)
				}
			}()
		}
		time.Sleep(time.Second)
		if d := ask("198.51.100.7:4000", false); d != 0 {
			t.Errorf("another address's request waited %v", d)
		}
		if d := ask(from, true); d != 0 {
			t.Errorf("a node's request from the same address waited %v", d)
		}
		time.Sleep(time.Minute + paceWait)
		// One round every paceWait, and those the address may have at once.
		most := paceBurst + int(time.Minute/paceEvery) + 32*int(time.Minute/paceWait+1) + 2
		if n := int(served.Load()); n < 32*int(time.Minute/paceWait) || n > most {
			t.Errorf("%d requests answered in a minute, want at most %d", n, most)
		}
		// A person who comes back later finds nothing of it.
		if d := ask(from, false); d != 0 {
			t.Errorf("a minute later a request waited %v", d)
		}
	})
}

// On the server as it runs, it goes by the connection: one without a node's
// certificate is paced, a node's from the same address is not.
func TestPacePerKind(t *testing.T) {
	s := newSlotsServer(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits())
	get := func(hc *http.Client) time.Duration {
		start := time.Now()
		resp, err := hc.Get("https://" + s.addr)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatal(resp.Status)
		}
		return time.Since(start)
	}
	browser, node := s.client(false), s.client(true)
	defer browser.CloseIdleConnections()
	defer node.CloseIdleConnections()
	paced := false
	for i := 0; i < 20*paceBurst && !paced; i++ {
		paced = get(browser) >= paceWait
	}
	if !paced {
		t.Error("no request without a certificate had to wait")
	}
	// Paced, one in eleven or so would wait: ten more may come meanwhile.
	const n = 5 * paceBurst
	waited := 0
	for range n {
		if get(node) >= paceWait {
			waited++
		}
	}
	if waited > n/50 {
		t.Errorf("%d of %d requests of a node waited", waited, n)
	}
}
