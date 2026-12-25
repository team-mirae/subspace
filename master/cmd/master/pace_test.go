// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/team-mirae/subspace/core/ratelimit"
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

// A request that its client gives up while it is made to wait waits for as
// long as any other, and is not served then.
func TestPaceGivenUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		served := 0
		h := paced(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served++ }), func(*http.Request) bool { return true })
		ask := func() time.Duration {
			ctx, giveUp := context.WithCancel(t.Context())
			giveUp()
			start := time.Now()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, "GET", "/", nil))
			return time.Since(start)
		}
		for range paceBurst {
			ask()
		}
		if served != paceBurst {
			t.Fatalf("within the pace %d of %d requests were served", served, paceBurst)
		}
		if d := ask(); d != paceWait || served != paceBurst {
			t.Errorf("past it, one that was given up was done after %v, want %v; served: %v, want false", d, paceWait, served != paceBurst)
		}
	})
}

// A page whose requests are made to wait loses none of them, nor its
// connection, for having given up some.
func TestPaceGivenUpOnTheServer(t *testing.T) {
	s := newSlotsServer(t, connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits())
	c := s.h2(false)
	for i := range paceBurst { // on a few connections: one byte has the number of the stream
		if i%50 == 0 {
			c = s.h2(false)
		}
		if id := c.ask(); !c.saw(h2Headers, id, 5*time.Second) {
			t.Fatal("no answer within the pace")
		}
	}
	c = s.h2(false)
	start := time.Now()
	first := c.ask()
	c.giveUp(c.ask())
	c.giveUp(c.ask())
	second := c.ask()
	for _, id := range []byte{first, second, c.ask()} {
		if !c.saw(h2Headers, id, 5*time.Second) {
			t.Fatalf("no answer to request %d", id/2+1)
		}
	}
	if d := time.Since(start); d < paceWait {
		t.Errorf("five requests past the pace were done after %v", d)
	}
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

// "OPTIONS *" asks about the server as a whole, and net/http would answer it
// by itself. It comes to the handler like any other request, and so to its
// pace: on every kind of connection, and on port 80.
func TestOptionsStar(t *testing.T) {
	var heard atomic.Int64
	h := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "*" {
			heard.Add(1)
		}
	})
	lim := connLimits{nodeTotal: 16, nodePerClient: 8, anonTotal: 16, anonPerClient: 8}.limits()
	s := newSlotsServerFor(t, lim, h)
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log, _ := testLog()
	pools := ratelimit.NewListener(tcp, lim)
	plain := redirectServer(h, pools, log)
	go plain.Serve(pools)
	defer plain.Close()
	h1 := &http.Client{Transport: &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
		return s.dial("192.0.2.1", false)
	}}}
	for i, c := range []struct {
		name, scheme, addr string
		client             *http.Client
	}{{"HTTP/2", "https", s.addr, s.client(false)}, {"HTTP/2, a node", "https", s.addr, s.client(true)},
		{"HTTP/1.1", "https", s.addr, h1}, {"port 80", "http", tcp.Addr().String(), h1}} {
		resp, err := c.client.Do(&http.Request{Method: "OPTIONS", URL: &url.URL{Scheme: c.scheme, Host: c.addr, Opaque: "*"}})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		resp.Body.Close()
		c.client.CloseIdleConnections()
		if heard.Load() != int64(i+1) {
			t.Fatalf("%s: the handler didn't hear of it", c.name)
		}
	}
}
