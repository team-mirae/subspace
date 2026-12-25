// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// What looks like a target with few workers and isn't one: an application that
// takes its time, a visitor who does, a SYN that was lost. The gate goes on
// keeping the connections of a page for the next one.
func TestSlowAnswerIsNotFewWorkers(t *testing.T) {
	const host, parts = "app.midway.test", 40
	for name, slow := range map[string]func(t *testing.T, w *world, page func() int64){
		"an answer that takes 1.1 s": func(t *testing.T, w *world, page func() int64) {
			page()
			w.do("GET", host, "/slow", nil, "")
		},
		"a first answer that takes 1.1 s": func(t *testing.T, w *world, page func() int64) {
			w.do("GET", host, "/slow", nil, "")
			page()
		},
		"a body that takes 1.1 s to come": func(t *testing.T, w *world, page func() int64) {
			srv, client := w.serve(t, true)
			body, send := io.Pipe()
			time.AfterFunc(1100*time.Millisecond, func() { send.Close() })
			resp, err := client.Do(w.request(t, srv, "POST", host, "/", body))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
		},
		"a connection that takes 1.02 s to open": func(t *testing.T, w *world, page func() int64) {
			up := w.g.routes[host].up
			connect := up.connect
			up.connect = func(ctx context.Context, network, addr string) (net.Conn, error) {
				time.Sleep(1020 * time.Millisecond)
				return connect(ctx, network, addr)
			}
			w.do("GET", host, "/", nil, "")
			up.connect = connect
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Methods: []string{"GET", "POST"}, Rate: "10000/s"})
			tg := newTarget(t, nil)
			tg.srv.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if io.Copy(io.Discard, r.Body); r.URL.Path == "/slow" {
					time.Sleep(1100 * time.Millisecond)
				}
				time.Sleep(5 * time.Millisecond)
			})
			w.point(0, tg)
			w.refresh(t)
			page := func() int64 { // the connections it opens
				before := tg.conns.Load()
				var wg sync.WaitGroup
				for range parts {
					wg.Go(func() { w.do("GET", host, "/", nil, "") })
				}
				wg.Wait()
				return tg.conns.Load() - before
			}
			slow(t, w, page)
			page()
			if n := page(); n > parts-fewIdle-1 {
				t.Errorf("the second page after it opened %d connections", n)
			}
		})
	}
}

// crewTarget is a target that has a worker for each of crew connections, as
// long as the connection lasts, and takes no other. Its application takes its
// time for an answer. The test starts it.
func crewTarget(t *testing.T, crew int, takes time.Duration) *target {
	free := make(chan struct{}, crew)
	for range crew {
		free <- struct{}{}
	}
	tg := &target{srv: httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		time.Sleep(takes)
		io.WriteString(rw, "ok")
	}))}
	tg.srv.Listener = workers{tg.srv.Listener, free}
	tg.srv.Config.IdleTimeout = 8 * time.Second
	t.Cleanup(tg.srv.Close)
	return tg
}

// pageOf asks for host's page as often as it has parts, all at once, and
// returns how many of them failed.
func pageOf(w *world, host string, parts int) int {
	codes := make(chan int, parts)
	for range parts {
		go func() { codes <- w.do("GET", host, "/", nil, "").Code }()
	}
	bad := 0
	for range parts {
		if <-codes != http.StatusOK {
			bad++
		}
	}
	return bad
}

// atMost is a listener for a target that has room for so many connections and
// closes any other at once.
type atMost struct {
	net.Listener
	room chan struct{}
}

func (l atMost) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.room <- struct{}{}:
			return &workerConn{c, sync.OnceFunc(func() { <-l.room })}, nil
		default:
			c.Close()
		}
	}
}

// A target that turns connections away while it is full has room for a page
// through one route after a page through another: 16 connections of the one and
// 40 of the other fit, 40 and 40 don't.
func TestTargetThatTurnsAway(t *testing.T) {
	const parts = 40
	ca := newMeshCA(t)
	cert := ca.leaf(t, 2, time.Now().Add(time.Hour), fqdn)
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			tg := &target{srv: httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				time.Sleep(5 * time.Millisecond)
				io.WriteString(rw, "ok")
			}))}
			tg.srv.Listener = atMost{tg.srv.Listener, make(chan struct{}, 60)}
			if t.Cleanup(tg.srv.Close); scheme == "https" {
				tg.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
				tg.srv.StartTLS()
			} else {
				tg.srv.Start()
			}
			w := newWorld(t, api.GateRoute{Host: "app0.midway.test", Access: "public", Paths: []string{"/"}, Rate: "10000/s"},
				api.GateRoute{Host: "app1.midway.test", Access: "public", Paths: []string{"/"}, Rate: "10000/s"})
			w.cfg.MeshRoot = ca.der
			w.point(0, tg)
			w.point(1, tg)
			w.refresh(t)
			var failed []int
			for i := range 8 {
				failed = append(failed, pageOf(w, fmt.Sprintf("app%d.midway.test", i%2), parts))
				time.Sleep(100 * time.Millisecond)
			}
			// The first page of the second route finds the target full. Some of
			// its own connections may still stay for the page after it.
			for _, n := range failed[4:] {
				if n > 0 {
					t.Errorf("parts that failed, page by page: %v", failed)
					break
				}
			}
		})
	}
}

// An upload that is larger than what the target's host takes in before the
// target has a worker for it doesn't wait until the target gives up on the idle
// connections of another route.
func TestUploadToTargetWithoutWorker(t *testing.T) {
	const crew = 25
	tg := crewTarget(t, crew, 2*time.Millisecond)
	tg.srv.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		time.Sleep(5 * time.Millisecond)
		fmt.Fprint(rw, n)
	})
	tg.srv.Start()
	route := func(host string) api.GateRoute {
		return api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Methods: []string{"GET", "POST"}, BodyLimit: 32 << 20, Rate: "10000/s"}
	}
	w := newWorld(t, route("app.midway.test"), route("other.midway.test"))
	w.point(0, tg)
	w.point(1, tg)
	w.refresh(t)
	if bad := pageOf(w, "app.midway.test", crew); bad != 0 {
		t.Fatalf("%d parts failed", bad)
	}
	srv, client := w.serve(t, true)
	start := time.Now()
	resp, err := client.Do(w.request(t, srv, "POST", "other.midway.test", "/", bytes.NewReader(make([]byte, 16<<20))))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got, _ := io.ReadAll(resp.Body); string(got) != fmt.Sprint(16<<20) {
		t.Errorf("status %d, %q", resp.StatusCode, got)
	}
	if took := time.Since(start); took > 4*time.Second {
		t.Errorf("the upload took %v", took.Round(time.Millisecond))
	}
}

// A connection that was dialed for a request which found another one meanwhile
// goes to the pool. If the target had no worker for it, the request that gets it
// from there waits as one on a new connection does.
func TestSpareConnectionsWithoutWorker(t *testing.T) {
	const host = "app.midway.test"
	tg := crewTarget(t, 20, 2*time.Millisecond)
	tg.srv.Start()
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Rate: "10000/s"})
	w.point(0, tg)
	w.refresh(t)
	up := w.g.routes[host].up
	connect := up.connect
	up.connect = func(ctx context.Context, network, addr string) (net.Conn, error) {
		time.Sleep(50 * time.Millisecond) // the way through the mesh and back
		return connect(ctx, network, addr)
	}
	for i, parts := range []int{5, 30, 30, 30, 30} {
		start := time.Now()
		var wg sync.WaitGroup
		for range parts {
			wg.Go(func() { w.do("GET", host, "/", nil, "") })
		}
		wg.Wait()
		if took := time.Since(start); took > 4*time.Second {
			t.Errorf("page %d took %v", i+1, took.Round(time.Millisecond))
		}
		time.Sleep(150 * time.Millisecond) // until the connections still being dialed are in the pool
	}
}

// An application that takes 300 ms, with fewer workers than a page has parts:
// no page waits until the target gives up on the gate's idle connections.
func TestFewWorkersAndASlowApplication(t *testing.T) {
	const host, parts = "app.midway.test", 40
	tg := crewTarget(t, 25, 300*time.Millisecond)
	tg.srv.Start()
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Rate: "10000/s"})
	w.point(0, tg)
	w.refresh(t)
	for i := range 3 {
		start := time.Now()
		var wg sync.WaitGroup
		for range parts {
			wg.Go(func() { w.do("GET", host, "/", nil, "") })
		}
		wg.Wait()
		if took := time.Since(start); took > 4*time.Second {
			t.Errorf("page %d took %v", i+1, took.Round(time.Millisecond))
		}
	}
}

// A handshake that has come to its end tells that the target has a worker for
// the connection: the application may take its time.
func TestSlowApplicationBehindTLS(t *testing.T) {
	const host, parts = "app.midway.test", 40
	ca := newMeshCA(t)
	cert := ca.leaf(t, 2, time.Now().Add(time.Hour), fqdn)
	tg := newTarget(t, &cert)
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	w.cfg.MeshRoot = ca.der
	w.point(0, tg)
	w.refresh(t)
	var wg sync.WaitGroup
	for range parts {
		wg.Go(func() { w.do("GET", host, "/hold", nil, "") })
	}
	eventually(t, "the application has every request", func() bool { return tg.holding.Load() == parts })
	time.Sleep(slowAnswer + promptly)
	up := w.g.routes[host].up
	if held, few := up.held.Load(), up.few.Load() != nil; held != parts || few {
		t.Errorf("%d connections of %d count as answered, few workers: %v", held, parts, few)
	}
	close(tg.release)
	wg.Wait()
}

// What a request that waits on a new connection is taken to wait for.
func TestMakeRoomFor(t *testing.T) {
	const host = "app.midway.test"
	ago := func(d time.Duration) int64 { return sinceStart(time.Now().Add(-d)) }
	for _, c := range []struct {
		name  string
		set   func(up *upstream)
		again time.Duration
		few   bool
	}{
		{"a worker", func(up *upstream) { up.first.Store(ago(time.Second)); up.newest.Store(ago(time.Second)) }, slowAnswer, true},
		{"the application, which has its request: a later connection was answered", func(up *upstream) { up.newest.Store(ago(500 * time.Millisecond)) }, 0, false},
		{"a busy target: another connection was answered just now", func(up *upstream) { up.first.Store(ago(0)) }, promptly, false},
		{"a local port", func(up *upstream) { up.noPort.Store(&noPort{at: time.Now(), err: errors.New("none")}) }, promptly, false},
	} {
		w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
		up := w.g.routes[host].up
		c.set(up)
		again := w.g.makeRoomFor(&upstreamConn{up: up, opened: time.Now().Add(-slowAnswer)})
		if few := up.few.Load() != nil; again != c.again || few != c.few {
			t.Errorf("%s: looks again after %v and counts as few workers: %v; want %v, %v", c.name, again, few, c.again, c.few)
		}
	}
}

// A target that counts as one with few workers and then answers on more
// connections at once than it had then has more.
func TestFewWorkersTakenBack(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Rate: "10000/s"})
	up := w.g.routes[host].up
	for _, held := range []int32{1000, 2} {
		up.few.Store(&fewWorkers{at: time.Now(), held: held})
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() { w.do("GET", host, "/", nil, "") })
		}
		wg.Wait()
		if few := up.few.Load() != nil; few != (held == 1000) {
			t.Errorf("held %d then, 10 now: few workers %v", held, few)
		}
		w.g.routes[host].up.closeIdle()
	}
}

// A visitor who is done sending on an upgraded connection still gets what the
// target has to say.
func TestUpgradedConnectionClosedOneWay(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		c, brw, err := rw.(http.Hijacker).Hijack()
		if err != nil {
			return true
		}
		defer c.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		brw.Flush()
		all, _ := io.ReadAll(brw)
		time.Sleep(50 * time.Millisecond)
		fmt.Fprintf(c, "%d bytes\n", len(all))
		return true
	}
	srv := httptest.NewServer(w.g)
	defer srv.Close()
	u := w.upgrade(t, srv, host)
	io.WriteString(u.c, "hello")
	u.c.(*net.TCPConn).CloseWrite()
	if got, err := u.br.ReadString('\n'); err != nil || got != "5 bytes\n" {
		t.Errorf("after the visitor was done: %q, %v", got, err)
	}
}
