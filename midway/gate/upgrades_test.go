// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// echoUpgrades makes the world's upstream accept upgrade requests and echo
// what it then receives. The counters are connections opened and ended.
func (w *world) echoUpgrades() (opened, ended *atomic.Int64) {
	opened, ended = new(atomic.Int64), new(atomic.Int64)
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Upgrade") == "" {
			return false
		}
		c, brw, err := rw.(http.Hijacker).Hijack()
		if err != nil {
			return true
		}
		defer c.Close()
		opened.Add(1)
		defer ended.Add(1)
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		brw.Flush()
		io.Copy(c, brw)
		return true
	}
	return opened, ended
}

// upgraded is the client's end of an upgraded connection through the gate.
type upgraded struct {
	t  *testing.T
	c  net.Conn
	br *bufio.Reader
}

// upgrade opens one; it fails the test unless the gate answers 101.
func (w *world) upgrade(t *testing.T, srv *httptest.Server, host string, cookies ...*http.Cookie) *upgraded {
	t.Helper()
	u, status := w.tryUpgrade(t, srv, host, cookies...)
	if !strings.HasPrefix(status, "HTTP/1.1 101") {
		t.Fatalf("upgrade on %s: %q", host, status)
	}
	return u
}

func (w *world) tryUpgrade(t *testing.T, srv *httptest.Server, host string, cookies ...*http.Cookie) (*upgraded, string) {
	t.Helper()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	req := "GET /ws HTTP/1.1\r\nHost: " + host + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	for _, ck := range cookies {
		req += "Cookie: " + ck.String() + "\r\n"
	}
	io.WriteString(c, req+"\r\n")
	u := &upgraded{t: t, c: c, br: bufio.NewReader(c)}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	status, _ := u.br.ReadString('\n')
	for {
		line, err := u.br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	return u, status
}

// echo sends a line and expects it back: the connection is open.
func (u *upgraded) echo(msg string) {
	u.t.Helper()
	u.c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(u.c, msg+"\n"); err != nil {
		u.t.Fatalf("the upgraded connection is closed: %v", err)
	}
	if got, err := u.br.ReadString('\n'); err != nil || got != msg+"\n" {
		u.t.Fatalf("echo of %q: %q %v", msg, got, err)
	}
}

// closes reports whether the gate closes the connection within d.
func (u *upgraded) closes(d time.Duration) bool {
	u.c.SetReadDeadline(time.Now().Add(d))
	_, err := u.br.ReadByte()
	return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
}

// Finding #91: an upgraded connection ends when the route it was admitted
// on is removed or changes what it admits, and not otherwise.
func TestUpgradedConnectionEndsWithRoute(t *testing.T) {
	const host = "ws.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}},
		api.GateRoute{Host: "other.midway.test", Access: "public", Paths: []string{"/"}})
	opened, ended := w.echoUpgrades()
	srv, _ := w.serve(t, false)
	original := w.cfg.Routes[0]

	u := w.upgrade(t, srv, host)
	u.echo("hello")
	// Changes that don't concern an open connection leave it alone.
	w.cfg.Version++
	w.cfg.Routes[0].Rate, w.cfg.Routes[0].Jail, w.cfg.Routes[0].BodyLimit = "7/s", "9/1m", 4096
	w.cfg.Routes[1].Paths = []string{"/elsewhere"}
	w.refresh(t)
	w.refresh(t)
	u.echo("still here")
	if u.closes(200 * time.Millisecond) {
		t.Fatal("closed by a change of rate, jail and body limit")
	}

	for name, change := range map[string]func(){
		"the paths change":        func() { w.cfg.Routes[0].Paths = []string{"/only"} },
		"the access mode changes": func() { w.cfg.Routes[0].Access = "user" },
		"the methods change":      func() { w.cfg.Routes[0].Methods = []string{"GET", "POST"} },
		"the route is removed":    func() { w.cfg.Routes = w.cfg.Routes[1:] },
		"the rules stop parsing":  func() { w.cfg.Routes[0].Rate = "lots" },
		"the target changes":      func() { w.point(0, newTarget(t, nil)) },
	} {
		w.cfg.Routes = []api.GateRoute{original, w.cfg.Routes[len(w.cfg.Routes)-1]}
		w.refresh(t)
		u := w.upgrade(t, srv, host)
		u.echo("before")
		before := ended.Load()
		change()
		w.refresh(t)
		if !u.closes(3 * time.Second) {
			t.Errorf("still open after %s", name)
		}
		eventually(t, "the upstream's end closes after "+name, func() bool { return ended.Load() > before })
	}
	// A closed connection's upstream end, and its exchange leaving the
	// registry, follow the client's end from other goroutines: wait for
	// them rather than look once (under load the registry was looked at
	// before the last exchange had removed itself).
	eventually(t, "every upstream end closes", func() bool { return opened.Load() == ended.Load() })
	if !strings.Contains(w.log.String(), "open requests ended") {
		t.Errorf("not logged:\n%s", w.log)
	}
	eventually(t, "every closed connection leaves the registry", func() bool {
		w.g.upgrades.mu.Lock()
		defer w.g.upgrades.mu.Unlock()
		return len(w.g.upgrades.open) == 0
	})
}

// A request the upstream has not answered yet ends with its route too (a
// long poll would otherwise be answered whenever the upstream liked, to
// someone the route no longer admits), and one on a route that changed
// nothing it was admitted by is left alone.
func TestPlainRequestEndsWithRoute(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	done := make(chan int)
	go func() { done <- w.do("GET", host, "/hold", nil, "").Code }()
	eventually(t, "the request reaches the upstream", func() bool { return w.held.Load() == 1 })
	w.cfg.Version++
	w.cfg.Routes[0].Rate = "7/s"
	w.refresh(t)
	select {
	case code := <-done:
		t.Fatalf("ended by a change of rate: %d", code)
	case <-time.After(100 * time.Millisecond):
	}
	w.cfg.Version++
	w.cfg.Routes = nil
	w.refresh(t)
	select {
	case code := <-done:
		if code != http.StatusServiceUnavailable {
			t.Fatalf("a request in flight when its route was removed: %d, want 503", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a request in flight when its route was removed is still waiting")
	}
	w.letGo()
	if rec := w.do("GET", host, "/", nil, ""); rec.Code != 404 {
		t.Fatalf("a new request for the removed route: %d", rec.Code)
	}
}

// tickAnswer makes /stream an event stream that sends an event every
// 20 ms for as long as the request lives (an MCP streamable-HTTP GET
// stream, any page's event source).
func tickAnswer(rw http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/stream" {
		return false
	}
	rw.Header().Set("Content-Type", "text/event-stream")
	for {
		if _, err := io.WriteString(rw, "data: tick\n\n"); err != nil {
			return true
		}
		rw.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			return true
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Round 10: a response that streams without an upgrade (server-sent
// events, a chunked body, a long poll) went on after the session that
// opened it, after its route was removed and after the configuration
// lease, each of which ended a WebSocket. It ends with each of them, on
// HTTP/1.1 and HTTP/2.
func TestStreamEndsWithSessionRouteAndLease(t *testing.T) {
	const host = "app.midway.test"
	for name, end := range map[string]func(t *testing.T, w *world){
		"the session": func(t *testing.T, w *world) {}, // its clock runs by itself
		"the route": func(t *testing.T, w *world) {
			w.cfg.Version++
			w.cfg.Routes = nil
			w.refresh(t)
		},
		"the lease": func(t *testing.T, w *world) {
			w.cfg.Version++
			w.cfg.LeaseExpires = time.Now().Add(100 * time.Millisecond)
			w.refresh(t)
		},
	} {
		for _, h2 := range []bool{false, true} {
			t.Run(name+"/"+protoName(h2), func(t *testing.T) {
				w := newWorld(t, api.GateRoute{Host: host, Access: "user", Paths: []string{"/"}})
				w.g.now = time.Now // the session's and the lease's clocks are real timers
				w.cfg.LeaseExpires = time.Now().Add(time.Hour)
				w.cfg.Version++
				w.refresh(t)
				w.answer = tickAnswer
				srv, client := w.serve(t, h2)
				exp := time.Now().Add(time.Hour)
				if name == "the session" {
					exp = time.Now().Add(300 * time.Millisecond)
				}
				req := w.request(t, srv, "GET", host, "/stream", nil)
				req.AddCookie(&http.Cookie{Name: sessionCookie, Value: w.g.signSession(session{Sub: "u1", Name: "alice", Aud: host, Exp: exp})})
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != 200 {
					t.Fatalf("status %d", resp.StatusCode)
				}
				br := bufio.NewReader(resp.Body)
				if l, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(l, "data:") {
					t.Fatalf("first event: %q %v", l, err)
				}
				end(t, w)
				over := make(chan struct{})
				go func() {
					defer close(over)
					for {
						if _, err := br.ReadString('\n'); err != nil {
							return
						}
					}
				}()
				select {
				case <-over:
				case <-time.After(3 * time.Second):
					t.Fatalf("the stream still delivers 3 s after %s ended", name)
				}
				eventually(t, "the stream leaves the registry", func() bool {
					w.g.upgrades.mu.Lock()
					defer w.g.upgrades.mu.Unlock()
					return len(w.g.upgrades.open) == 0
				})
			})
		}
	}
}

// A server that stops waits for the requests in progress, but not for an
// event stream that a page listens to: that never finishes. One that begins
// while it stops ends too.
func TestStopEndsEventStreams(t *testing.T) {
	const host = "app.midway.test"
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
			late := make(chan struct{})
			w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
				if r.URL.RawQuery == "late" {
					<-late
				}
				return tickAnswer(rw, r)
			}
			srv, client := w.serve(t, h2)
			srv.Config.RegisterOnShutdown(w.g.EndStreams)
			visit, leave := context.WithCancel(context.Background())
			defer leave()
			resp, err := client.Do(w.request(t, srv, "GET", host, "/stream", nil).WithContext(visit))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if l, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || !strings.HasPrefix(l, "data:") {
				t.Fatalf("first event: %q %v", l, err)
			}
			go func() { // its answer begins when the server is stopping
				if resp, err := client.Do(w.request(t, srv, "GET", host, "/stream?late", nil).WithContext(visit)); err == nil {
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			}()
			eventually(t, "both requests are being served", func() bool {
				w.g.upgrades.mu.Lock()
				defer w.g.upgrades.mu.Unlock()
				return len(w.g.upgrades.open) == 2
			})
			time.AfterFunc(200*time.Millisecond, func() { close(late) })
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := srv.Config.Shutdown(ctx); err != nil {
				t.Fatalf("still not stopped after %v: %v", time.Since(start).Round(time.Millisecond), err)
			}
		})
	}
}

// A stream of events that answers a POST (the result of a tool call) has an
// end, and the server that stops waits for it.
func TestStopLetsAnsweredCallsFinish(t *testing.T) {
	const host, answer = "app.midway.test", "data: working\n\ndata: result\n\n"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Methods: []string{"POST"}})
	stopping := make(chan struct{})
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		first, rest, _ := strings.Cut(answer, "\n\n")
		rw.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(rw, first+"\n\n")
		rw.(http.Flusher).Flush()
		<-stopping
		time.Sleep(200 * time.Millisecond)
		io.WriteString(rw, rest)
		return true
	}
	srv, client := w.serve(t, true)
	srv.Config.RegisterOnShutdown(func() { w.g.EndStreams(); close(stopping) })
	resp, err := client.Do(w.request(t, srv, "POST", host, "/call", strings.NewReader("{}")))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- srv.Config.Shutdown(ctx) }()
	if b, err := io.ReadAll(resp.Body); err != nil || string(b) != answer {
		t.Errorf("the answer arrived as %q, %v, want %q", b, err, answer)
	}
	if err := <-stopped; err != nil {
		t.Errorf("stopping: %v", err)
	}
}

// Finding #91: an upgraded connection on a user route ends with the session
// that opened it, not whenever the page lets go of it.
func TestUpgradedConnectionEndsWithSession(t *testing.T) {
	const host = "cal.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "user", Paths: []string{"/"}},
		api.GateRoute{Host: "pub.midway.test", Access: "public", Paths: []string{"/"}})
	w.g.now = time.Now
	w.cfg.LeaseExpires = time.Now().Add(time.Hour)
	w.refresh(t)
	w.echoUpgrades()
	srv, _ := w.serve(t, false)
	if _, status := w.tryUpgrade(t, srv, host); !strings.HasPrefix(status, "HTTP/1.1 401") {
		t.Fatalf("upgrade without a session: %q", status)
	}
	sess := &http.Cookie{Name: sessionCookie, Value: w.g.signSession(session{Sub: "u1", Name: "alice", Aud: host, Exp: time.Now().Add(600 * time.Millisecond)})}
	start := time.Now()
	u := w.upgrade(t, srv, host, sess)
	pub := w.upgrade(t, srv, "pub.midway.test")
	u.echo("in session")
	if u.closes(200 * time.Millisecond) {
		t.Fatalf("closed %s into a 600 ms session", time.Since(start))
	}
	if !u.closes(3 * time.Second) {
		t.Fatal("still open after its session ended")
	}
	if d := time.Since(start); d < 550*time.Millisecond {
		t.Fatalf("closed after %s, before the session ended", d)
	}
	pub.echo("no session to end")
}

// Finding #91: when the gate's lease on its configuration runs out it
// refuses every request, and open upgraded connections end too.
func TestUpgradedConnectionEndsWithLease(t *testing.T) {
	const host = "ws.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	w.g.now = time.Now
	w.cfg.LeaseExpires = time.Now().Add(600 * time.Millisecond)
	w.refresh(t)
	w.echoUpgrades()
	srv, _ := w.serve(t, false)
	u := w.upgrade(t, srv, host)
	u.echo("leased")
	// A newer configuration extends the lease, and the connection with it.
	w.cfg.Version++
	w.cfg.LeaseExpires = time.Now().Add(1200 * time.Millisecond)
	w.refresh(t)
	if u.closes(900 * time.Millisecond) {
		t.Fatal("closed at the end of a lease that was extended")
	}
	if !u.closes(3 * time.Second) {
		t.Fatal("still open after the lease ended")
	}
	if _, status := w.tryUpgrade(t, srv, host); !strings.HasPrefix(status, "HTTP/1.1 503") {
		t.Fatalf("upgrade after the lease ended: %q", status)
	}
}

// Round-7 #208: deleting a node revokes its certificates, which changes
// the configuration every route is served from. An upgraded connection to
// an https target stays open through that unless the certificate its
// target presented is among the newly revoked; then it ends, and the
// target is refused from then on.
func TestUpgradedConnectionSurvivesOtherRevocations(t *testing.T) {
	const host = "ws.midway.test"
	ca := newMeshCA(t)
	cert := ca.leaf(t, 0xbeef42, time.Now().Add(time.Hour), fqdn)
	var opened, ended atomic.Int64
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		c, brw, err := rw.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		opened.Add(1)
		defer ended.Add(1)
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		brw.Flush()
		io.Copy(c, brw)
	}))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	up.StartTLS()
	t.Cleanup(up.Close)

	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	ap := netip.MustParseAddrPort(up.Listener.Addr().String())
	w.cfg.MeshRoot = ca.der
	w.cfg.Routes[0].TargetIP, w.cfg.Routes[0].TargetPort, w.cfg.Routes[0].UpstreamScheme = ap.Addr(), ap.Port(), "https"
	w.refresh(t)
	srv, _ := w.serve(t, false)

	u := w.upgrade(t, srv, host)
	u.echo("hello")
	// Other nodes are deleted, one after the other.
	for _, revoked := range [][]string{{"abc123"}, {"abc123", "DEF456"}, {"def456"}} {
		w.cfg.Version++
		w.cfg.RevokedSerials = revoked
		w.refresh(t)
		u.echo("still here")
	}
	if u.closes(200 * time.Millisecond) {
		t.Fatal("closed by the revocation of another certificate")
	}
	if strings.Contains(w.log.String(), "open requests ended") {
		t.Fatalf("closed by the revocation of another certificate:\n%s", w.log)
	}
	// A second connection, while the first is open, is checked against the
	// list as it is now.
	v := w.upgrade(t, srv, host)
	v.echo("second")

	// The target's own certificate is revoked.
	before := ended.Load()
	w.cfg.Version++
	w.cfg.RevokedSerials = []string{"def456", "BEEF42"}
	w.refresh(t)
	if !u.closes(3*time.Second) || !v.closes(3*time.Second) {
		t.Fatal("still open after the target's certificate was revoked")
	}
	eventually(t, "the target's end closes", func() bool { return ended.Load() == before+2 })
	if _, status := w.tryUpgrade(t, srv, host); !strings.HasPrefix(status, "HTTP/1.1 502") {
		t.Fatalf("upgrade to a target whose certificate is revoked: %q", status)
	}
	if opened.Load() != 2 {
		t.Fatalf("%d upgraded connections reached the target, want 2", opened.Load())
	}
}
