// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// serve runs the gate behind a real listener: plain HTTP/1.1, or TLS with
// HTTP/2. The returned client speaks to it; requests name the route in Host.
func (w *world) serve(t *testing.T, h2 bool) (*httptest.Server, *http.Client) {
	t.Helper()
	srv := httptest.NewUnstartedServer(w.g)
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = NoTimeout, NoTimeout // as midway's
	if h2 {
		srv.EnableHTTP2 = true
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	t.Cleanup(w.letGo) // before the server closes: it waits for its handlers
	return srv, srv.Client()
}

func protoName(h2 bool) string {
	if h2 {
		return "h2"
	}
	return "http1"
}

func (w *world) request(t *testing.T, srv *httptest.Server, method, host, path string, body io.Reader) *http.Request {
	t.Helper()
	r, err := http.NewRequest(method, srv.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = host
	return r
}

// Finding #73: a client that stops sending its request body is cut off
// after the read deadline instead of holding the upstream connection for as
// long as it likes; one that keeps sending, however slowly, is not.
func TestRequestBodyDeadline(t *testing.T) {
	const host = "app.midway.test"
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Methods: []string{"POST"}})
			w.g.readIdle = 150 * time.Millisecond
			srv, client := w.serve(t, h2)

			// A body that moves: ten pieces 50 ms apart, three times the
			// deadline in all.
			pr, pw := io.Pipe()
			go func() {
				for range 10 {
					pw.Write([]byte("0123456789"))
					time.Sleep(50 * time.Millisecond)
				}
				pw.Close()
			}()
			resp, err := client.Do(w.request(t, srv, "POST", host, "/up", pr))
			if err != nil {
				t.Fatalf("slow but moving upload: %v", err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || !strings.Contains(string(b), `"body":100`) {
				t.Fatalf("slow but moving upload: %d %s", resp.StatusCode, b)
			}

			// A body that stops.
			pr, pw = io.Pipe()
			defer pw.Close()
			go pw.Write([]byte("0123456789"))
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			resp, err = client.Do(w.request(t, srv, "POST", host, "/up", pr).WithContext(ctx))
			if err != nil {
				t.Fatalf("stalled upload: no answer: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusRequestTimeout {
				t.Fatalf("stalled upload: %d", resp.StatusCode)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("stalled upload held for %s", d)
			}
			if !strings.Contains(w.log.String(), "request body stalled") {
				t.Errorf("not logged:\n%s", w.log)
			}
		})
	}
}

// Finding #73: a client that stops reading the response is cut off after
// the write deadline, and the upstream connection with it.
func TestResponseWriteDeadline(t *testing.T) {
	const host = "app.midway.test"
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
			w.g.writeIdle = 200 * time.Millisecond
			srv, client := w.serve(t, h2)
			resp, err := client.Do(w.request(t, srv, "GET", host, "/big", nil))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			// Read nothing. The upstream's writes must fail soon.
			select {
			case err := <-w.bigDone:
				if err == nil {
					t.Fatal("the whole response was taken from the upstream although nobody read it")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("a client that doesn't read holds the upstream connection")
			}
			if _, err := io.Copy(io.Discard, resp.Body); err == nil {
				t.Fatal("the response ended cleanly")
			}
		})
	}
}

// A stream that the client gives up is let go when its handler is done with
// it, whether the gate answered the request by itself or was asking an
// upstream: a few bytes bring a trailer list of tens of kilobytes, and none
// of it is kept until some deadline.
func TestStreamsGivenUpAreLetGo(t *testing.T) {
	const host, requests, atOnce = "app.midway.test", 4000, 20
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	srv, _ := w.serve(t, true)
	heap := func() int {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int(m.HeapAlloc)
	}
	for _, name := range []string{host, "none.midway.test"} {
		c, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, ServerName: name, NextProtos: []string{"h2"}})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		go io.Copy(io.Discard, c)
		var names []byte
		for i := range 480 {
			names = append(names, byte('a'+i%26), byte('a'+i/26), ',')
		}
		// The first request puts the header field into the connection's table
		// (RFC 7541, section 6.2.1). In the others it is one byte.
		trailer := "\x40\x07trailer" + string(binary.AppendUvarint([]byte{127}, uint64(len(names)-127))) + string(names)
		before := heap()
		send := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
		for i := range requests {
			// HEADERS, whole: GET, https, "/" and the host. Then RST_STREAM.
			h := "\x82\x87\x84\x01" + string(rune(len(name))) + name + trailer
			trailer = "\xbe"
			send = append(send, 0, byte(len(h)>>8), byte(len(h)), 1, 5)
			send = append(binary.BigEndian.AppendUint32(send, uint32(2*i+1)), h...)
			send = append(send, 0, 0, 4, 3, 0)
			send = append(binary.BigEndian.AppendUint32(send, uint32(2*i+1)), 0, 0, 0, 8)
			if i%atOnce == atOnce-1 {
				if _, err := c.Write(send); err != nil {
					t.Fatalf("%s, after %d requests: %v", name, i, err)
				}
				send = send[:0]
				time.Sleep(time.Millisecond)
			}
		}
		const most = 1 << 20
		held := heap() - before
		for end := time.Now().Add(5 * time.Second); held > most && time.Now().Before(end); held = heap() - before {
			time.Sleep(50 * time.Millisecond)
		}
		if held > most {
			t.Errorf("%s: of %d requests that were given up the gate holds %d kB", name, requests, held>>10)
		}
	}
}

// A stream that is silent for longer than the write deadline is not cut
// off: the deadline is for writes that are stuck, not for writers that have
// nothing to say.
func TestQuietStreamSurvives(t *testing.T) {
	const host = "app.midway.test"
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
			w.g.writeIdle, w.g.readIdle = 100*time.Millisecond, 100*time.Millisecond
			w.ssePause = 500 * time.Millisecond
			srv, client := w.serve(t, h2)
			resp, err := client.Do(w.request(t, srv, "GET", host, "/sse", nil))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			br := bufio.NewReader(resp.Body)
			first, err := br.ReadString('\n')
			if err != nil || first != "data: 1\n" {
				t.Fatalf("first event: %q %v", first, err)
			}
			rest, err := io.ReadAll(br)
			if err != nil || !strings.Contains(string(rest), "data: 2\n") {
				t.Fatalf("the stream was cut while it was quiet: %q %v", rest, err)
			}
		})
	}
}

// A kept connection that sat idle for longer than the write deadline still
// answers the next request: a deadline never outlives its request.
func TestKeepAliveOutlivesDeadlines(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	w.g.writeIdle, w.g.readIdle = 100*time.Millisecond, 100*time.Millisecond
	srv, client := w.serve(t, false)
	get := func(path string) (int, bool) {
		var reused bool
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }})
		resp, err := client.Do(w.request(t, srv, "GET", host, path, nil).WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, reused
	}
	if code, _ := get("/"); code != 200 {
		t.Fatalf("first request: %d", code)
	}
	for _, path := range []string{"/", "/nope/../x"} { // proxied, and answered by the gate itself
		time.Sleep(300 * time.Millisecond)
		code, reused := get(path)
		if !reused {
			t.Fatal("the connection wasn't kept, so this test shows nothing")
		}
		if want := map[string]int{"/": 200, "/nope/../x": 400}[path]; code != want {
			t.Fatalf("%s on an idle kept connection: %d", path, code)
		}
	}
}

// A visitor who takes back a request over HTTP/2 while an interim answer is on
// its way ends the request and not the gate: the server may still be writing the
// headers that the proxy clears. Without the copy it makes of them the whole
// process dies here, mostly within the first dozens of requests.
func TestInterimAnswerTakenBack(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Rate: "100000/s"})
	hints := []byte("HTTP/1.1 103 Early Hints\r\n")
	for i := range 9000 { // about as many as an answer may have
		hints = fmt.Appendf(hints, "%04x:\n", i)
	}
	answer := append(bytes.Repeat(append(hints, "\r\n"...), 20), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"...)
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		c, _, err := http.NewResponseController(rw).Hijack()
		if err != nil {
			t.Error(err)
			return true
		}
		defer c.Close()
		c.Write(answer)
		return true
	}
	srv, client := w.serve(t, true)
	client.Transport.(*http.Transport).MaxResponseHeaderBytes = 64 << 20
	var all sync.WaitGroup
	for c := range 4 {
		all.Go(func() {
			for i := range 50 {
				ctx, cancel := context.WithTimeout(t.Context(), time.Duration(1+(7*i+c)%50)*time.Millisecond)
				resp, err := client.Do(w.request(t, srv, "GET", host, "/", nil).WithContext(ctx))
				if err == nil {
					resp.Body.Close()
				}
				cancel()
			}
		})
	}
	all.Wait()
	resp, err := client.Do(w.request(t, srv, "GET", host, "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || string(b) != "ok" {
		t.Fatalf("the next request: %d %q", resp.StatusCode, b)
	}
}

// An upstream's informational response (103 Early Hints) reaches the
// client, but not with headers that set or clear cookies: the response
// filter never sees it. The answer after it still carries the gate's own
// header, which the proxy's handling of the 1xx had wiped.
func TestInformationalResponsesAreFiltered(t *testing.T) {
	const host = "app.midway.test"
	for _, h2 := range []bool{false, true} {
		w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
		srv, client := w.serve(t, h2)
		var early http.Header
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
				if code == http.StatusEarlyHints {
					early = http.Header(h).Clone()
				}
				return nil
			}})
		resp, err := client.Do(w.request(t, srv, "GET", host, "/early", nil).WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if early == nil || early.Get("Link") == "" {
			t.Fatalf("h2 %v: the 103 didn't arrive: %v", h2, early)
		}
		if early.Get("Set-Cookie") != "" || early.Get("Clear-Site-Data") != "" || early.Get("Content-Length") != "" {
			t.Fatalf("h2 %v: the 103 carried cookie headers or a length: %v", h2, early)
		}
		if resp.StatusCode != 200 || resp.Header.Get("Strict-Transport-Security") == "" {
			t.Fatalf("h2 %v: answer after the 103: %d %v", h2, resp.StatusCode, resp.Header)
		}
	}
}

// A request the gate refuses without reading its body doesn't leave the
// connection waiting for that body for ever.
func TestUnreadBodyDoesNotHoldTheConnection(t *testing.T) {
	w := newWorld(t, api.GateRoute{Host: "app.midway.test", Access: "public", Paths: []string{"/ok"}, Methods: []string{"POST"}})
	w.g.readIdle = 150 * time.Millisecond
	srv, _ := w.serve(t, false)
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "POST /elsewhere HTTP/1.1\r\nHost: app.midway.test\r\nContent-Length: 1000\r\n\r\nonly the start")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("the connection was still open after 3 s: %v (got %q)", err, b)
	}
	if !strings.HasPrefix(string(b), "HTTP/1.1 404") {
		t.Fatalf("answer: %q", b)
	}
}
