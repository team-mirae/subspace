// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

func gunzip(t *testing.T, b []byte) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("not gzip: %v (%.40q)", err, b)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("broken gzip: %v", err)
	}
	return string(out)
}

// jsonBody is n bytes of JSON-like text.
func jsonBody(n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, `{"id":%d,"title":"weekly sync","tags":["relay","gate"]},`, i)
	}
	return b.String()[:n]
}

// Finding G8: a public route with compress set gzips compressible answers
// its upstream sent plain, for clients that accept it, and only those.
func TestCompression(t *testing.T) {
	const host = "mcp.midway.test"
	w := newWorld(t,
		api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Compress: true, Rate: "10000/s"},
		api.GateRoute{Host: "plain.midway.test", Access: "public", Paths: []string{"/"}},
		api.GateRoute{Host: "cal.midway.test", Access: "user", Paths: []string{"/"}, Compress: true})
	body := jsonBody(5000)
	answer := http.Header{"Content-Type": {"application/json"}}
	status := 200
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		for k, v := range answer {
			rw.Header()[k] = v
		}
		rw.WriteHeader(status)
		if r.Method != "HEAD" && status != 204 && status != 304 {
			io.WriteString(rw, body)
		}
		return true
	}
	get := func(host, method string, hdr map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		return w.send(method, host, "/x", hdr, cookies...)
	}
	gz := map[string]string{"Accept-Encoding": "gzip, deflate, br"}

	rec := get(host, "GET", gz)
	h := rec.Result().Header
	if rec.Code != 200 || h.Get("Content-Encoding") != "gzip" || h.Get("Vary") != "Accept-Encoding" || h.Get("Content-Length") != "" {
		t.Fatalf("compressible answer: %d %v", rec.Code, h)
	}
	if gunzip(t, rec.Body.Bytes()) != body {
		t.Fatal("the body doesn't decode to what the upstream sent")
	}
	if rec.Body.Len() > len(body)/4 {
		t.Errorf("%d bytes of JSON left the gate as %d", len(body), rec.Body.Len())
	}

	// What the client says it accepts.
	for ae, want := range map[string]bool{
		"": false, "identity": false, "br": false, "gzip;q=0": false, "gzip; q=0.0, br": false, "*;q=0": false, "gzip;q=nonsense": false,
		"gzip": true, "GZIP": true, "x-gzip": true, "br, gzip;q=0.5": true, "*": true, "deflate, *;q=0.1": true, "gzip;q=1.0, identity; q=0.5": true,
		"*;q=0, gzip": true, "gzip;q=0, *": false,
	} {
		hdr := map[string]string{}
		if ae != "" {
			hdr["Accept-Encoding"] = ae
		}
		rec := get(host, "GET", hdr)
		if got := rec.Result().Header.Get("Content-Encoding") == "gzip"; got != want {
			t.Errorf("Accept-Encoding %q: compressed %v", ae, got)
		}
		if rec.Result().Header.Get("Vary") != "Accept-Encoding" {
			t.Errorf("Accept-Encoding %q: no Vary, although the answer depends on it", ae)
		}
		if !want && rec.Body.String() != body {
			t.Errorf("Accept-Encoding %q: plain body altered", ae)
		}
	}

	// What the upstream answers.
	plain := func(name string) {
		t.Helper()
		rec := get(host, "GET", gz)
		if h := rec.Result().Header; h.Get("Content-Encoding") == "gzip" || rec.Body.String() != body && status != 204 && status != 304 {
			t.Errorf("%s: compressed (%v)", name, h)
		}
	}
	for _, ct := range []string{"image/png", "font/woff2", "application/octet-stream", "text/event-stream", "text/event-stream; charset=utf-8", "application/zip", ""} {
		answer = http.Header{"Content-Type": {ct}}
		plain("type " + ct)
	}
	for _, ct := range []string{"text/html; charset=utf-8", "text/plain", "TEXT/CSS", "application/javascript", "application/xml", "application/problem+json", "image/svg+xml", " application/json ;x=y",
		"application/x-ndjson", "application/x-javascript", "application/wasm", "font/ttf", "Font/OTF", "application/vnd.ms-fontobject", "image/x-icon"} {
		answer = http.Header{"Content-Type": {ct}}
		if rec := get(host, "GET", gz); rec.Result().Header.Get("Content-Encoding") != "gzip" || gunzip(t, rec.Body.Bytes()) != body {
			t.Errorf("type %q not compressed", ct)
		}
	}
	answer = http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"br"}}
	if rec := get(host, "GET", gz); rec.Result().Header.Get("Content-Encoding") != "br" || rec.Body.String() != body || rec.Result().Header.Get("Vary") != "" {
		t.Errorf("an answer the upstream encoded itself was touched: %v", rec.Result().Header)
	}
	answer = http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"identity"}}
	plain("Content-Encoding: identity")
	answer = http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"max-age=60, no-transform"}}
	plain("no-transform")
	answer = http.Header{"Content-Type": {"application/json"}, "Content-Range": {"bytes 0-4999/9000"}}
	status = 206
	plain("a byte range")
	answer = http.Header{"Content-Type": {"application/json"}}
	for _, status = range []int{204, 304} {
		plain(fmt.Sprint("status ", status))
	}
	status = 404 // an error page is a body like any other
	if rec := get(host, "GET", gz); rec.Code != 404 || gunzip(t, rec.Body.Bytes()) != body {
		t.Errorf("a 404's body: %d %v", rec.Code, rec.Result().Header)
	}
	status = 200
	body = jsonBody(minCompress - 1)
	plain("a body under the minimum")
	body = jsonBody(5000)

	// Headers that described the plain bytes.
	answer = http.Header{"Content-Type": {"application/json"}, "Etag": {`"v1"`}, "Accept-Ranges": {"bytes"}, "Content-Md5": {"x"}, "Vary": {"Origin"}}
	rec = get(host, "GET", gz)
	h = rec.Result().Header
	if h.Get("Etag") != `W/"v1"` || h.Get("Accept-Ranges") != "" || h.Get("Content-Md5") != "" || strings.Join(h.Values("Vary"), ",") != "Origin,Accept-Encoding" {
		t.Errorf("headers of a compressed answer: %v", h)
	}
	if rec := get(host, "GET", nil); rec.Result().Header.Get("Etag") != `"v1"` || rec.Result().Header.Get("Accept-Ranges") != "bytes" {
		t.Errorf("headers of the plain answer changed: %v", rec.Result().Header)
	}
	answer = http.Header{"Content-Type": {"application/json"}, "Etag": {`W/"v1"`}, "Vary": {"origin, accept-encoding"}}
	if h := get(host, "GET", gz).Result().Header; h.Get("Etag") != `W/"v1"` || len(h.Values("Vary")) != 1 {
		t.Errorf("weak ETag or existing Vary rewritten: %v", h)
	}

	// HEAD gets the headers of the GET and no body.
	answer = http.Header{"Content-Type": {"application/json"}, "Content-Length": {"5000"}}
	rec = get(host, "HEAD", gz)
	if h := rec.Result().Header; h.Get("Content-Encoding") != "gzip" || h.Get("Content-Length") != "" || rec.Body.Len() != 0 {
		t.Errorf("HEAD: %v, %d body bytes", h, rec.Body.Len())
	}

	// Never without the route asking, and never where a session counts.
	answer = http.Header{"Content-Type": {"application/json"}}
	if rec := get("plain.midway.test", "GET", gz); rec.Result().Header.Get("Content-Encoding") != "" || rec.Result().Header.Get("Vary") != "" || rec.Body.String() != body {
		t.Errorf("a route without compress: %v", rec.Result().Header)
	}
	rec = get("cal.midway.test", "GET", gz, w.sessionFor("cal.midway.test", "alice"))
	if rec.Code != 200 || rec.Result().Header.Get("Content-Encoding") != "" || rec.Body.String() != body {
		t.Errorf("a user route was compressed: %d %v", rec.Code, rec.Result().Header)
	}
}

// A large body survives, and one of unknown length keeps streaming: every
// piece the upstream sends is readable by the client before the next.
func TestCompressionStreams(t *testing.T) {
	const host = "mcp.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Compress: true})
	big := jsonBody(3 << 20)
	next := make(chan struct{})
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/big":
			rw.Header().Set("Content-Type", "application/json")
			io.WriteString(rw, big)
		case "/stream":
			rw.Header().Set("Content-Type", "text/plain")
			for i := range 3 {
				fmt.Fprintf(rw, "line %d\n", i)
				rw.(http.Flusher).Flush()
				<-next // wait until the client has read it
			}
		case "/cut":
			rw.Header().Set("Content-Type", "text/plain")
			rw.Header().Set("Content-Length", "100000")
			io.WriteString(rw, strings.Repeat("x", 50000))
			panic(http.ErrAbortHandler)
		default:
			return false
		}
		return true
	}
	for _, h2 := range []bool{false, true} {
		srv, client := w.serve(t, h2)
		do := func(path string) *http.Response {
			req := w.request(t, srv, "GET", host, path, nil)
			req.Header.Set("Accept-Encoding", "gzip") // set by hand: the client then leaves the decoding to us
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Header.Get("Content-Encoding") != "gzip" {
				t.Fatalf("%s %s: not compressed: %v", protoName(h2), path, resp.Header)
			}
			return resp
		}
		resp := do("/big")
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || gunzip(t, raw) != big {
			t.Fatalf("%s: 3 MiB body: %v", protoName(h2), err)
		}
		if len(raw) > len(big)/10 {
			t.Errorf("%s: %d bytes left the gate as %d", protoName(h2), len(big), len(raw))
		}

		resp = do("/stream")
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(zr)
		for i := range 3 {
			line := make(chan string, 1)
			go func() {
				s, _ := br.ReadString('\n')
				line <- s
			}()
			select {
			case got := <-line:
				if got != fmt.Sprintf("line %d\n", i) {
					t.Fatalf("%s: stream line %d: %q", protoName(h2), i, got)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("%s: line %d was held back until more arrived", protoName(h2), i)
			}
			next <- struct{}{}
		}
		resp.Body.Close()

		// A body the upstream didn't finish doesn't end as a complete gzip
		// stream.
		resp = do("/cut")
		raw, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		if err == nil {
			if zr, zerr := gzip.NewReader(bytes.NewReader(raw)); zerr == nil {
				if _, zerr = io.ReadAll(zr); zerr == nil {
					t.Fatalf("%s: a cut body arrived as a complete one", protoName(h2))
				}
			}
		}
	}
}
