// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

const packed = "packed.midway.test" // a route with compress set

// packedWorld is a gate with that route. Its upstream answers /text/N with N
// bytes of JSON that compress well and /noise/N with N that don't, both with
// their length and the headers that describe the plain bytes; /flow with a
// line at a time, no length and no end; /cut with less than it announced;
// /304 with that status.
func packedWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t, api.GateRoute{Host: packed, Access: "public", Paths: []string{"/"}, Compress: true, Rate: "100000/s"})
	random := make([]byte, 4<<20)
	r := rand.New(rand.NewPCG(1, 2))
	for i := range random {
		random[i] = byte(r.Uint32())
	}
	text, noise := jsonBody(4<<20), string(random)
	w.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		h := rw.Header()
		h.Set("Content-Type", "application/json")
		var n int
		switch {
		case r.URL.Path == "/flow":
			for r.Context().Err() == nil {
				io.WriteString(rw, "tick\n")
				rw.(http.Flusher).Flush()
				time.Sleep(5 * time.Millisecond)
			}
		case r.URL.Path == "/cut":
			h.Set("Content-Length", "3000000")
			io.WriteString(rw, text[:1<<20])
			panic(http.ErrAbortHandler)
		case r.URL.Path == "/304":
			rw.WriteHeader(http.StatusNotModified)
		default:
			body := text
			if _, err := fmt.Sscanf(r.URL.Path, "/noise/%d", &n); err == nil {
				body = noise
			} else if _, err := fmt.Sscanf(r.URL.Path, "/text/%d", &n); err != nil {
				return false
			}
			h.Set("Content-Length", fmt.Sprint(n))
			h.Set("Etag", `"v1"`)
			h.Set("Accept-Ranges", "bytes")
			h.Set("Content-Digest", "sha-256=:x:")
			if r.Method != http.MethodHead {
				io.WriteString(rw, body[:n])
			}
		}
		return true
	}
	return w
}

// budget is what the gate's answers hold for being compressed, and for how
// many clients and sites.
func (w *world) budget() (held int64, clients, sites int) {
	b := &w.g.gzip
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.held, len(b.bySource), len(b.bySite)
}

// untaken is a ResponseWriter whose client takes nothing until let.
type untaken struct {
	h    http.Header
	full chan struct{} // closed at the first write
	once sync.Once
	let  <-chan struct{}
}

func (u *untaken) Header() http.Header { return u.h }
func (u *untaken) WriteHeader(int)     {}
func (u *untaken) Write(p []byte) (int, error) {
	u.once.Do(func() { close(u.full) })
	<-u.let
	return len(p), nil
}

// holder sends requests whose answers are not taken until letGo.
type holder struct {
	w    *world
	let  chan struct{}
	once sync.Once
	wg   sync.WaitGroup
}

func (w *world) holder(t *testing.T) *holder {
	h := &holder{w: w, let: make(chan struct{})}
	t.Cleanup(h.letGo)
	return h
}

// letGo has the answers taken, and returns when they all have ended.
func (h *holder) letGo() {
	h.once.Do(func() { close(h.let) })
	h.wg.Wait()
}

// hold sends n requests for path from an address, one after the other, each
// when the answer before it is waiting to be taken, and returns how many of
// the answers are compressed.
func (h *holder) hold(n int, from, path, accept string) (compressed int) {
	for range n {
		u := &untaken{h: http.Header{}, full: make(chan struct{}), let: h.let}
		r := httptest.NewRequest("GET", "https://"+packed+path, nil)
		r.RemoteAddr = from
		r.Header.Set("Accept-Encoding", accept)
		h.wg.Go(func() { h.w.g.ServeHTTP(u, r) })
		<-u.full
		if u.h.Get("Content-Encoding") == "gzip" {
			compressed++
		}
	}
	return compressed
}

// Answers that are compressed and not taken have a bound in all, and each
// client and each site a share of it, so that one with many of them leaves
// compression to the others. What they had comes back when they end.
func TestCompressMemoryIsShared(t *testing.T) {
	w := packedWorld(t)
	w.g.SetCompressMemory(16 * gzipMemory) // 8 answers for a client, 12 for a site
	h := w.holder(t)
	const path = "/text/3000000" // more than is compressed ahead
	compressed := func(from string) bool {
		rec := w.doFrom(from, "GET", packed, "/text/5000", map[string]string{"Accept-Encoding": "gzip"}, "")
		return rec.Code == 200 && rec.Result().Header.Get("Content-Encoding") == "gzip"
	}
	for _, c := range []struct {
		from string
		want int
	}{
		{"198.51.100.1:1", 8}, {"198.51.100.2:1", 4}, {"198.51.100.3:1", 0}, // the /24 has its share
	} {
		if n := h.hold(20, c.from, path, "gzip"); n != c.want {
			t.Fatalf("%s: %d of 20 answers held are compressed, want %d", c.from, n, c.want)
		}
	}
	if !compressed("203.0.113.7:1") || !compressed("[2001:db8:1::1]:1") {
		t.Fatal("others hold many answers, and this client's is not compressed")
	}
	if n := h.hold(20, "[2001:db8::1]:1", path, "gzip"); n != 4 {
		t.Fatalf("%d compressed in the end, where there was room for 4", n)
	}
	if held, clients, sites := w.budget(); held != 16*gzipMemory || clients != 3 || sites != 2 || compressed("203.0.113.7:1") {
		t.Fatalf("%d answers for %d clients on %d sites, and there should be no room for more", held/gzipMemory, clients, sites)
	}
	h.letGo()
	if held, clients, sites := w.budget(); held != 0 || clients != 0 || sites != 0 {
		t.Fatalf("all answers are over: %d bytes held for %d clients on %d sites", held, clients, sites)
	}
	if !compressed("198.51.100.3:1") {
		t.Fatal("not compressed though all of the budget is there again")
	}
}

// An answer there is no room to compress is, but for Vary, the one the
// upstream sent: the same as for a client that takes no gzip.
func TestAnswerOverTheCompressMemory(t *testing.T) {
	w := packedWorld(t)
	w.g.SetCompressMemory(gzipMemory)
	get := func(method, ae string) *httptest.ResponseRecorder {
		return w.doFrom("203.0.113.7:1", method, packed, "/text/100000", map[string]string{"Accept-Encoding": ae}, "")
	}
	others := w.holder(t)
	if n := others.hold(2, "198.51.100.1:1", "/text/3000000", "gzip"); n != 1 {
		t.Fatalf("%d answers compressed with room for one", n)
	}
	over, plain := get("GET", "gzip"), get("GET", "identity")
	h := over.Result().Header
	for k, want := range map[string]string{"Content-Encoding": "", "Vary": "Accept-Encoding", "Content-Length": "100000",
		"Etag": `"v1"`, "Accept-Ranges": "bytes", "Content-Digest": "sha-256=:x:"} {
		if got := strings.Join(h.Values(k), ","); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
	if over.Code != 200 || over.Body.String() != jsonBody(100000) || !bytes.Equal(over.Body.Bytes(), plain.Body.Bytes()) {
		t.Errorf("status %d, and the body is not what the upstream sent", over.Code)
	}
	for k := range plain.Result().Header {
		if k != "Date" && strings.Join(h.Values(k), ",") != strings.Join(plain.Result().Header.Values(k), ",") {
			t.Errorf("%s: %q, and %q for a client that takes no gzip", k, h.Values(k), plain.Result().Header.Values(k))
		}
	}
	others.letGo()
	if rec := get("GET", "gzip"); rec.Result().Header.Get("Content-Encoding") != "gzip" || gunzip(t, rec.Body.Bytes()) != jsonBody(100000) {
		t.Errorf("with room again: %v", rec.Result().Header)
	}
}

// An answer of ordinary size is done with its writer before the client is
// given any of it, so a client that takes its answers slowly has them all
// compressed.
func TestSlowReaderHoldsNoWriter(t *testing.T) {
	w := packedWorld(t)
	w.g.SetCompressMemory(4 * gzipMemory) // 2 answers for a client
	h := w.holder(t)
	if n := h.hold(40, "198.51.100.1:1", "/text/100000", "gzip"); n != 40 {
		t.Fatalf("%d of 40 answers compressed", n)
	}
	if held, _, _ := w.budget(); held <= 0 || held > 2*gzipMemory {
		t.Fatalf("40 answers whose writer is given back hold %d kB", held>>10)
	}
	h.letGo()
	if held, clients, _ := w.budget(); held != 0 || clients != 0 {
		t.Fatalf("%d bytes held for %d clients in the end", held, clients)
	}
}

// broken is a ResponseWriter that panics where it is told to.
type broken struct {
	h  http.Header
	at string
}

func (b broken) Header() http.Header { return b.h }
func (b broken) WriteHeader(int) {
	if b.at == "WriteHeader" {
		panic(http.ErrAbortHandler)
	}
}
func (b broken) Write(p []byte) (int, error) {
	if b.at == "Write" {
		panic(http.ErrAbortHandler)
	}
	return 0, io.ErrShortWrite
}

// However an answer ends, what it held for being compressed comes back,
// once. One more answer is held all the while: were anything given back
// twice, the budget would show less than that one's.
func TestCompressMemoryComesBack(t *testing.T) {
	w := packedWorld(t)
	h := w.holder(t)
	if h.hold(1, "198.51.100.1:1", "/text/3000000", "gzip") != 1 {
		t.Fatal("not compressed")
	}
	settled := func(what string) {
		t.Helper()
		eventually(t, what+": what it held is back", func() bool {
			held, clients, sites := w.budget()
			return held == gzipMemory && clients == 1 && sites == 1
		})
	}
	for _, at := range []string{"WriteHeader", "Write", ""} {
		func() {
			defer func() { recover() }()
			r := httptest.NewRequest("GET", "https://"+packed+"/text/3000000", nil)
			r.Header.Set("Accept-Encoding", "gzip")
			w.g.ServeHTTP(broken{http.Header{}, at}, r)
		}()
		settled("a panic in " + at)
	}
	for _, h2 := range []bool{false, true} {
		l := NewConnLimiter(0, 0, 0)
		srv := w.serveLimited(t, h2, l)
		client := srv.Client()
		onConns := func() (n int64) { // what the connections are taken to hold for it
			l.mu.Lock()
			defer l.mu.Unlock()
			for c := range l.conns {
				n += c.gzip.Load()
			}
			return n
		}
		do := func(ctx context.Context, method, path string) *http.Response {
			t.Helper()
			r := w.request(t, srv, method, packed, path, nil).WithContext(ctx)
			r.Header.Set("Accept-Encoding", "gzip")
			resp, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			if gz := resp.Header.Get("Content-Encoding") == "gzip"; gz != (path != "/304") {
				t.Fatalf("%s %s %s: compressed %v", protoName(h2), method, path, gz)
			}
			return resp
		}
		bg := context.Background()
		for _, c := range []struct{ method, path string }{{"GET", "/text/5000"}, {"GET", "/text/3000000"}, {"GET", "/noise/3000000"},
			{"HEAD", "/text/3000000"}, {"GET", "/304"}, {"GET", "/cut"}} {
			resp := do(bg, c.method, c.path)
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			settled(protoName(h2) + " " + c.method + " " + c.path)
		}
		// The client goes away in the middle: of a long answer, of a stream.
		for _, path := range []string{"/noise/3000000", "/flow"} {
			ctx, cancel := context.WithCancel(bg)
			resp := do(ctx, "GET", path)
			if _, err := io.ReadFull(resp.Body, make([]byte, 20)); err != nil {
				t.Fatal(err)
			}
			if held, _, _ := w.budget(); held != 2*gzipMemory || onConns() != gzipMemory {
				t.Fatalf("%s: %d kB held in the middle of %s, %d by its connection", protoName(h2), held>>10, path, onConns()>>10)
			}
			cancel()
			resp.Body.Close()
			settled(protoName(h2) + " " + path + ", client gone")
		}
		// The route ends in the middle of a stream.
		resp := do(bg, "GET", "/flow")
		route := w.cfg.Routes[0]
		w.cfg.Routes[0].Paths = []string{"/other"}
		w.refresh(t)
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		settled(protoName(h2) + ": the route ended")
		w.cfg.Routes[0] = route
		w.refresh(t)

		// Many at once, more than there is room for, half of them given up.
		var many sync.WaitGroup
		w.g.SetCompressMemory(8 * gzipMemory)
		for i := range 100 {
			many.Go(func() {
				ctx, cancel := context.WithCancel(bg)
				defer cancel()
				r := w.request(t, srv, "GET", packed, []string{"/text/100000", "/noise/1000000"}[i%2], nil).WithContext(ctx)
				r.Header.Set("Accept-Encoding", "gzip")
				if resp, err := client.Do(r); err == nil {
					if i%4 < 2 {
						io.CopyN(io.Discard, resp.Body, 1000)
						cancel()
					}
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			})
		}
		many.Wait()
		settled(protoName(h2) + ": many at once")
		if n := onConns(); n != 0 {
			t.Fatalf("%s: the connections still count for %d bytes", protoName(h2), n)
		}
	}
	h.letGo()
	if held, clients, sites := w.budget(); held != 0 || clients != 0 || sites != 0 {
		t.Fatalf("%d bytes held for %d clients on %d sites in the end", held, clients, sites)
	}
}

// A WebSocket on a compressed route is not compressed and takes nothing.
func TestWebSocketTakesNoCompressMemory(t *testing.T) {
	w := packedWorld(t)
	w.echoUpgrades()
	srv, _ := w.serve(t, false)
	u := w.upgrade(t, srv, packed)
	u.echo("a")
	if held, _, _ := w.budget(); held != 0 {
		t.Fatalf("%d bytes held for a WebSocket", held)
	}
}

// What an answer counts for is what it holds: no less, and not much more.
func TestGzipMemory(t *testing.T) {
	w := packedWorld(t)
	w.g.SetCompressMemory(1 << 30)
	const n = 20
	live := func() int64 {
		runtime.GC()
		runtime.GC()
		return int64(heldMemory())
	}
	each := func(accept string) int64 {
		h := w.holder(t)
		h.hold(n, "198.51.100.1:1", "/noise/3000000", accept)
		held := live()
		h.letGo()
		return (held - live()) / n
	}
	each("identity") // the connections to the upstream
	plain, compressed := each("identity"), each("gzip")
	if d := compressed - plain; d > gzipMemory || d < gzipMemory/2 {
		t.Errorf("an answer held takes %d kB, and %d kB more when it is being compressed; it counts for %d", plain>>10, d>>10, gzipMemory>>10)
	}
}

// The budget by itself: the shares, for each kind of address, and a budget
// too small for shares.
func TestGzipBudget(t *testing.T) {
	addr := func(s string) (client, site netip.Addr) { return prefixes(netip.MustParseAddr(s)) }
	take := func(b *gzipBudget, s string) (n int) {
		client, site := addr(s)
		for b.take(client, site) {
			n++
		}
		return n
	}
	b := &gzipBudget{max: 40 * gzipMemory}
	for _, c := range []struct {
		addr string
		want int
	}{{"2001:db8::1", 20}, {"2001:db8::2", 0}, {"2001:db8:0:1::1", 10}, {"2001:db8:0:2::1", 0}, {"192.0.2.1", 10}, {"2001:db8:1::1", 0}} {
		if n := take(b, c.addr); n != c.want {
			t.Errorf("%s: %d answers, want %d", c.addr, n, c.want)
		}
	}
	client, site := addr("192.0.2.1")
	b.give(client, site, gzipMemory-1000)
	if take(b, "2001:db8:1::1") != 0 {
		t.Error("room for an answer where a thousand bytes are missing")
	}
	b.give(client, site, 1000)
	if take(b, "2001:db8:1::1") != 1 {
		t.Error("no room where an answer has ended")
	}
	for mem, want := range map[uint64][2]int{0: {1, 0}, 64 << 20: {6, 6}, 128 << 20: {12, 12}, 512 << 20: {51, 51}} {
		b := &gzipBudget{max: int64(CompressMemory(mem))}
		if n, m := take(b, "192.0.2.1"), take(b, "198.51.100.1"); n != want[0] || m != want[1] {
			t.Errorf("a bound of %d MiB: %d and %d answers for two clients, want %d", mem>>20, n, m, want)
		}
	}
}
