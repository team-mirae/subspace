// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// A route may ask the gate to gzip what its upstream sends uncompressed
// (GateRoute.Compress): every byte of a response leaves the gate's network
// at a price, and text and JSON shrink to a quarter (finding G8).
//
// Only on public routes. Compression makes a response's length depend on
// its content, and a page that mixes a secret with text the requester
// chooses leaks the secret through that length (BREACH). A public route has
// no session of the gate's to protect; user and mesh routes are never
// compressed here, whatever the route says.
//
// An answer being compressed takes many times the memory of one that is
// passed on, for as long as its client takes to read it. So what they may
// hold together is bounded (gzipBudget), and an answer there is no room for
// goes out as the upstream sent it, which every client can read.

const (
	// minCompress is the smallest body worth compressing, when its length
	// is known.
	minCompress = 1024
	// gzipMemory is what an answer counts for while it is being compressed:
	// the writer's tables (about 1 MiB), the piece last read and the
	// compressed bytes the client hasn't taken.
	gzipMemory = 1280 << 10
	// gzipAhead is how many compressed bytes are made before the client is
	// given any, so that an answer of ordinary size is done with its writer
	// before the first of them is sent, however slowly they are taken.
	gzipAhead = 32 << 10
)

// compress turns resp into its gzip encoding if the route asks for it, the
// client accepts it, the response qualifies (see compressible) and there is
// room for one more (see gzipBudget).
func (g *Gate) compress(rt *route, resp *http.Response) {
	if !rt.Compress || rt.Access != "public" || !compressible(resp) {
		return
	}
	h := resp.Header
	// From here on what this URL answers depends on Accept-Encoding, and
	// caches must know even when this client gets the plain form.
	if !headerHasToken(h, "Vary", "accept-encoding") && !headerHasToken(h, "Vary", "*") {
		h.Add("Vary", "Accept-Encoding")
	}
	if resp.Request == nil || !acceptsGzip(resp.Request.Header) {
		return
	}
	// HEAD gets the headers of the GET, and there is no body to encode.
	if resp.Request.Method != http.MethodHead && resp.Body != nil && resp.Body != http.NoBody {
		x := exchangeOf(resp.Request)
		if x == nil || !x.compressBody(resp) {
			return // as the upstream sent it, its headers too
		}
	}
	h.Set("Content-Encoding", "gzip")
	// The headers that described the plain bytes no longer hold: the length,
	// byte ranges (the upstream would cut them from the plain form) and
	// digests. A strong ETag becomes a weak one: the two encodings are the
	// same document but not the same bytes, and a weak one can't be used to
	// ask for a range.
	h.Del("Content-Length")
	h.Del("Accept-Ranges")
	h.Del("Content-Md5")
	h.Del("Content-Digest")
	h.Del("Repr-Digest")
	h.Del("Digest")
	if et := h.Get("Etag"); et != "" && !strings.HasPrefix(et, "W/") {
		h.Set("Etag", "W/"+et)
	}
	resp.ContentLength = -1
}

// compressible reports whether a response may be compressed: it has a body
// of a type that shrinks, in full (not a byte range), that nobody encoded
// already and that may be transformed.
func compressible(resp *http.Response) bool {
	switch c := resp.StatusCode; {
	case c < 200, c == http.StatusNoContent, c == http.StatusResetContent, c == http.StatusPartialContent, c == http.StatusNotModified:
		return false
	}
	h := resp.Header
	if len(h.Values("Content-Encoding")) > 0 || len(h.Values("Content-Range")) > 0 || headerHasToken(h, "Cache-Control", "no-transform") {
		return false
	}
	if resp.ContentLength >= 0 && resp.ContentLength < minCompress {
		return false
	}
	return compressibleType(h.Get("Content-Type"))
}

// compressibleType reports whether a content type is of the kind that
// shrinks: text in its many names, and the binary formats of the web that
// are not compressed in themselves (WebAssembly to a third or less, TrueType
// and OpenType fonts to a little over half). WOFF, images and archives are.
//
// Event streams shrink too, and the gate would hold no event back
// (gzipBody). They are left alone for their readers' sake: each event is
// meant to be acted on as it comes, and a client that decodes gzip in larger
// pieces would see it late. JSON by lines may come as slowly, but is mostly
// a result read to its end, so it is compressed.
func compressibleType(ct string) bool {
	ct, _, _ = strings.Cut(ct, ";")
	ct = strings.ToLower(strings.TrimSpace(ct))
	switch ct {
	case "text/event-stream":
		return false
	case "application/json", "application/javascript", "application/xml",
		"application/x-ndjson", "application/x-javascript",
		"application/wasm", "font/ttf", "font/otf", "font/sfnt", "font/collection", "application/vnd.ms-fontobject",
		"image/bmp", "image/x-icon", "image/vnd.microsoft.icon":
		return true
	}
	return strings.HasPrefix(ct, "text/") || strings.HasSuffix(ct, "+json") || strings.HasSuffix(ct, "+xml")
}

// headerHasToken reports whether a comma-separated header lists token
// (lower case), parameters aside.
func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for t := range strings.SplitSeq(v, ",") {
			t, _, _ = strings.Cut(t, ";")
			t, _, _ = strings.Cut(t, "=")
			if strings.ToLower(strings.TrimSpace(t)) == token {
				return true
			}
		}
	}
	return false
}

// acceptsGzip reports whether the request's Accept-Encoding allows gzip: it
// lists gzip (or "*", with gzip not listed) with a quality above zero.
func acceptsGzip(h http.Header) bool {
	gz, any := -1.0, -1.0
	for _, v := range h.Values("Accept-Encoding") {
		for part := range strings.SplitSeq(v, ",") {
			name, params, _ := strings.Cut(part, ";")
			q := 1.0
			for p := range strings.SplitSeq(params, ";") {
				if k, val, ok := strings.Cut(strings.TrimSpace(p), "="); ok && strings.EqualFold(strings.TrimSpace(k), "q") {
					f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
					if err != nil || !(f >= 0 && f <= 1) {
						f = 0 // a quality that can't be read allows nothing
					}
					q = f
				}
			}
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "gzip", "x-gzip":
				gz = q
			case "*":
				any = q
			}
		}
	}
	if gz >= 0 {
		return gz > 0
	}
	return any > 0
}

// gzipBudget is what the answers being compressed may hold in all. One
// client may have half of it and one site three quarters (the same units as
// for connections, see prefixes), so that nobody's slow readers keep
// everyone else's answers from being compressed, and a page's worth of
// requests at once finds room all the same.
type gzipBudget struct {
	mu               sync.Mutex
	max              int64
	held             int64
	bySource, bySite map[netip.Addr]int64
}

// CompressMemory is what the answers being compressed may hold together
// under a bound of memory for the whole process: a quarter of it, but
// enough for one answer.
func CompressMemory(memory uint64) uint64 { return max(memory/4, gzipMemory) }

// SetCompressMemory sets what the answers being compressed may hold in all,
// in bytes (default CompressMemory of the memory bound of a host whose
// memory isn't known). Call it before serving.
func (g *Gate) SetCompressMemory(max uint64) { g.gzip.max = int64(max) }

// take counts one more answer in for a client and its site, unless that is
// more than the client, the site or all of them may hold.
func (b *gzipBudget) take(src, site netip.Addr) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.held+gzipMemory > b.max || b.bySource[src]+gzipMemory > max(b.max/2, gzipMemory) || b.bySite[site]+gzipMemory > max(b.max/4*3, gzipMemory) {
		return false
	}
	if b.bySource == nil {
		b.bySource, b.bySite = map[netip.Addr]int64{}, map[netip.Addr]int64{}
	}
	b.held += gzipMemory
	b.bySource[src] += gzipMemory
	b.bySite[site] += gzipMemory
	return true
}

// give returns n bytes of what an answer took.
func (b *gzipBudget) give(src, site netip.Addr, n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held -= n
	if b.bySource[src] -= n; b.bySource[src] <= 0 {
		delete(b.bySource, src)
	}
	if b.bySite[site] -= n; b.bySite[site] <= 0 {
		delete(b.bySite, site)
	}
}

// gzipper is a gzip writer and where it writes to. They are reused, because
// a writer's tables are large. The pool needs no bound of its own: a new one
// is made only when none is idle, so there are no more of them than the
// budget allows (and one or two for each CPU), and the collector takes the
// idle ones.
type gzipper struct {
	zw  *gzip.Writer
	out *bytes.Buffer
}

func (z *gzipper) Write(p []byte) (int, error) { return z.out.Write(p) }

var gzippers = sync.Pool{New: func() any {
	z := &gzipper{}
	z.zw = gzip.NewWriter(z)
	return z
}}

// gzipBody is a response body read through gzip.
type gzipBody struct {
	g   *Gate
	src io.ReadCloser
	// The writer and the buffer for what src sends. They are given back when
	// src has ended (z is nil then): what is left for the client is in out.
	z     *gzipper
	in    []byte
	out   bytes.Buffer
	ahead int   // how much out must hold before the client gets any; 1 for a body the upstream sends as it goes
	err   error // what Read returns once src has ended and out is empty

	// held is what the answer has of the gate's budget, for this client and
	// its site, and conn the connection it is for (nil if not known).
	held         int64
	client, site netip.Addr
	conn         *limitedConn
}

// compressBody replaces resp's body by its gzip encoding, if the budget has
// room for it.
func (x *exchange) compressBody(resp *http.Response) bool {
	ip, _ := netip.ParseAddr(x.ip)
	client, site := prefixes(ip)
	if !x.g.gzip.take(client, site) {
		return false
	}
	b := &gzipBody{g: x.g, src: resp.Body, z: gzippers.Get().(*gzipper), in: x.g.bufs.Get(), ahead: gzipAhead,
		held: gzipMemory, client: client, site: site, conn: connOf(resp.Request)}
	if resp.ContentLength < 0 {
		b.ahead = 1 // pass every piece on at once
	}
	if b.conn != nil {
		b.conn.gzip.Add(gzipMemory)
	}
	b.z.out = &b.out
	b.z.zw.Reset(b.z)
	x.gzip, resp.Body = b, b
	return true
}

func (b *gzipBody) Read(p []byte) (int, error) {
	for b.z != nil && b.out.Len() < b.ahead {
		n, err := b.src.Read(b.in)
		if n > 0 {
			b.z.zw.Write(b.in[:n])
		}
		switch {
		case err != nil:
			if err == io.EOF {
				b.z.zw.Close() // the trailer: only a body that ended well gets one
			}
			b.err = err
			b.release(int64(b.out.Cap()))
		case n > 0 && b.ahead == 1:
			b.z.zw.Flush()
		}
	}
	if b.out.Len() == 0 {
		return 0, b.err
	}
	return b.out.Read(p)
}

// release gives back the writer, and what the answer has of the budget but
// for keep bytes.
func (b *gzipBody) release(keep int64) {
	if b.z != nil {
		b.z.out = nil
		gzippers.Put(b.z)
		b.g.bufs.Put(b.in)
		b.z, b.in = nil, nil
	}
	if n := b.held - keep; n > 0 {
		b.g.gzip.give(b.client, b.site, n)
		if b.conn != nil {
			b.conn.gzip.Add(-n)
		}
		b.held = keep
	}
}

// end gives back all that the answer still holds. The exchange calls it when
// the proxy is done with the request, in whatever way: the proxy closes the
// body of an answer it could send, but not of one it panicked on.
func (b *gzipBody) end() {
	b.release(0)
	b.out, b.err = bytes.Buffer{}, io.ErrClosedPipe
}

func (b *gzipBody) Close() error {
	b.end()
	return b.src.Close()
}
