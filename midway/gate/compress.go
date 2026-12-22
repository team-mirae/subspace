// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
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

// minCompress is the smallest body worth compressing, when its length is
// known.
const minCompress = 1024

// compress turns resp into its gzip encoding if the route asks for it, the
// client accepts it and the response qualifies (see compressible).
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
	streams := resp.ContentLength < 0
	resp.ContentLength = -1
	if resp.Request.Method == http.MethodHead || resp.Body == nil || resp.Body == http.NoBody {
		return // the headers of the GET, and no body to encode
	}
	resp.Body = g.newGzipBody(resp.Body, streams)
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

// gzipper is a gzip writer with the buffer it writes to; they are reused,
// because a writer's tables are large.
type gzipper struct {
	zw  *gzip.Writer
	out bytes.Buffer
}

var gzippers = sync.Pool{New: func() any {
	z := &gzipper{}
	z.zw = gzip.NewWriter(&z.out)
	return z
}}

// gzipBody is a response body read through gzip.
type gzipBody struct {
	g       *Gate
	src     io.ReadCloser
	z       *gzipper
	in      []byte
	streams bool  // the upstream sends as it goes: pass every piece on at once
	err     error // what Read returns once out is empty
}

func (g *Gate) newGzipBody(src io.ReadCloser, streams bool) *gzipBody {
	z := gzippers.Get().(*gzipper)
	z.out.Reset()
	z.zw.Reset(&z.out)
	return &gzipBody{g: g, src: src, z: z, in: g.bufs.Get(), streams: streams}
}

func (b *gzipBody) Read(p []byte) (int, error) {
	if b.z == nil {
		return 0, io.ErrClosedPipe
	}
	for b.z.out.Len() == 0 {
		if b.err != nil {
			return 0, b.err
		}
		n, err := b.src.Read(b.in)
		if n > 0 {
			b.z.zw.Write(b.in[:n])
		}
		switch {
		case err == io.EOF:
			b.z.zw.Close() // the trailer: only a body that ended well gets one
			b.err = io.EOF
		case err != nil:
			b.err = err
		case n > 0 && b.streams:
			b.z.zw.Flush()
		}
	}
	return b.z.out.Read(p)
}

func (b *gzipBody) Close() error {
	if b.z != nil {
		gzippers.Put(b.z)
		b.g.bufs.Put(b.in)
		b.z, b.in = nil, nil
	}
	return b.src.Close()
}
