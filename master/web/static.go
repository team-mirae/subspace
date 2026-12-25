// SPDX-License-Identifier: BSD-2-Clause

package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/team-mirae/subspace/master/coord"
)

// The script and the style sheet were sent again with every page view
// (16 kB, "no-store" like everything else). Pages now link to them under a
// name that carries a hash of the content, app.<hash>.js, and that name is
// served as cacheable for good: when a file changes its name changes, so a
// page always gets the script it was written for and a browser fetches
// each version once (G6). Pages and API answers stay "no-store".
//
// These files say the same to everyone, so they go out gzipped to a browser
// that takes it: a third of the bytes. What a page or the API answers has
// secrets in it, next to what the caller chose, and is never compressed.

// staticFile is one embedded asset.
type staticFile struct {
	name   string // as in the source tree: app.js
	hashed string // as pages link to it: app.0123456789ab.js
	ctype  string
	etag   string
	body   []byte
	// The gzip encoding and its own ETag (nil if it is no smaller).
	gz     []byte
	gzETag string
}

// contentTypes are the types of the files we ship, so that what a browser
// is told doesn't depend on the host's MIME tables (and "nosniff" is set).
var contentTypes = map[string]string{
	".js":  "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".svg": "image/svg+xml",
}

// loadStatic reads the embedded static files and returns them by both of
// their names.
func loadStatic() (map[string]*staticFile, error) {
	entries, err := fs.ReadDir(assets, "static")
	if err != nil {
		return nil, err
	}
	out := map[string]*staticFile{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		body, err := fs.ReadFile(assets, "static/"+e.Name())
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(body)
		ext := path.Ext(e.Name())
		ctype := contentTypes[ext]
		if ctype == "" {
			if ctype = mime.TypeByExtension(ext); ctype == "" {
				ctype = "application/octet-stream"
			}
		}
		f := &staticFile{name: e.Name(), ctype: ctype, body: body, etag: `"` + hex.EncodeToString(sum[:16]) + `"`,
			hashed: strings.TrimSuffix(e.Name(), ext) + "." + hex.EncodeToString(sum[:6]) + ext}
		var z bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&z, gzip.BestCompression) // (the level is a valid one)
		zw.Write(body)                                         // (a bytes.Buffer takes everything)
		zw.Close()
		if z.Len() < len(body) {
			f.gz, f.gzETag = z.Bytes(), `"`+hex.EncodeToString(sum[:16])+`-gz"`
		}
		out[f.name], out[f.hashed] = f, f
	}
	return out, nil
}

// staticFile serves an asset. Under its hashed name the answer may be kept
// for a year without asking again; under its plain name (nothing we serve
// links to it) it is "no-store" like a page, since that name's content
// changes with a release.
func (s *Server) staticFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	f, ok := s.static[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", f.ctype)
	if name == f.hashed {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	body, etag := f.body, f.etag
	if f.gz != nil {
		h.Add("Vary", "Accept-Encoding")
		if coord.AcceptsGzip(r) && r.Header.Get("Range") == "" {
			h.Set("Content-Encoding", "gzip")
			body, etag = f.gz, f.gzETag
		}
	}
	h.Set("ETag", etag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
}
