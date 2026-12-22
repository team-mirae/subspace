// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	"github.com/team-mirae/subspace/core/api"
)

// How the large answers of the node API travel: network maps, gate and
// relay configurations. What they say is decided elsewhere.
//
// Nothing that carries a secret goes through here, and nothing secret is to
// be added to what does: the three hold public keys, names, addresses and
// serials, and tickets that only the node they are made for can use. What
// the other calls answer in JSON stays plain: an enrollment has its device
// code, an SSH certificate its window token.

const (
	// gzipMin is the least answer worth compressing.
	gzipMin = 1 << 10
	// gzipLevel is about as fast as the fastest and gets a map to within a
	// few percent of what the slowest does.
	gzipLevel = 3
)

// A gzip.Writer is several hundred kilobytes, mostly tables: they are used
// again.
var gzipWriters = sync.Pool{New: func() any {
	zw, _ := gzip.NewWriterLevel(nil, gzipLevel) // (the level is a valid one)
	return zw
}}

// writeLargeJSON answers 200 with v, compressed for a caller whose
// Accept-Encoding takes gzip: Go's HTTP client says so by itself and undoes
// it before the caller's limit on an answer's size counts, so nodes and
// relays of any version are sent less. (No Vary header: the calls are POST,
// whose answers no cache keeps.)
func writeLargeJSON(w http.ResponseWriter, r *http.Request, v any) {
	var b []byte
	if acceptsGzip(r) {
		b, _ = json.Marshal(v)
	}
	if len(b) < gzipMin {
		writeJSON(w, http.StatusOK, v)
		return
	}
	zw := gzipWriters.Get().(*gzip.Writer)
	defer gzipWriters.Put(zw)
	var buf bytes.Buffer
	zw.Reset(&buf)
	// The padding is a comment in the gzip header, which every reader skips.
	zw.Comment = strings.Repeat(" ", api.MapPad())
	zw.Write(b) // (a bytes.Buffer takes everything)
	zw.Close()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Encoding", "gzip")
	w.Write(buf.Bytes())
}
