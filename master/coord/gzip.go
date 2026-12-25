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
// whose answers no cache keeps.) It returns the size of the answer
// uncompressed, which is what the caller's limit is about.
func writeLargeJSON(w http.ResponseWriter, r *http.Request, v any) int {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	if len(b) < gzipMin || !AcceptsGzip(r) {
		w.Write(append(b, '\n')) // (as writeJSON does)
		return len(b) + 1
	}
	zw := gzipWriters.Get().(*gzip.Writer)
	defer gzipWriters.Put(zw)
	var buf bytes.Buffer
	zw.Reset(&buf)
	// The padding is a comment in the gzip header, which every reader skips.
	zw.Comment = strings.Repeat(" ", api.MapPad())
	zw.Write(b) // (a bytes.Buffer takes everything)
	zw.Close()
	w.Header().Set("Content-Encoding", "gzip")
	w.Write(buf.Bytes())
	return len(b)
}

const (
	// maxConfig is the largest answer a relay reads (relay/coordclient,
	// maxAnswer). Past it a relay takes no new configuration at all: no
	// denylist, no revoked certificate, no ticket key.
	maxConfig = 4 << 20
	// warnConfig is the size from which on the log says that a
	// configuration is on its way there.
	warnConfig = maxConfig / 4 * 3
)

// noteConfigSize warns, once an hour for each node, when the relay or gate
// configuration just sent to a node was near the size a relay reads, or over
// it. (A gate's daemon reads more. Its configuration has the same list of
// revoked certificates.)
func (c *Coordinator) noteConfigSize(what, nodeID string, size, revoked int) {
	if size < warnConfig {
		return
	}
	if ok, _ := c.take(limitWarn, what+" "+nodeID); !ok {
		return
	}
	if what == "relay" && size > maxConfig {
		c.Log.Error("a relay's configuration is larger than a relay reads: the relay keeps the one it has until this one is smaller", "relay", nodeID, "bytes", size, "limit", maxConfig, "revoked_certificates", revoked)
		return
	}
	c.Log.Warn("a "+what+" configuration is near the size a relay reads, or over it", "node", nodeID, "bytes", size, "limit", maxConfig, "revoked_certificates", revoked)
}
