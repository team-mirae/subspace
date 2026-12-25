// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// longReport is the size from which on a sync request is long. A node's
// report has an entry of some 70 bytes for each peer it sees: one this long
// comes from a mesh of a thousand nodes.
const longReport = 64 << 10

// longDecodes is how many long sync requests are decoded at a time.
const longDecodes = 2

var errReportBusy = errors.New("a long report of this node is being read already")

// reportRoom reads sync requests. Decoded, a request holds many times the
// memory it had on the wire (a list of empty entries sixteen times, and as
// much again while it is taken in), and it may have api.MaxRequestBody
// bytes. So of the long ones each node has one at a time read, and
// longDecodes are decoded at a time, whoever's they are. A node that
// behaves has one sync at a time, and in all but the largest meshes a short
// one, which waits for nobody.
type reportRoom struct {
	mu sync.Mutex
	// nodes are those with a long request in here, each with what sets the
	// deadline for its body until that is in.
	nodes  map[string]*http.ResponseController
	decode chan struct{}
}

// read reads and decodes node's sync request. done says that the caller has
// taken what it needs of the request's lists and dropped them; it is never
// nil, and calls after the first do nothing.
func (p *reportRoom) read(w http.ResponseWriter, r *http.Request, node string) (req api.SyncRequest, done func(), err error) {
	done = func() {}
	long := r.ContentLength < 0 || r.ContentLength > longReport
	if long {
		p.mu.Lock()
		if p.nodes == nil {
			p.nodes, p.decode = map[string]*http.ResponseController{}, make(chan struct{}, longDecodes)
		}
		before, busy := p.nodes[node]
		if !busy {
			p.nodes[node] = http.NewResponseController(w)
		} else if before != nil {
			// The node no longer waits for the one before, or it would not
			// send another: the connection that one was coming on is gone.
			// So its time is over, and the node's next try finds room.
			before.SetReadDeadline(time.Unix(1, 0))
		}
		p.mu.Unlock()
		if busy {
			return req, done, errReportBusy
		}
		done = sync.OnceFunc(func() {
			p.mu.Lock()
			delete(p.nodes, node)
			p.mu.Unlock()
		})
	}
	b, err := readBody(w, r)
	if long {
		p.mu.Lock()
		p.nodes[node] = nil
		p.mu.Unlock()
	}
	if err != nil {
		return req, done, err
	}
	if long {
		p.decode <- struct{}{}
		out := done
		done = sync.OnceFunc(func() { <-p.decode; out() })
	}
	err = json.Unmarshal(b, &req)
	return req, done, err
}
