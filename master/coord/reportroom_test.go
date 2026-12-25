// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// A sync that waits for a change keeps nothing of its report's lists: of a
// request of a megabyte, seventeen once decoded, next to nothing is left.
func TestWaitingSyncKeepsNoLists(t *testing.T) {
	const nodes, perNode = 4, 4 << 20
	w := setup(t)
	w.c.LongPoll = time.Minute
	in := make([]*node, nodes)
	for i := range in {
		in[i] = w.enroll(fmt.Sprint("n", i), "core")
	}
	heap := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	lists := []byte(`"observed":[{}` + strings.Repeat(",{}", api.MaxRequestBody/3-100) + "]}")
	before := heap()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	for _, n := range in {
		// Until nothing has changed for it any more, and it waits.
		go func() {
			for known := uint64(0); ; {
				head := fmt.Sprintf(`{"known_version":%d,`, known)
				req, _ := http.NewRequestWithContext(ctx, "POST", w.srv.URL+api.PathSync,
					io.MultiReader(strings.NewReader(head), bytes.NewReader(lists)))
				req.ContentLength = int64(len(head) + len(lists))
				resp, err := n.client.Do(req)
				if err != nil {
					return // the test is over
				}
				var sm api.SignedNetMap
				err = json.NewDecoder(resp.Body).Decode(&sm)
				resp.Body.Close()
				m, verr := sm.Verify(n.result.CoordinatorKey)
				if resp.StatusCode != 200 || err != nil || verr != nil {
					t.Errorf("sync: %s, %v, %v", resp.Status, err, verr)
					return
				}
				known = m.Version
			}
		}()
	}
	var held int64
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if w.c.Syncing() < nodes {
			continue
		}
		if held = heap() - before; held < nodes*perNode {
			return
		}
	}
	t.Fatalf("%d of %d nodes wait for a change, and %d MB are held for them", w.c.Syncing(), nodes, held>>20)
}

// A long report that stops arriving, as one does whose connection is gone,
// keeps its node's place only until the node sends another.
func TestLongReportEndsTheOneBefore(t *testing.T) {
	w := setup(t)
	w.c.LongPoll = 100 * time.Millisecond
	n := w.enroll("n1", "core")
	report := []byte(`{"known_version":0,"observed":[{}` + strings.Repeat(",{}", 30000) + "]}")
	send := func(body io.Reader) int {
		req, _ := http.NewRequestWithContext(t.Context(), "POST", w.srv.URL+api.PathSync, body)
		req.ContentLength = int64(len(report))
		resp, err := n.client.Do(req)
		if err != nil {
			return 0 // the test is over
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	gone, rest := io.Pipe()
	defer rest.Close()
	go send(gone)
	rest.Write(report[:len(report)/2])
	refused := false
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		switch code := send(bytes.NewReader(report)); {
		case code == http.StatusTooManyRequests:
			refused = true
		case code != http.StatusOK:
			t.Fatalf("a long report: status %d", code)
		case refused:
			return
		}
	}
	t.Fatalf("no answer to a long report beside one that has stopped; refused: %v", refused)
}
