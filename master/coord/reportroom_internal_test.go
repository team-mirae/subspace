// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/team-mirae/subspace/core/api"
)

// Of a node's long sync requests one at a time is read, longDecodes are
// decoded at a time, and a short one waits for neither.
func TestReportRoom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var room reportRoom
		short := `{"known_version":7,"observed":[{},{}]}`
		long := `{"known_version":7,"observed":[{}` + strings.Repeat(",{}", longReport/3) + "]}"
		read := func(node, body string) (func(), error) {
			req, done, err := room.read(httptest.NewRecorder(), httptest.NewRequest("POST", api.PathSync, strings.NewReader(body)), node)
			if err == nil && (req.KnownVersion != 7 || len(req.Observed) < 2) {
				t.Errorf("node %s: read version %d and %d observations", node, req.KnownVersion, len(req.Observed))
			}
			return done, err
		}
		want := func(node, body string, want error) func() {
			t.Helper()
			done, err := read(node, body)
			if !errors.Is(err, want) {
				t.Fatalf("node %s, %d bytes: %v, want %v", node, len(body), err, want)
			}
			return done
		}
		a := want("a", long, nil)
		want("a", long, errReportBusy)()
		want("a", long, errReportBusy) // the refused one's done freed nothing
		want("a", short, nil)()
		b := want("b", long, nil)

		var c func()
		go func() { c, _ = read("c", long) }()
		synctest.Wait()
		if c != nil {
			t.Fatalf("a long request was decoded beside %d others", longDecodes)
		}
		want("c", short, nil)()
		b()
		b()
		synctest.Wait()
		if c == nil {
			t.Fatal("a long request still waits when another is done")
		}
		c()
		a()
		// One that isn't JSON frees its place like the others.
		for range longDecodes + 1 {
			if done, err := read("a", long[1:]); err == nil {
				t.Fatal("a malformed request was read")
			} else {
				done()
			}
		}
		want("a", long, nil)()
	})
}
