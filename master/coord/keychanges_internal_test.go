// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
)

// keyReporter is a node that reports peers whose keys changed, on a clock of
// the test's.
type keyReporter struct {
	*benchMesh
	t    *testing.T
	now  time.Time
	step time.Duration // from one sync to the next
	logs bytes.Buffer
}

func newKeyReporter(t *testing.T) *keyReporter {
	k := &keyReporter{t: t, now: time.Now().UTC(), step: 2 * time.Second}
	k.benchMesh = newBenchMeshAt(t, 9, 1, func() time.Time { return k.now })
	k.c.Log = slog.New(slog.NewTextHandler(&k.logs, nil))
	k.c.LongPoll, k.c.ChangeDebounce = time.Millisecond, 0
	return k
}

// sync sends node n's sync, and makes it k.step later.
func (k *keyReporter) sync(n int, req api.SyncRequest) {
	k.t.Helper()
	req.WGPort, req.ClientVersion = 41820, "v0.5.21"
	body, _ := json.Marshal(req)
	r := httptest.NewRequest("POST", api.PathSync, bytes.NewReader(body))
	r.RemoteAddr = "203.0.113.1:4000"
	r = r.WithContext(context.WithValue(r.Context(), nodeCtxKey{}, &authedNode{id: api.NodeIdentity{NodeID: k.nodes[n].ID}, strict: true}))
	rec := httptest.NewRecorder()
	k.c.limited(limitSync, k.c.handleSync)(rec, r)
	if rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		k.t.Fatalf("a sync: %d %s", rec.Code, rec.Body)
	}
	k.now = k.now.Add(k.step)
}

// report syncs node n with its report in full.
func (k *keyReporter) report(n int, changed ...string) {
	k.t.Helper()
	k.sync(n, api.SyncRequest{KeyChanges: changed})
}

// again syncs node n with the same report, by its hash.
func (k *keyReporter) again(n int, changed ...string) {
	k.t.Helper()
	k.sync(n, api.SyncRequest{ReportHash: api.ReportDigest(api.SyncRequest{WGPort: 41820, ClientVersion: "v0.5.21", KeyChanges: changed})})
}

func (k *keyReporter) alarms() int { return strings.Count(k.logs.String(), "level=ERROR") }

// peersOf returns ids of peers of node n, and of nodes that are none.
func (k *keyReporter) peersOf(n int) (peers, others []string) {
	mv := k.c.mesh()
	for _, o := range k.nodes {
		if o.ID == k.nodes[n].ID {
			continue
		}
		if _, ok := findEntry(mv.visible(&k.nodes[n]), o.ID); ok {
			peers = append(peers, o.ID)
		} else {
			others = append(others, o.ID)
		}
	}
	return peers, others
}

// A node that left peers out of its map because their keys changed says so
// with its report (round 11). The coordinator, which never changes a node's
// keys, logs it: once for what the node reports, and what it reports next
// when an hour has passed, whether or not the node says it again.
func TestKeyChangesAreLogged(t *testing.T) {
	k := newKeyReporter(t)
	peers, _ := k.peersOf(0)
	if len(peers) < 2 {
		t.Fatalf("the test needs a node with two peers, this one has %d", len(peers))
	}
	a, b := peers[0], peers[1]
	k.report(0)
	if k.logs.Len() != 0 {
		t.Fatalf("a report without key changes was logged: %s", &k.logs)
	}
	k.report(0, a)
	k.report(0, a)
	k.again(0, a)
	if out := k.logs.String(); k.alarms() != 1 || !strings.Contains(out, "node="+k.nodes[0].ID) || !strings.Contains(out, a) {
		t.Fatalf("one peer reported three times: logged %d times: %s", k.alarms(), out)
	}
	// Another one within the hour: the log has it after the hour, from a
	// node that only says that its report is as it was.
	k.report(0, b, a)
	k.again(0, b, a)
	if k.alarms() != 1 {
		t.Fatalf("%d alarms of one node within the hour", k.alarms())
	}
	k.now = k.now.Add(time.Hour)
	k.again(0, b, a)
	k.again(0, b, a)
	if k.alarms() != 2 || !strings.Contains(k.logs.String(), b) {
		t.Fatalf("after an hour: %d alarms, want a second one, with the other peer: %s", k.alarms(), &k.logs)
	}
	// Each node has its own hour.
	theirs, _ := k.peersOf(3)
	k.report(3, theirs[0])
	if k.alarms() != 3 {
		t.Fatalf("another node's report: %d alarms, want 3", k.alarms())
	}
	k.report(0)
	if strings.Count(k.logs.String(), "no longer reports") != 1 {
		t.Fatal("that it stopped is not logged")
	}
}

// How often a node changes what it reports makes no more alarms, and the log
// names nobody but the node's peers.
func TestKeyChangesFloodNoLog(t *testing.T) {
	k := newKeyReporter(t)
	k.report(0, "madeupnode", "a b", "x\ny", "", strings.Repeat("z", 65), k.nodes[0].ID)
	if k.logs.Len() != 0 {
		t.Fatalf("ids that are no peers of the node: %s", &k.logs)
	}
	peers, _ := k.peersOf(0)
	start := k.now
	k.step = 10 * time.Second
	for i := range 600 { // 114 minutes
		k.report(0, peers[i%2], "madeupnode")
		if i%7 == 0 {
			k.report(0)
		}
	}
	hours := int(k.now.Sub(start)/time.Hour) + 1
	if n := strings.Count(k.logs.String(), "\n"); k.alarms() == 0 || k.alarms() > hours || n > 2*hours || strings.Contains(k.logs.String(), "madeupnode") {
		t.Fatalf("%d alarms and %d lines in %v:\n%s", k.alarms(), n, k.now.Sub(start), &k.logs)
	}

	// More peers than a line takes, each many times.
	k.now = k.now.Add(time.Hour)
	k.logs.Reset()
	sent := map[string]struct{}{}
	var many []string
	for i := range 3 * maxKeyChanges {
		id := strings.Repeat("p", i+1)
		sent[id], many = struct{}{}, append(many, id, id, id)
	}
	k.c.sent.put("phone", sentMap{peers: sent})
	if got := k.c.peersAmong("phone", many); len(got) != maxKeyChanges || got[0] == got[1] {
		t.Fatalf("%d peers for one line, want %d different ones: %v", len(got), maxKeyChanges, got)
	}
	// What is kept of nodes goes with them.
	k.report(0, peers[0])
	k.c.keyChanges.prune(map[string]model.Node{})
	if len(k.c.keyChanges.m) != 0 {
		t.Fatal("a node that is gone is still kept")
	}
}
