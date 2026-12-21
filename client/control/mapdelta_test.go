// SPDX-License-Identifier: BSD-2-Clause

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// deltaMap is the payload and signature of a made-up signed map; nothing
// here checks the signature.
func deltaMap(version int) *api.SignedNetMap {
	var b strings.Builder
	fmt.Fprintf(&b, `{"version":%d,"peers":[`, version)
	for i := range 30 {
		fmt.Fprintf(&b, `{"node_id":"node-%d","name":"n%d","fqdn":"n%d.core.subspace.example.com"},`, i, i, i*i)
	}
	b.WriteString("]}")
	return &api.SignedNetMap{Payload: []byte(b.String()), Sig: bytes.Repeat([]byte{byte(version)}, 100)}
}

// SyncReport names the map the node holds and returns the next one whole,
// however it was sent. Changes that don't fit are asked for as a whole map in
// the same call, and none are offered for a while.
func TestSyncReportMapDelta(t *testing.T) {
	var mu sync.Mutex
	var log []string           // per request: what it named, and how it was answered
	var next *api.SignedNetMap // the map to send
	maps := map[string]*api.SignedNetMap{}
	reads := true   // the coordinator reads map_hash
	broken := false // it sends changes that don't fit
	var onRecord []byte
	_, c, _ := meshServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var req api.SyncRequest
		json.NewDecoder(r.Body).Decode(&req)
		caps := api.SyncCapKEMHash + ", " + api.SyncCapReportHash
		if reads {
			caps += ", " + api.SyncCapMapDelta
		}
		w.Header().Set(api.HeaderSyncCaps, caps)
		if len(req.ReportHash) != 0 {
			if !bytes.Equal(req.ReportHash, onRecord) {
				w.WriteHeader(api.SyncReportNeeded)
				return
			}
		} else {
			onRecord = api.ReportDigest(req)
		}
		what := "nothing"
		if !api.HasCap(req.Caps, api.SyncCapMapDelta) {
			what = "(capability not listed)"
		}
		base := maps[string(req.MapHash)]
		if len(req.MapHash) != 0 {
			what = "a map"
			if base == nil {
				what = "an unknown map"
			}
		}
		if base == nil || !reads {
			log = append(log, what+": whole")
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(next)
			return
		}
		log = append(log, what+": changes")
		body := next.Delta(base.Payload)
		if broken {
			body[len(body)-1] ^= 1
			body[40] ^= 1
		}
		w.Header().Set("Content-Type", api.ContentTypeMapDelta)
		w.Write(body)
	}))
	ctx := context.Background()
	report := api.SyncRequest{WGPort: 51820, PQPort: 51821, Caps: []string{api.SyncCapKEMHash}}
	var held *api.SignedNetMap
	version := 0
	step := func(want string) {
		t.Helper()
		version++
		mu.Lock()
		next = deltaMap(version)
		maps[string(api.MapHash(next.Payload))] = next
		mu.Unlock()
		sm, err := c.SyncReport(ctx, report, held)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if !bytes.Equal(sm.Payload, next.Payload) || !bytes.Equal(sm.Sig, next.Sig) {
			t.Fatalf("map %d: not the map the coordinator has", version)
		}
		if s := strings.Join(log, ", "); s != want {
			t.Fatalf("map %d: %q, want %q", version, s, want)
		}
		log, held = nil, sm
	}
	step("nothing: whole")
	step("a map: changes")
	step("a map: changes") // the report by its hash, and the map's all the same
	held = &api.SignedNetMap{Payload: []byte("a map of long ago")}
	step("an unknown map: whole")

	// The changes don't fit: one more request, within the call.
	mu.Lock()
	broken = true
	mu.Unlock()
	step("a map: changes, nothing: whole")
	step("nothing: whole")
	mu.Lock()
	broken = false
	mu.Unlock()
	step("nothing: whole")
	c.mu.Lock()
	pause := time.Until(c.wholeUntil)
	c.wholeUntil = time.Now().Add(-time.Second)
	c.mu.Unlock()
	if pause < deltaRetry/2 || pause > deltaRetry {
		t.Fatalf("maps are asked for whole for %v, want about %v", pause, deltaRetry)
	}
	step("a map: changes")

	// An older coordinator doesn't read the hash.
	mu.Lock()
	reads = false
	mu.Unlock()
	step("a map: whole")

	// Sync names nothing and takes no changes for an answer.
	mu.Lock()
	reads = true
	mu.Unlock()
	if sm, err := c.Sync(ctx, report); err != nil || !bytes.Equal(sm.Payload, next.Payload) {
		t.Fatalf("Sync: %v", err)
	}
	req := report
	req.MapHash, req.Caps = api.MapHash(held.Payload), []string{api.SyncCapMapDelta}
	if _, err := c.Sync(ctx, req); !errors.Is(err, api.ErrMapDelta) {
		t.Fatalf("Sync with changes for an answer: %v, want ErrMapDelta", err)
	}
}
