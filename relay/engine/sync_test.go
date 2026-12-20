// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/relay/state"
)

func TestRunSync(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a := h.node("node-a")
	h.register(a)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var reqs []api.RelaySyncRequest
	var results []*state.Config
	var errs []error
	fetch := func(ctx context.Context, req api.RelaySyncRequest) (*api.RelaySyncResponse, error) {
		reqs = append(reqs, req)
		if len(reqs) == 1 {
			return &api.RelaySyncResponse{TicketKey: pub2, Enabled: true, Denylist: [][]byte{a.key[:]}}, nil
		}
		return nil, errors.New("coordinator unreachable")
	}
	h.r.RunSync(ctx, "v9", fetch, func(c *state.Config, err error) {
		results = append(results, c)
		errs = append(errs, err)
		if len(results) == 2 {
			cancel()
		}
	})
	if len(reqs) != 2 || reqs[0].Registrations != 1 || reqs[0].Version != "v9" || reqs[1].Registrations != 0 {
		t.Fatalf("requests %+v", reqs)
	}
	if results[0] == nil || string(results[0].TicketKey) != string(pub2) || len(results[0].Denylist) != 1 || !results[0].SyncedAt.Equal(t0) {
		t.Fatalf("first result %+v", results[0])
	}
	if results[1] != nil || errs[1] == nil {
		t.Fatalf("second result %+v %v", results[1], errs[1])
	}
	// Still serving on the cached configuration after the failure.
	var s state.Status
	h.r.Snapshot(&s)
	if !s.Enabled || !s.TicketKeyKnown || s.Denylisted != 1 {
		t.Fatalf("status after failed sync %+v", s)
	}
}

// A coordinator that answers "unchanged" at once, instead of holding the
// request, gets one request per SyncInterval, not a busy loop.
func TestRunSyncPacesQuickUnchanged(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	calls := 0
	fetch := func(ctx context.Context, req api.RelaySyncRequest) (*api.RelaySyncResponse, error) {
		calls++
		return nil, ErrUnchanged
	}
	h.r.RunSync(ctx, "v9", fetch, func(*state.Config, error) {})
	if calls != 1 {
		t.Fatalf("%d sync requests in 300 ms against a coordinator that does not hold them", calls)
	}
}
