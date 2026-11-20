// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"context"
	"errors"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/relay/state"
)

// SyncFunc posts one RelaySyncRequest to the coordinator. It returns
// ErrUnchanged when a long-poll ended without a new configuration.
type SyncFunc func(ctx context.Context, req api.RelaySyncRequest) (*api.RelaySyncResponse, error)

// ErrUnchanged: the coordinator had nothing new (long-poll deadline).
var ErrUnchanged = errors.New("relay configuration unchanged")

// SyncInterval is the pace of coordinator syncs when the coordinator
// answers at once (no long-poll).
const SyncInterval = 30 * time.Second

// RunSync reports usage to the coordinator and applies its configuration
// until ctx ends. If the coordinator holds the request (long-poll) the next
// one follows at once; a quick unchanged answer is repeated every
// SyncInterval, a changed one after a second (so pushed changes keep
// flowing). Errors back off from 5 s to 60 s; the relay keeps serving on its
// cached configuration meanwhile (tickets still expire). result is called
// after every attempt, with the configuration to cache on success.
func (r *Relay) RunSync(ctx context.Context, version string, fetch SyncFunc, result func(*state.Config, error)) {
	backoff := 5 * time.Second
	for {
		start := time.Now()
		resp, err := fetch(ctx, r.SyncRequest(version))
		if ctx.Err() != nil {
			return
		}
		var wait time.Duration
		if errors.Is(err, ErrUnchanged) {
			backoff = 5 * time.Second
			result(nil, nil)
			continue // poll again at once: the coordinator holds the request
		}
		if err != nil {
			result(nil, err)
			wait = backoff
			backoff = min(backoff*2, 60*time.Second)
		} else {
			backoff = 5 * time.Second
			cfg, changed := r.Apply(*resp)
			cfg.SyncedAt = r.now()
			result(&cfg, nil)
			wait = SyncInterval - time.Since(start)
			if changed {
				wait = time.Second
			}
		}
		if wait <= 0 {
			continue
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}
