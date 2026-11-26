// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/team-mirae/subspace/client/control"
	"github.com/team-mirae/subspace/core/api"
)

// How zeropoint gets its routes through the daemon.
const (
	// gateFetchWait bounds a fetch that is answered at once.
	gateFetchWait = 20 * time.Second
	// gatePollWait bounds one long-poll of the coordinator: its hold and
	// time for the answer. gateCallWait is how long a caller on the socket
	// may be kept for it (zeropoint waits a little longer than that).
	gatePollWait = api.DefaultLongPoll + 20*time.Second
	gateCallWait = gatePollWait + 10*time.Second
	// maxGateWaiters is how many callers may wait for a change at a time,
	// on both sockets together; one more is answered at once, with the
	// whole configuration, as every caller was before v0.5.8.
	maxGateWaiters = 4
)

// gateState is the gate configuration the daemon last handed out, and the
// long-poll for the one after it.
type gateState struct {
	mu      sync.Mutex
	held    *api.GateConfig
	poll    *gatePoll
	waiters int
}

// gatePoll is one long-poll of the coordinator, shared by every caller
// that waits for the same configuration to change: the coordinator keeps
// one poll per gate node and ends an older one when another arrives.
type gatePoll struct {
	done chan struct{} // closed when the poll is over
	cfg  *api.GateConfig
	err  error
}

// GateConfig returns this gate node's routes for the local zeropoint.
//
// known is the version of the configuration the caller holds, or 0 when it
// wants the configuration whatever its version: that is fetched and
// returned at once, as it always was. With the version of the
// configuration this daemon handed out last, the call waits: the daemon
// long-polls the coordinator for another (control.Client.GateConfigPoll,
// naming the lease that configuration came with) and returns it when it
// comes, or unchanged when the coordinator has none within the poll.
// zeropoint used to fetch the whole configuration every 30 seconds, changed
// or not (findings G4); a route change now reaches it when it is made.
//
// A coordinator from before v0.5.8 answers the poll at once with the
// configuration, which is what the caller then gets, as before.
func (d *Daemon) GateConfig(known uint64) (cfg *api.GateConfig, unchanged bool, err error) {
	s, err := d.session()
	if err != nil {
		return nil, false, err
	}
	g := &d.gate
	g.mu.Lock()
	held := g.held
	if known == 0 || held == nil || held.Version != known || g.waiters >= maxGateWaiters {
		g.mu.Unlock()
		cfg, err = d.gateFetch(s)
		return cfg, false, err
	}
	p := g.poll
	if p == nil {
		p = &gatePoll{done: make(chan struct{})}
		g.poll = p
		go d.gatePoll(s, p, held)
	}
	g.waiters++
	g.mu.Unlock()
	t := time.NewTimer(gateCallWait - 5*time.Second)
	defer t.Stop()
	select {
	case <-p.done:
	case <-t.C:
	}
	g.mu.Lock()
	g.waiters--
	g.mu.Unlock()
	select {
	case <-p.done:
	default:
		return nil, true, nil // still waiting: as far as anyone knows, unchanged
	}
	switch {
	case errors.Is(p.err, control.ErrNoChange):
		return nil, true, nil
	case p.err != nil:
		return nil, false, p.err
	}
	return p.cfg, false, nil
}

// gateFetch gets the gate configuration at once and remembers it as the one
// handed out.
func (d *Daemon) gateFetch(s *session) (cfg *api.GateConfig, err error) {
	ctx, cancel := context.WithTimeout(s.ctx, gateFetchWait)
	defer cancel()
	err = s.call(ctx, func(c *control.Client) (err error) {
		cfg, err = c.GateConfig(ctx)
		return err
	})
	if err == nil && cfg != nil {
		d.gate.mu.Lock()
		d.gate.held = cfg
		d.gate.mu.Unlock()
	}
	return cfg, err
}

// gatePoll long-polls the coordinator for the configuration after held and
// hands the answer to everyone who waits on p.
func (d *Daemon) gatePoll(s *session, p *gatePoll, held *api.GateConfig) {
	ctx, cancel := context.WithTimeout(s.ctx, gatePollWait)
	defer cancel()
	var cfg *api.GateConfig
	err := s.call(ctx, func(c *control.Client) (err error) {
		cfg, err = c.GateConfigPoll(ctx, held)
		return err
	})
	g := &d.gate
	g.mu.Lock()
	if err == nil && cfg != nil {
		g.held = cfg
	}
	p.cfg, p.err = cfg, err
	if g.poll == p {
		g.poll = nil
	}
	g.mu.Unlock()
	close(p.done)
}
