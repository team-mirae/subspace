// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// pruneBatch bounds how many rows one prune commit deletes: its audit row
// lists each of them.
const pruneBatch = 500

// Prune deletes what can no longer be used: sessions past their expiry
// (and classical ones once the sunset has passed) and registration links
// that are used or expired. Nothing ever removed them, so both tables only
// grew (finding #44). It returns how many sessions and links it deleted.
func (s *Service) Prune(actor store.Actor) (sessions, links int, err error) {
	for {
		var ns, nl int
		err := s.Store.Update(actor, "auth.prune", func(tx *store.Tx) error {
			now := tx.Now()
			classical := s.Env.ClassicalAllowed(now)
			for _, x := range store.List(tx, db.Sessions) {
				if ns+nl >= pruneBatch {
					return nil
				}
				if now.Before(x.ExpiresAt) && (classical || x.AuthClass != model.AuthClassical) {
					continue
				}
				if err := store.Delete(tx, db.Sessions, x.ID); err != nil {
					return err
				}
				ns++
			}
			for _, l := range store.List(tx, db.RegLinks) {
				if ns+nl >= pruneBatch {
					return nil
				}
				if l.UsedAt.IsZero() && now.Before(l.ExpiresAt) {
					continue
				}
				if err := store.Delete(tx, db.RegLinks, l.ID); err != nil {
					return err
				}
				nl++
			}
			return nil
		})
		if err != nil {
			return sessions, links, err
		}
		sessions, links = sessions+ns, links+nl
		if ns+nl < pruneBatch {
			return sessions, links, nil
		}
	}
}

// RunMaintenance prunes now and then hourly until stop is closed.
func (s *Service) RunMaintenance(stop <-chan struct{}) {
	actor := store.Actor{Host: "hyperspace:maintenance"}
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		ns, nl, err := s.Prune(actor)
		if s.Log != nil {
			switch {
			case err != nil:
				s.Log.Error("pruning sessions and registration links failed", "err", err)
			case ns+nl > 0:
				s.Log.Info("pruned", "expired_sessions", ns, "spent_links", nl)
			}
		}
		select {
		case <-stop:
			return
		case <-tick.C:
		}
	}
}
