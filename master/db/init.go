// SPDX-License-Identifier: BSD-2-Clause

package db

import (
	"errors"
	"fmt"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/store"
)

// ErrInitialized is returned by Init on a store that already has a config.
var ErrInitialized = errors.New("db: already initialized")

// Init writes the deployment config and the first admin user, in one
// commit, from a host shell (spec §3a "Bootstrap"). The registration link
// for the admin's hardware key is issued by milestone 3.
func Init(s *store.Store, actor store.Actor, d validate.Deployment, adminUsername string) (model.User, error) {
	if actor.Host == "" {
		return model.User{}, errors.New("db: init runs only from a host shell")
	}
	var admin model.User
	err := s.Update(actor, "init", func(tx *store.Tx) error {
		if _, ok := store.Get(tx, Config, ConfigID); ok {
			return ErrInitialized
		}
		if err := store.Insert(tx, Config, ConfigRow{ID: ConfigID, Deployment: d}); err != nil {
			return err
		}
		admin = model.User{
			ID: NewID(), Username: adminUsername, Status: model.UserActive,
			Roles: []string{model.RoleSuperadmin}, CreatedAt: tx.Now(),
		}
		return store.Insert(tx, Users, admin)
	})
	return admin, err
}

// HostSettingsChange describes how .env changed since the last start.
type HostSettingsChange struct {
	Changed     bool
	Old, New    string // sunset dates
	MovedLater  bool   // the sunset was postponed: warn and notify admins
	FirstRecord bool   // no previous value was stored
}

// RecordHostSettings compares the host environment with the values seen at
// the previous start and, if they differ, records the change; the store
// writes the audit row (spec §3b "Value changed between restarts").
func RecordHostSettings(s *store.Store, actor store.Actor, env *hostenv.Env) (HostSettingsChange, error) {
	var ch HostSettingsChange
	err := s.Update(actor, "host.env", func(tx *store.Tx) error {
		prev, ok := store.Get(tx, HostState, HostStateID)
		ch.FirstRecord = !ok
		if ok && prev.ClassicalAuthSunset == env.Sunset {
			return nil
		}
		ch.Changed, ch.Old, ch.New = true, prev.ClassicalAuthSunset, env.Sunset
		if ok {
			oldDay, err := hostenv.ParseSunset(prev.ClassicalAuthSunset)
			if err != nil {
				return fmt.Errorf("stored sunset is invalid: %w", err)
			}
			newDay, _ := hostenv.ParseSunset(env.Sunset)
			ch.MovedLater = newDay.After(oldDay)
		}
		return store.Put(tx, HostState, HostStateRow{ID: HostStateID, ClassicalAuthSunset: env.Sunset})
	})
	return ch, err
}
