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
// for the admin's hardware key is issued by milestone 3. hardwareKeys is
// the new network's setting for the hardware-key rule
// (HardwareKeysEnforce or HardwareKeysWarn).
func Init(s *store.Store, actor store.Actor, d validate.Deployment, adminUsername, hardwareKeys string) (model.User, error) {
	if actor.Host == "" {
		return model.User{}, errors.New("db: init runs only from a host shell")
	}
	if err := CheckHardwareKeys(hardwareKeys); err != nil {
		return model.User{}, err
	}
	var admin model.User
	err := s.Update(actor, "init", func(tx *store.Tx) error {
		if _, ok := store.Get(tx, Config, ConfigID); ok {
			return ErrInitialized
		}
		if err := store.Insert(tx, Config, ConfigRow{ID: ConfigID, Deployment: d, HardwareKeys: hardwareKeys}); err != nil {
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

// MigrateHardwareKeys records the hardware-key setting on a store written
// before the setting existed, and returns the setting in force:
// HardwareKeysEnforce if the rule was in force on this network already
// (wasEnforced; master serve works that out, cmd/master applyKeyPolicy),
// otherwise HardwareKeysWarn. An upgrade then never starts refusing the
// keys superadmins and admins sign in with; the operator turns that on
// (master config set hardware_keys enforce). A store that has the
// setting is left alone.
func MigrateHardwareKeys(s *store.Store, actor store.Actor, wasEnforced bool) (mode string, migrated bool, err error) {
	err = s.Update(actor, "config.hardware_keys", func(tx *store.Tx) error {
		c, ok := store.Get(tx, Config, ConfigID)
		if !ok {
			return errors.New("the coordinator is not initialized (no deployment config)")
		}
		if mode = c.HardwareKeys; mode != "" {
			return nil
		}
		mode, migrated = HardwareKeysWarn, true
		if wasEnforced {
			mode = HardwareKeysEnforce
		}
		c.HardwareKeys = mode
		return store.Put(tx, Config, c)
	})
	return mode, migrated, err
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
