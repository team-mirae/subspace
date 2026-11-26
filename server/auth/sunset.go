// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"math"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// SunsetStatus is the classical-auth countdown and PQ readiness shown by
// hyperspace status and the admin dashboard (spec §3b).
type SunsetStatus struct {
	Sunset          string    `json:"sunset"` // last UTC day classical sign-in is accepted
	Cutoff          time.Time `json:"cutoff"` // first refused instant
	Defaulted       bool      `json:"defaulted"`
	DaysLeft        int       `json:"days_left"` // whole days until the cutoff, rounded up; 0 once passed
	Passed          bool      `json:"passed"`
	UsersWithoutPQ  []string  `json:"users_without_pq"`
	AdminsWithoutPQ []string  `json:"admins_without_pq"`
	AllAdminsReady  bool      `json:"all_admins_ready"`
	// LockoutRisk is set from 30 days before the cutoff while any admin
	// lacks a PQ credential (spec §3b "Lockout guard").
	LockoutRisk bool `json:"lockout_risk"`
}

// WarnDays are the thresholds at which users without a PQ credential are
// warned on the sign-in page.
var WarnDays = []int{90, 30, 7, 1}

// DaysLeft returns whole days until cutoff, rounded up (0 once passed).
func DaysLeft(now, cutoff time.Time) int {
	d := cutoff.Sub(now)
	if d <= 0 {
		return 0
	}
	return int(math.Ceil(d.Hours() / 24))
}

// WarnLevel returns the tightest threshold in WarnDays that daysLeft has
// reached (e.g. 30 when 12 days are left), or 0 if none.
func WarnLevel(daysLeft int) int {
	level := 0
	for _, w := range WarnDays {
		if daysLeft <= w {
			level = w
		}
	}
	return level
}

// Countdown is the part of SunsetStatus that the clock alone decides: the
// date, the days left and whether it has passed. Who is ready is left out
// (the lists are empty). Pages show only this, and it reads nothing from
// the store: the sign-in page, which anyone can load as often as they
// like, used to work out every user's readiness on each load (finding
// #106: 29 ms at 100 users).
func (s *Service) Countdown() SunsetStatus {
	now := s.Now()
	return SunsetStatus{
		Sunset: s.Env.Sunset, Cutoff: s.Env.Cutoff, Defaulted: s.Env.SunsetDefaulted,
		DaysLeft: DaysLeft(now, s.Env.Cutoff), Passed: !s.Env.ClassicalAllowed(now),
		UsersWithoutPQ: []string{}, AdminsWithoutPQ: []string{},
	}
}

// sunsetCache holds who lacks a PQ credential, as of one version of the
// user and credential tables.
type sunsetCache struct {
	mu             sync.Mutex
	ok             bool
	users, creds   uint64
	without, admin []string
}

// SunsetStatus computes the current countdown and readiness. Readiness is
// worked out once per change to the users or their credentials.
func (s *Service) SunsetStatus() SunsetStatus {
	st := s.Countdown()
	s.Store.View(func(v *store.View) error {
		uv, _ := store.TableVersion(v, db.Users)
		cv, _ := store.TableVersion(v, db.Credentials)
		c := &s.sunset
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.ok || c.users != uv || c.creds != cv {
			c.without, c.admin = nil, nil
			for _, u := range s.userIndex(v).all {
				if u.Status != model.UserActive || s.HasPQ(v, u.ID) {
					continue
				}
				c.without = append(c.without, u.Username)
				if u.HasRole(model.RoleAdmin) {
					c.admin = append(c.admin, u.Username)
				}
			}
			sort.Strings(c.without)
			sort.Strings(c.admin)
			c.ok, c.users, c.creds = true, uv, cv
		}
		st.UsersWithoutPQ = append(st.UsersWithoutPQ, c.without...)
		st.AdminsWithoutPQ = append(st.AdminsWithoutPQ, c.admin...)
		return nil
	})
	st.UsersWithoutPQ, st.AdminsWithoutPQ = slices.Clip(st.UsersWithoutPQ), slices.Clip(st.AdminsWithoutPQ)
	st.AllAdminsReady = len(st.AdminsWithoutPQ) == 0
	st.LockoutRisk = !st.AllAdminsReady && st.DaysLeft <= 30
	return st
}

// HasPQ reports whether a user has an active post-quantum credential.
func (s *Service) HasPQ(r store.Reader, userID string) bool {
	for _, c := range s.credIndex(r).byUser[userID] {
		if c.Status == model.CredentialActive && c.PQ() {
			return true
		}
	}
	return false
}
