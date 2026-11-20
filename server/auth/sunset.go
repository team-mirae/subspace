// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"math"
	"sort"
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

// SunsetStatus computes the current countdown and readiness.
func (s *Service) SunsetStatus() SunsetStatus {
	now := s.Now()
	st := SunsetStatus{
		Sunset: s.Env.Sunset, Cutoff: s.Env.Cutoff, Defaulted: s.Env.SunsetDefaulted,
		DaysLeft: DaysLeft(now, s.Env.Cutoff), Passed: !s.Env.ClassicalAllowed(now),
		UsersWithoutPQ: []string{}, AdminsWithoutPQ: []string{},
	}
	s.Store.View(func(v *store.View) error {
		for _, u := range store.List(v, db.Users) {
			if u.Status != model.UserActive || HasPQ(v, u.ID) {
				continue
			}
			st.UsersWithoutPQ = append(st.UsersWithoutPQ, u.Username)
			if u.HasRole(model.RoleAdmin) {
				st.AdminsWithoutPQ = append(st.AdminsWithoutPQ, u.Username)
			}
		}
		return nil
	})
	sort.Strings(st.UsersWithoutPQ)
	sort.Strings(st.AdminsWithoutPQ)
	st.AllAdminsReady = len(st.AdminsWithoutPQ) == 0
	st.LockoutRisk = !st.AllAdminsReady && st.DaysLeft <= 30
	return st
}

// HasPQ reports whether a user has an active post-quantum credential.
func HasPQ(r store.Reader, userID string) bool {
	for _, c := range credentialsOf(r, userID) {
		if c.PQ() {
			return true
		}
	}
	return false
}
