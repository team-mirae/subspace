// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"time"

	"github.com/team-mirae/subspace/server/ratelimit"
	"github.com/team-mirae/subspace/server/store"
)

// Test access to what the package keeps to itself.

// Decoys returns the made-up credentials for a username.
func (s *Service) Decoys(username string) []CredDesc { return s.decoys(username) }

// PendingCeremonies returns how many ceremonies are waiting.
func (s *Service) PendingCeremonies() int { return s.pending.pending() }

// SetUseLimit replaces the per-user limit on verified key uses.
func (s *Service) SetUseLimit(every time.Duration, burst int) {
	s.uses = ratelimit.New(every, burst, 1000)
}

// IndexBuilds returns something that changes exactly when the credential
// index, the user index or the sunset readiness is built again for r.
func (s *Service) IndexBuilds(r store.Reader) (creds, users any) {
	return s.credIndex(r), s.userIndex(r)
}

// SetHookBeforeUse sets a function to run between an assertion's
// verification and the commit that records its use.
func SetHookBeforeUse(fn func()) { testHookBeforeUse = fn }
