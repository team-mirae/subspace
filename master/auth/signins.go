// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"sync"
	"time"

	"github.com/team-mirae/subspace/master/store"
)

// MaxRecentSignIns is how many sign-ins per user RecentSignIns keeps.
const MaxRecentSignIns = 10

// signInScan is how many of the newest audit entries are searched, once,
// for the sign-ins from before this process started.
const signInScan = 2000

// SignIn is one sign-in: when, and with which key (a Credential.ID).
type SignIn struct {
	Time         time.Time
	CredentialID string
}

// recentSignIns keeps each user's latest sign-ins in memory. The account
// page used to find them by decoding up to 2,000 audit entries on every
// load, under the journal lock that every commit needs (P7). Now the
// journal is read once, for what happened before this process started, and
// each sign-in is added as it happens.
type recentSignIns struct {
	once sync.Once
	mu   sync.Mutex
	by   map[string][]SignIn // user id -> newest first
}

// load reads the sign-ins already in the audit journal, once. Callers that
// are about to record a sign-in call it first, so the journal read doesn't
// find that sign-in too.
func (r *recentSignIns) load(s *store.Store) {
	r.once.Do(func() {
		found := map[string][]SignIn{}
		store.ReadJournal(s, store.Audit, signInScan, func(a store.AuditEntry) bool {
			if a.Action == "auth.login" && a.Actor.UserID != "" && len(found[a.Actor.UserID]) < MaxRecentSignIns {
				found[a.Actor.UserID] = append(found[a.Actor.UserID], SignIn{Time: a.Time, CredentialID: a.Actor.CredentialID})
			}
			return true
		})
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.by == nil {
			r.by = map[string][]SignIn{}
		}
		for id, l := range found {
			for i := len(l) - 1; i >= 0; i-- { // oldest first, so each lands in front
				r.addLocked(id, l[i])
			}
		}
	})
}

func (r *recentSignIns) add(userID string, in SignIn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.by == nil {
		r.by = map[string][]SignIn{}
	}
	r.addLocked(userID, in)
}

// addLocked puts in at its place by time (newest first). The same sign-in
// twice (recorded as it happened and also found in the journal by a first
// read racing with it) is kept once.
func (r *recentSignIns) addLocked(userID string, in SignIn) {
	l := r.by[userID]
	at := 0
	for at < len(l) && l[at].Time.After(in.Time) {
		at++
	}
	for k := at; k < len(l) && l[k].Time.Equal(in.Time); k++ {
		if l[k].CredentialID == in.CredentialID {
			return
		}
	}
	l = append(l, SignIn{})
	copy(l[at+1:], l[at:])
	l[at] = in
	if len(l) > MaxRecentSignIns {
		l = l[:MaxRecentSignIns]
	}
	r.by[userID] = l
}

// RecentSignIns returns the user's latest sign-ins, newest first, at most
// MaxRecentSignIns of them. Sign-ins from before the last start are found
// if they are among the newest 2,000 audit entries.
func (s *Service) RecentSignIns(userID string) []SignIn {
	s.recent.load(s.Store)
	s.recent.mu.Lock()
	defer s.recent.mu.Unlock()
	return append([]SignIn(nil), s.recent.by[userID]...)
}
