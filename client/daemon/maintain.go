// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/team-mirae/subspace/client/control"
)

// renewBefore is how long before its end the node certificate is renewed.
const renewBefore = 3 * 24 * time.Hour

// A renewal that fails is tried again after renewRetryMin, then after twice
// as long each time, up to renewRetryMax. It used to be tried every 30
// seconds for as long as it failed: for three days, for a node whose
// renewal the coordinator refuses (findings G9).
const (
	renewRetryMin = time.Minute
	renewRetryMax = time.Hour
)

// maintainMax bounds how long the maintenance loop sleeps, whatever is
// next: its timer runs on the monotonic clock, which stops while the
// machine sleeps, and its deadlines are the wall clock's.
const maintainMax = time.Hour

// renewTimes are the renewal's waits for one session (tests shorten them;
// a zero value is the constant).
type renewTimes struct {
	first, most time.Duration
}

func (t renewTimes) orDefault() renewTimes {
	if t.first <= 0 {
		t.first = renewRetryMin
	}
	if t.most <= 0 {
		t.most = renewRetryMax
	}
	return t
}

// maintain does what is due by the clock, when it is due: the map's lease
// running out, another try at a map that couldn't be applied in full, the
// node certificate's renewal and another try at one that failed. Between
// those it sleeps; a new map, or anything else that moves one of them,
// wakes it (maintPoke). It used to look every 30 seconds whether anything
// was due (finding W1).
func (s *session) maintain(ctx context.Context) {
	go s.watchDNS(ctx)
	t := time.NewTimer(maintainMax)
	defer t.Stop()
	for {
		s.maintRuns.Add(1)
		next := s.maintainOnce(ctx, time.Now())
		wait := maintainMax
		if !next.IsZero() {
			// (At least a moment: a deadline that the pass didn't act on
			// must not make this a busy loop.)
			wait = min(max(time.Until(next), 100*time.Millisecond), maintainMax)
		}
		t.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.maintPoke:
		}
	}
}

// maintainOnce does what is due at now and returns when something next is
// (zero: nothing, as things stand).
func (s *session) maintainOnce(ctx context.Context, now time.Time) time.Time {
	s.expireLease(now)

	s.mu.Lock()
	retry := s.applyRetryAt
	s.mu.Unlock()
	if !retry.IsZero() && !now.Before(retry) {
		s.reapply()
	}

	s.mu.Lock()
	save := s.saveRetryAt
	s.mu.Unlock()
	if !save.IsZero() && !now.Before(save) {
		// A renewed certificate that couldn't be saved (renew).
		s.d.mu.Lock()
		err := s.d.st.Save()
		s.d.mu.Unlock()
		s.mu.Lock()
		if s.saveRetryAt = (time.Time{}); err != nil {
			s.saveRetryAt = time.Now().Add(s.renewTimes.orDefault().first)
			s.d.log.Error("the node's state, with its renewed certificate, still can't be saved", "err", err)
		}
		s.mu.Unlock()
	}

	if at, ok := s.renewAt(); ok && !now.Before(at) {
		err := s.renew(ctx, nil)
		if err == nil {
			// Still due at once: the new certificate doesn't carry the name
			// the map has for this node either. Without this it would be
			// renewed again right away, and again.
			if again, _ := s.renewAt(); !time.Now().Before(again) {
				err = errors.New("the renewed certificate doesn't name this node as the network map does")
			}
		}
		times := s.renewTimes.orDefault()
		s.mu.Lock()
		if err != nil && ctx.Err() == nil {
			// (Or as long as a coordinator that rate limits renewals asks.)
			wait := max(min(times.first<<min(s.renewTries, 16), times.most), control.RetryAfter(err))
			s.renewTries++
			s.renewRetryAt = time.Now().Add(wait)
			s.renewErr = "certificate renewal: " + err.Error()
			s.d.log.Warn(s.renewErr, "again_in", wait)
		} else if err == nil {
			s.renewTries, s.renewRetryAt, s.renewErr = 0, time.Time{}, ""
		}
		s.mu.Unlock()
	}

	var next time.Time
	sooner := func(t time.Time) {
		if !t.IsZero() && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	now = time.Now()
	s.mu.Lock()
	if s.netmap != nil && !s.lapsed {
		sooner(s.leaseEndLocked(now))
	}
	sooner(s.applyRetryAt)
	sooner(s.saveRetryAt)
	s.mu.Unlock()
	if at, ok := s.renewAt(); ok {
		sooner(at)
	}
	return next
}

// renewAt is when the node certificate is to be renewed (ok is false when
// there is none): renewBefore before it ends (at half its life, should it
// be shorter than twice that), or at once when the map names this node
// otherwise than the certificate does (a rename: the coordinator then
// retires the certificates with the old name); after a renewal that failed,
// not before its next try.
func (s *session) renewAt() (at time.Time, ok bool) {
	s.d.mu.Lock()
	leaf, err := s.d.st.Leaf()
	s.d.mu.Unlock()
	if err != nil {
		return time.Time{}, false
	}
	at = leaf.NotAfter.Add(-min(renewBefore, leaf.NotAfter.Sub(leaf.NotBefore)/2))
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.netmap; m != nil && m.Self.FQDN != "" && !slices.Contains(leaf.DNSNames, m.Self.FQDN) {
		at = leaf.NotBefore // long past: now
	}
	if s.renewRetryAt.After(at) {
		at = s.renewRetryAt
	}
	return at, true
}
