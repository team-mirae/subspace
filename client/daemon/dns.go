// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"time"

	"github.com/team-mirae/subspace/client/meshdns"
)

// DNS upkeep (watchDNS).
const (
	// dnsCheckEvery is how often the DNS hook is asked whether what it set
	// is still in place when nothing said otherwise. The hook reports
	// changes itself (Changes); this is for a report that got lost, and for
	// a hook that has none to make.
	dnsCheckEvery = 5 * time.Minute
	// dnsListenFirst is the wait before the first new try at an address the
	// stub couldn't listen on. It doubles with each try, up to
	// dnsCheckEvery.
	dnsListenFirst = 5 * time.Second
)

// dnsTimes are those waits for one session (tests shorten them; a zero
// value is the constant).
type dnsTimes struct {
	check, listen time.Duration
}

func (t dnsTimes) orDefault() dnsTimes {
	if t.check <= 0 {
		t.check = dnsCheckEvery
	}
	if t.listen <= 0 {
		t.listen = dnsListenFirst
	}
	return t
}

// watchDNS keeps the DNS stub and its hook in place while the session runs.
//
// The hook is installed again when another program overwrote what it set
// (checkDNS). The hook says when that may have happened (Changes: a file it
// depends on was written). It used to be asked every 2 s whether anything
// had (finding W1); now it is asked then, and every dnsCheckEvery.
//
// An address the stub couldn't listen on when it was wanted is tried again
// (listenDNS): its own, without which the node has no mesh DNS for as long
// as the tunnel is up, and the one that takes all of the system's queries.
// The stub listens on UDP and TCP or not at all (finding #64), so a port
// that something else held on either for a moment is enough for that.
func (s *session) watchDNS(ctx context.Context) {
	start := time.Now()
	times := s.dnsTimes.orDefault()
	t := time.NewTimer(times.check)
	defer t.Stop()
	retry := times.listen
	for {
		wait := times.check
		if s.dnsOwed() {
			wait, retry = retry, min(2*retry, times.check)
		} else {
			retry = times.listen
		}
		t.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-s.dnsHook.Changes():
		case <-t.C:
		}
		s.listenDNS()
		s.checkDNS(time.Since(start) < time.Minute)
		s.dnsRuns.Add(1)
	}
}

// dnsOwed reports whether the stub is not listening somewhere it should.
func (s *session) dnsOwed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dns == nil || s.dnsCaptureOwed
}

// listenDNS tries again to listen where the stub couldn't, and applies the
// session's map again when it can: the stub gets its names, and the hook is
// installed for what the stub now answers.
func (s *session) listenDNS() {
	s.mu.Lock()
	stub := s.dns
	s.mu.Unlock()
	if stub == nil {
		addr := s.dnsHook.Listen()
		srv, err := meshdns.Listen(addr, s.d.log)
		if err != nil {
			s.d.log.Debug("mesh DNS still unavailable", "listen", addr, "err", err)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.ctx.Err() != nil {
			srv.Close() // the session ended meanwhile (close)
			return
		}
		s.d.log.Info("mesh DNS available now", "listen", srv.Addr())
		s.dns, s.dnsErr = srv, ""
		if s.netmap != nil {
			s.applyLocked(s.netmap)
		}
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dnsCaptureOwed || s.netmap == nil || s.ctx.Err() != nil {
		return
	}
	a := s.dnsHook.CaptureListen()
	if err := stub.AddListener(a); err != nil {
		s.d.log.Debug("mesh DNS still can't take the system's DNS", "listen", a, "err", err)
		return
	}
	s.d.log.Info("mesh DNS can take the system's DNS now", "listen", a)
	s.dnsCaptureOwed, s.dnsCaptureSaid = false, ""
	s.dnsKey = "" // installed again, for all queries this time
	s.applyLocked(s.netmap)
}

// checkDNS re-applies the DNS hook if another program overwrote it (e.g.
// NetworkManager rewriting resolv.conf). Overwrites while the tunnel is
// coming up (settling) are expected (resolved reacting to the new
// interface) and not counted as a problem.
func (s *session) checkDNS(settling bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// (Not once the session is over: close removes the hook, for good.)
	if s.ctx.Err() != nil || s.dns == nil || s.dnsKey == "" || s.dnsHook.Intact() {
		return
	}
	if settling {
		s.d.log.Info("mesh DNS configuration rewritten while the tunnel came up; re-applying", "method", s.dnsHook.Name())
	} else {
		s.dnsRedo++
		s.d.log.Warn("mesh DNS configuration was overwritten by another program; re-applying", "method", s.dnsHook.Name(), "times", s.dnsRedo)
	}
	s.dnsKey = "" // the next apply installs again
	if m := s.netmap; m != nil && m.MeshDomain != "" {
		if err := s.installDNS(m); err != nil {
			s.dnsErr = err.Error()
			// Nothing else would come back to it before the next map: the
			// maintenance loop applies this one again, as after any step
			// that failed.
			if at := time.Now().Add(s.applyTimes.orDefault().first); s.applyRetryAt.IsZero() || at.Before(s.applyRetryAt) {
				s.applyRetryAt = at
				poke(s.maintPoke)
			}
		} else {
			s.dnsKey, s.dnsErr = s.dnsWant(m), ""
		}
	}
}
