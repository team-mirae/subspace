// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net/http"
	"runtime"
	"sync"
	"time"

	"github.com/team-mirae/subspace/client/control"
	"github.com/team-mirae/subspace/client/sshd"
	"github.com/team-mirae/subspace/core"
	"github.com/team-mirae/subspace/core/api"
)

// The sync loop's waits.
const (
	// A sync that fails, or brings a map that is refused, is followed by the
	// next after a wait from syncRetryMin up to syncRetryMax, longer each
	// time on average and random (jittered), or after what the
	// coordinator's Retry-After asked if that is longer.
	syncRetryMin = time.Second
	syncRetryMax = time.Minute
	// A coordinator that refuses this node's certificate is asked again
	// after a wait from rejectRetryMin up to rejectRetryMax, jittered the
	// same way, for as long as the tunnel is up.
	rejectRetryMin = 30 * time.Second
	rejectRetryMax = 15 * time.Minute
	// A "no change" that comes back within quickAnswer was not held by the
	// coordinator: it is waited after like a failure. Asked again at once,
	// a coordinator that answers 204 at once made the loop spin (finding
	// #126).
	quickAnswer = 5 * time.Second
	// syncGap is the least time from one sync's start to the next's,
	// whatever was answered.
	syncGap = time.Second
	// renewTimeout bounds one renewal. Syncs wait for it.
	renewTimeout = 45 * time.Second
	// askAfter is how long after a sync starts the coordinator is asked for
	// the time, if it is still not known, and askTimeout how long that may
	// take (askTime).
	askAfter   = 2 * time.Second
	askTimeout = 10 * time.Second
)

// syncTimes are those for one session (tests shorten them; a zero value is
// the constant).
type syncTimes struct {
	retryMin, retryMax, rejectMin, rejectMax, quick, gap, ask time.Duration
}

func (t syncTimes) orDefault() syncTimes {
	for _, f := range []struct {
		v   *time.Duration
		def time.Duration
	}{{&t.retryMin, syncRetryMin}, {&t.retryMax, syncRetryMax}, {&t.rejectMin, rejectRetryMin}, {&t.rejectMax, rejectRetryMax},
		{&t.quick, quickAnswer}, {&t.gap, syncGap}, {&t.ask, askAfter}} {
		if *f.v <= 0 {
			*f.v = f.def
		}
	}
	return t
}

// jittered is the wait after another failure in a row, prev the wait after
// the one before (zero: none): "decorrelated jitter", a random time from lo
// to three times prev (three times lo, the first time), at most hi. Nodes
// that failed together (a coordinator restarting, all of them behind one
// address) come back spread out, not in lockstep each time (round-7 #205).
func jittered(prev, lo, hi time.Duration) time.Duration {
	up := min(3*max(prev, lo), hi)
	if up <= lo {
		return lo
	}
	return lo + mrand.N(up-lo+1)
}

// newClient makes the session's control client from the certificate in the
// state: a new client has connections of its own, so this is also how a
// connection that may be dead is left behind.
func (s *session) newClient() error {
	s.d.mu.Lock()
	defer s.d.mu.Unlock()
	return s.newClientLocked()
}

// newClientLocked is newClient with the daemon's lock held.
func (s *session) newClientLocked() error {
	key, err := s.d.st.Identity()
	if err != nil {
		return err
	}
	chain := s.d.st.CertChain
	// Enrolled: the coordinator is authenticated by the pinned mesh root
	// only, never the public web PKI (finding #11; CAFile is first contact
	// only).
	c, err := control.NewPinned(s.d.st.Server, s.d.st.RootCA, &tls.Certificate{Certificate: chain, PrivateKey: key})
	if err != nil {
		return err
	}
	c.Dated = s.d.clock.Answered
	s.mu.Lock()
	s.client, s.clientLeaf = c, nil
	if len(chain) > 0 {
		s.clientLeaf = chain[0]
	}
	s.mu.Unlock()
	return nil
}

// askTime asks the coordinator for the time, if the syncs' answers don't
// tell it: the first sync of a daemon that holds the current map is a
// long-poll, whose answer comes too late to say much, and so are all of an
// idle node's. It waits first, a moment for the answer to a sync that is no
// long-poll, or else for the connection the sync made; not at all when the
// session starts, for its first messages to peers are dated within that
// moment. One at a time.
func (s *session) askTime(ctx context.Context, c *control.Client, wait time.Duration) {
	if !s.d.clock.Vague() || !s.asking.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer s.asking.Store(false)
		ctx, cancel := context.WithTimeout(ctx, wait+askTimeout)
		defer cancel()
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if !s.d.clock.Vague() {
			return
		}
		if err := c.AskTime(ctx); err != nil && ctx.Err() == nil {
			s.d.log.Debug("asking the coordinator for the time", "err", err)
		}
	}()
}

// gate is a lock that is waited for with a context. The zero value is
// open.
type gate struct {
	once sync.Once
	ch   chan struct{}
}

// enter takes the gate, or reports false when ctx ends first.
func (g *gate) enter(ctx context.Context) bool {
	g.once.Do(func() { g.ch = make(chan struct{}, 1) })
	select {
	case g.ch <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (g *gate) leave() { <-g.ch }

// currentClient is the control client to make a call with.
func (s *session) currentClient() *control.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.client
}

// syncClient is the client for the next sync, and the certificate it was
// made with. It waits for a renewal that is under way: a sync sent with the
// certificate that is being replaced reaches a coordinator from before
// v0.5.8 after it has retired that certificate, and is answered 401 (finding
// #93).
func (s *session) syncClient(ctx context.Context) (c *control.Client, leaf []byte, ok bool) {
	if !s.renewing.enter(ctx) {
		return nil, nil, false
	}
	s.mu.Lock()
	c, leaf = s.client, s.clientLeaf
	s.mu.Unlock()
	s.renewing.leave()
	return c, leaf, true
}

// errLogEvery is how often the same sync error is logged again while it
// lasts.
const errLogEvery = 5 * time.Minute

// setErr shows msg as the session's error and logs it, with args. The same
// msg again within errLogEvery of its last line is counted, not logged: a
// loop that failed many times a second filled the log with one line
// (round-7 #203).
func (s *session) setErr(msg string, args ...any) {
	now := time.Now()
	s.mu.Lock()
	s.err = msg
	same := msg == s.errLogged
	log := !same || now.Sub(s.errLoggedAt) >= errLogEvery
	repeats := s.errRepeats
	if log {
		s.errLogged, s.errLoggedAt, s.errRepeats = msg, now, 0
	} else {
		s.errRepeats++
	}
	s.mu.Unlock()
	if !log {
		return
	}
	if same && repeats > 0 {
		args = append(args, "repeated", repeats)
	}
	s.d.log.Warn(msg, args...)
}

// syncRequest is the next sync's request: the version of the map held, and
// the node's report in full (the control client sends its hash instead
// while the coordinator holds it: control.Client.SyncReport). needKEM asks
// for every peer's ML-KEM key in full.
func (s *session) syncRequest(needKEM bool) api.SyncRequest {
	s.mu.Lock()
	known := uint64(0)
	if s.netmap != nil {
		known = s.netmap.Version
	}
	s.mu.Unlock()
	req := api.SyncRequest{KnownVersion: known, Endpoints: localEndpoints(s.dp.Port()), WGPort: s.dp.Port(), PQPort: s.dp.Port() + 1,
		SSHPort: s.ssh.Port(), Observed: s.observed(), ClientVersion: core.Version, SSHHostLegacy: sshd.SystemDropInLegacy(), Datapath: s.dp.Kind(), OS: runtime.GOOS, Arch: runtime.GOARCH,
		// This client keeps its peers' ML-KEM keys (s.kem), so a map may
		// name by its hash a key it was sent before. And its key exchange
		// answers an Init2 (pq.Peer.RespTag) and opens sealed frames
		// (pq.Peer.Sealed), which the coordinator tells its peers.
		Caps: []string{api.SyncCapKEMHash, api.SyncCapPQRespTag, api.SyncCapPQSealed}, NeedKEM: needKEM,
		// This session's token, part of the report: the coordinator passes
		// it to the peers that may open connections here, which re-key at
		// once when it is another one (this daemon started over).
		Instance: s.instance,
		// The peers this node left out of its map because their keys are
		// not the ones their node id had before (pinStore).
		KeyChanges: s.d.pins.changed()}
	if s.sock != nil {
		req.Mapped, req.NAT = s.rel.Mapped()
		// WireGuard's socket is the daemon's: it takes key-exchange frames
		// there too (pq.Peer.WGPath).
		req.Caps = append(req.Caps, api.SyncCapPQWGPort)
	}
	return req
}

// syncLoop long-polls the coordinator for the node's map for as long as the
// session lasts. Nothing the coordinator answers ends it: a node whose
// certificate is refused fails closed and keeps asking, less and less
// often. It used to stop at the first 401, and the node stayed out until
// someone restarted the daemon, although what had gone wrong (a renewal
// whose answer was lost, a coordinator restored from a backup) could be put
// right on the coordinator (finding #93).
func (s *session) syncLoop(ctx context.Context) {
	times := s.syncTimes.orDefault()
	var (
		wait    time.Duration // before the next sync
		backoff time.Duration // the last wait after a failure
		reject  time.Duration // the last wait after a refused certificate
		again   bool          // the last 401 was answered with another certificate, at once
		needKEM bool          // the last map named ML-KEM keys this node doesn't hold
		// hold: wait follows a failure, and is waited out whatever asks
		// for a sync meanwhile; except, when kickEnds, a change of network
		// (a kick after the one counted in kicksAt).
		hold     bool
		kickEnds bool
		kicksAt  uint64
		ask      time.Duration // how long after this sync the time is asked for (askTime)
	)
	// failed sets the wait after a failure: the backoff, a longer one each
	// time (jittered), or what the coordinator asked for (Retry-After) if
	// that is longer. err is the failure (nil: the coordinator answered, and
	// what it answered won't do): only one without an answer from the
	// coordinator may be cut short by a change of network.
	failed := func(err error) {
		var he *control.HTTPError
		answered := err == nil || errors.As(err, &he)
		backoff = jittered(backoff, times.retryMin, times.retryMax)
		wait = max(backoff, control.RetryAfter(err))
		hold, kickEnds, kicksAt = true, !answered, s.kicks.Load()
	}
	for ctx.Err() == nil {
		if wait > 0 {
			t := time.NewTimer(wait)
		waiting:
			for {
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-s.resync:
					// Something changed that the next sync may put right: now,
					// unless this is the wait after a failure. That one is
					// waited out: a renewal pokes for a sync, and when it was
					// rate limited the loop, which skipped the wait for that,
					// asked many times a second until the Retry-After was over
					// (round-7 #203). The sync after the wait reports what
					// changed all the same.
					if !hold || (kickEnds && s.kicks.Load() != kicksAt) {
						break waiting
					}
				case <-t.C:
					break waiting
				}
			}
			t.Stop()
			wait, hold = 0, false
		}
		c, leaf, ok := s.syncClient(ctx)
		if !ok {
			return
		}
		// Whoever asked for a sync before this one is built gets it now.
		select {
		case <-s.resync:
		default:
		}
		s.askTime(ctx, c, ask)
		ask = times.ask
		req := s.syncRequest(needKEM)
		rctx, rcancel := context.WithCancel(ctx)
		go func() {
			select {
			case <-s.resync:
				rcancel()
			case <-rctx.Done():
			}
		}()
		start := time.Now()
		// The report in full, or by its hash when it is the one the
		// coordinator took last (finding G5): the client keeps track, and is
		// the same one from sync to sync for that. The map comes back whole
		// and signed, however much of it was sent.
		s.mu.Lock()
		held := s.signed
		s.mu.Unlock()
		sm, err := c.SyncReport(rctx, req, held)
		cut := rctx.Err() != nil && ctx.Err() == nil
		rcancel()
		took := time.Since(start)
		var he *control.HTTPError
		switch {
		case ctx.Err() != nil:
			return
		case err != nil && cut: // resync requested: report the new state now
		case err == nil:
			refused, missing := s.takeMap(sm)
			switch {
			case refused != "":
				// The coordinator answers at once while our version differs
				// from its own, so asking again at once would spin.
				s.setErr(refused)
				failed(nil)
			case missing > 0 && needKEM:
				// Asked for every key, and still sent a map without them.
				s.setErr(fmt.Sprintf("the coordinator's network map names %d ML-KEM keys by a hash this node holds no key for, also when asked for the keys; keeping the map held", missing))
				failed(nil)
			case missing > 0:
				// Not applied, not stored: the map held stays, and the next
				// sync asks for the keys, with the version actually held.
				needKEM = true
			default:
				needKEM = false
				backoff, reject, again = 0, 0, false
			}
		case errors.Is(err, control.ErrNoChange):
			s.mu.Lock()
			s.err = ""
			s.mu.Unlock()
			reject, again = 0, false
			if took < times.quick {
				failed(nil)
			} else {
				backoff = 0
			}
		case errors.As(err, &he) && he.Status == http.StatusConflict:
			// This certificate is good for renewing only (the node's owner,
			// tranche or name changed, or it is expired or superseded):
			// renew into the current one, then ask again.
			if rerr := s.renew(ctx, c); rerr != nil {
				// The renewal is rate limited or failing, and the next sync
				// would get the same 409 at once.
				failed(rerr)
				s.setErr("the coordinator wants the node certificate renewed, and the renewal failed: "+rerr.Error(), "again_in", wait.Round(time.Millisecond))
			}
		case errors.As(err, &he) && he.Status == http.StatusUnauthorized:
			// Refused: the node fails closed, and asks again with a client
			// made anew from the certificate in the state.
			s.failClosed()
			if nerr := s.newClient(); nerr != nil {
				s.d.log.Warn("making a control client anew", "err", nerr)
			}
			s.mu.Lock()
			other := !bytes.Equal(s.clientLeaf, leaf)
			s.mu.Unlock()
			if other && !again {
				// The state holds another certificate than the one that was
				// refused (a renewal finished while this sync was on its
				// way): that one at once, once.
				again = true
				break
			}
			again = false
			reject = jittered(reject, times.rejectMin, times.rejectMax)
			wait = max(reject, he.RetryAfter)
			// (A network change may end this wait, as it did before: the
			// control client is made anew then.)
			hold, kickEnds, kicksAt = true, true, s.kicks.Load()
			s.setErr(fmt.Sprintf("the coordinator refuses this node's certificate (%s): the node was deleted or revoked there, or the certificate is not the one on record. "+
				"The node has no peers meanwhile and asks again, less often each time (at most every %s). If the node was deleted, or this doesn't pass: "+
				"have it deleted on the coordinator (master node delete), then run subspace logout and subspace up --server ... --tranche ... to enroll it again",
				he.Msg, times.rejectMax.Round(time.Second)), "again_in", wait.Round(time.Second))
		default:
			failed(err)
			s.setErr("sync: "+err.Error(), "again_in", wait.Round(time.Millisecond))
		}
		if left := times.gap - time.Since(start); left > wait && !cut {
			wait = left
		}
	}
}

// takeMap checks a map the coordinator sent and, if it may replace the one
// held, applies and stores it. Otherwise it says why not (refused), or how
// many of its peers' ML-KEM keys it names by a hash this node has no key
// for (missing): such a map is neither applied nor stored.
//
// The keys kept (s.kem) complete the map and are stored beside it: the
// signed map on disk names by hash what the coordinator had sent before.
func (s *session) takeMap(sm *api.SignedNetMap) (refused string, missing int) {
	s.d.mu.Lock()
	nodeID := s.d.st.NodeID
	s.d.mu.Unlock()
	m, err := sm.Verify(s.key)
	if err != nil || m.Self.NodeID != nodeID {
		return "received a network map not signed by the pinned coordinator key; ignoring it", 0
	}
	s.mu.Lock()
	held := s.netmap
	s.mu.Unlock()
	if !newerMap(held, m, time.Now()) {
		return fmt.Sprintf("received a network map issued %s, older than the current one (%s); ignoring it (is the coordinator's clock wrong?)",
			m.Issued.UTC().Format(time.RFC3339), held.Issued.UTC().Format(time.RFC3339)), 0
	}
	// (Only for a map that is taken: resolving one in full also forgets
	// the keys of nodes it doesn't list.)
	if lacking := s.kem.Resolve(m); len(lacking) > 0 {
		s.d.log.Info("the network map names ML-KEM keys this node doesn't hold; asking for them", "peers", len(lacking))
		return "", len(lacking)
	}
	s.apply(s.pinned(m))
	s.mu.Lock()
	s.signed = sm
	s.mu.Unlock()
	keys := s.kem.Keys()
	s.d.mu.Lock()
	s.d.st.NetMap, s.d.st.KEMKeys = sm, keys
	if pins, changed := s.d.pins.snapshot(); changed {
		s.d.st.Pins = pins
	}
	s.d.st.ExitNodeID = *s.d.exitID.Load()
	err = s.d.st.Save()
	s.d.mu.Unlock()
	if err != nil {
		s.d.log.Warn("saving the network map", "err", err)
		return "", 0
	}
	s.mu.Lock()
	s.saveRetryAt = time.Time{} // whatever was owed is on disk with it
	s.mu.Unlock()
	return "", 0
}

// mapClockSlack is how far a map's issue time may be from this node's
// clock and still count as fresh.
const mapClockSlack = 5 * time.Minute

// newerMap decides whether a verified map m may replace the held one.
// Never go back: a correctly signed but older map (a replay within its
// lease) could undo a quarantine or revocation. One exception: a held map
// issued in the future by this node's clock came from a coordinator whose
// clock ran ahead; once it is corrected, a map that is fresh by this
// node's clock replaces it (a replay can't be fresher than its original),
// rather than every map being refused until the future time arrives.
func newerMap(held, m *api.NetMap, now time.Time) bool {
	if held == nil || !m.Issued.Before(held.Issued) {
		return true
	}
	return held.Issued.After(now.Add(mapClockSlack)) && m.Issued.After(now.Add(-mapClockSlack)) && !m.Issued.After(now.Add(mapClockSlack))
}

// renew gets a new node certificate for the same key, saves it, and puts
// it to use: a control client made with it, and the relays registered with
// it. from is the client of the call that was told to renew (409), or nil
// for a renewal that is due by the clock.
//
// One renewal at a time. The maintenance loop and the sync loop both ask,
// and two at once each got a certificate, of which a coordinator from
// before v0.5.8 accepts only the one it issued last; whichever was saved
// last was kept, and if that was the first, the node was locked out
// (finding #93). A caller that waited for another's renewal has nothing
// left to do.
//
// The sync under way is ended first, and the next one waits (syncClient):
// between the coordinator's commit and the new client being in place, a
// sync with the old certificate would be refused.
func (s *session) renew(ctx context.Context, from *control.Client) error {
	if !s.renewing.enter(ctx) {
		return ctx.Err()
	}
	defer s.renewing.leave()
	c := s.currentClient()
	if from != nil && c != from {
		return nil // renewed meanwhile: the caller's client is replaced
	}
	if from == nil {
		if at, ok := s.renewAt(); !ok || time.Now().Before(at) {
			return nil // renewed meanwhile, by a call that was told to
		}
	}
	poke(s.resync)
	rctx, cancel := context.WithTimeout(ctx, renewTimeout)
	cr, err := c.Renew(rctx)
	cancel()
	if err != nil {
		return err
	}
	if len(cr.CertChain) == 0 {
		return errors.New("renewal returned no certificate")
	}
	leaf, err := x509.ParseCertificate(cr.CertChain[0])
	if err != nil {
		return err
	}
	// The renewed certificate must be for this node's key, and not over
	// already: a wrong one would lock the node out of the coordinator.
	s.d.mu.Lock()
	id, err := s.d.st.Identity()
	s.d.mu.Unlock()
	switch {
	case err != nil:
		return err
	case !samePublicKey(leaf.PublicKey, &id.PublicKey):
		return errors.New("renewal returned a certificate for another key")
	case !time.Now().Before(leaf.NotAfter):
		return fmt.Errorf("renewal returned a certificate that expired on %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	// Saved before it is used: its first use is what retires the one
	// before it on the coordinator, and a process that ended between the
	// two would start again with a certificate that no longer works.
	s.d.mu.Lock()
	s.d.st.CertChain = cr.CertChain
	if len(leaf.DNSNames) > 0 {
		s.d.st.FQDN = leaf.DNSNames[0]
	}
	err = s.d.st.Save()
	s.d.mu.Unlock()
	if err != nil {
		// Used all the same: a coordinator from before v0.5.8 has retired
		// the old one by now, so there is nothing to go back to, and one
		// from v0.5.8 on answers a renewal asked again (after a restart
		// with the old certificate) with this same one. Every map saves the
		// state again; so does the maintenance loop until it works.
		s.d.log.Error("the renewed node certificate could not be saved; it is in use, and will be saved with the next change", "err", err)
		s.mu.Lock()
		s.saveRetryAt = time.Now().Add(s.renewTimes.orDefault().first)
		s.mu.Unlock()
		poke(s.maintPoke)
	}
	s.d.log.Info("node certificate renewed", "not_after", cr.NotAfter)
	if err := s.newClient(); err != nil {
		return err
	}
	// Relays drop registrations made with a certificate the coordinator
	// retires (a rename or identity change): register with the new one now.
	if s.rel != nil {
		s.rel.Reregister()
	}
	return nil
}

// call makes a call to the coordinator with the session's control client.
// One that is answered 409 is repeated after a renewal: the certificate is
// good for renewing only, whatever the call. One that is answered 401 by a
// client that has been replaced since (a renewal finished while the call
// was on its way) is repeated with the new one.
func (s *session) call(ctx context.Context, f func(*control.Client) error) error {
	c := s.currentClient()
	err := f(c)
	var he *control.HTTPError
	if !errors.As(err, &he) {
		return err
	}
	switch he.Status {
	case http.StatusConflict:
		if rerr := s.renew(ctx, c); rerr != nil {
			return fmt.Errorf("%w (and renewing the node certificate failed: %v)", err, rerr)
		}
		if s.currentClient() == c {
			return err // nothing was renewed: asking again changes nothing
		}
	case http.StatusUnauthorized:
		if s.currentClient() == c {
			return err
		}
	default:
		return err
	}
	return f(s.currentClient())
}
