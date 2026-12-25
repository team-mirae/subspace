// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// GateLease is how long midway may serve from a fetched config.
const GateLease = 10 * time.Minute

// RouteSessionTTL is the default midway session length (spec §3e).
const RouteSessionTTL = 15 * time.Minute

// EnsureRouteKey creates the midway assertion key if this store
// predates it.
func (c *Coordinator) EnsureRouteKey(actor store.Actor) error {
	if c.CA.RouteKey() != nil {
		return nil
	}
	k, err := ca.NewEd25519(c.KEK, db.NewID(), ca.PurposeRouteAssert, "", c.Now().UTC())
	if err != nil {
		return err
	}
	if err := c.Store.Update(actor, "ca.route-key", func(tx *store.Tx) error { return store.Insert(tx, db.Keys, *k) }); err != nil {
		return err
	}
	return c.CA.AddKey(k)
}

// RouteHost is a route's public name.
func (c *Coordinator) RouteHost(r model.Route) string { return r.Host + "." + c.Deploy.GateDomain }

// handleGateConfig returns the routes a gate node serves (spec §3e). Only
// nodes in gate tranches may call it.
//
// With the version and the lease of the configuration it holds
// (api.GateConfigRequest) the caller long-polls: it is answered at once
// when the configuration is another, or when that lease is half over, and
// with 204 at the poll's deadline otherwise. midway used to fetch the
// whole configuration every 30 seconds, changed or not (finding G4); now a
// route change reaches it at once and an idle gate costs a request a
// minute. Without both, as from clients before v0.5.8, the answer comes at
// once every time.
//
// What the node holds is what it says it holds, not what it was last sent:
// an answer that never arrived can't be told from one that did, and going
// by the lease last sent, a gate that lost a refresh was kept waiting until
// the lease it really held had run out, when midway refuses everything.
// Nothing is remembered here, so a restart changes nothing either.
func (c *Coordinator) handleGateConfig(w http.ResponseWriter, r *http.Request) {
	an := callerNode(r)
	if !an.strict {
		apiErr(w, http.StatusConflict, errors.New("node identity changed; renew first"))
		return
	}
	if c.CA.RouteKey() == nil {
		apiErr(w, http.StatusServiceUnavailable, errors.New("route assertion key not ready"))
		return
	}
	var req api.GateConfigRequest
	body, err := readBody(w, r)
	if err == nil && len(bytes.TrimSpace(body)) != 0 { // no body at all is a request without a version
		err = json.Unmarshal(body, &req)
	}
	if err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	id := an.id.NodeID
	polling := req.KnownVersion != 0 && !req.LeaseExpires.IsZero()
	slot := &syncSlot{}
	if polling {
		// One waiting poll per gate node, as for sync: the newer one wins.
		slot = c.gatePolls.enter(id)
		defer c.gatePolls.leave(id, slot)
	}
	deadline := time.NewTimer(c.LongPoll)
	defer deadline.Stop()
	for {
		_, changed := c.Store.Watch()
		expired := c.expiredCh()
		now := c.Now().UTC()
		cfg, ok := c.gateConfig(c.mesh(), id, now)
		if !ok {
			apiErr(w, http.StatusForbidden, errors.New("only active nodes in a gate tranche get route configuration"))
			return
		}
		// The node holds this configuration, under a lease with more than
		// half its time left: nothing to send. (A lease that ends later
		// than one given now is not one of this coordinator's.)
		half := req.LeaseExpires.Add(-GateLease / 2)
		if !polling || cfg.Version != req.KnownVersion || !now.Before(half) || req.LeaseExpires.After(cfg.LeaseExpires) {
			c.noteConfigSize("gate", id, writeLargeJSON(w, r, cfg), len(cfg.RevokedSerials))
			return
		}
		// (At least a moment: a clock that stands still, as in a test, must
		// not make this a busy loop.)
		refresh := time.NewTimer(max(half.Sub(now), 100*time.Millisecond))
		select {
		case <-changed:
		case <-expired: // a route's review date or a node's keys ran out
		case <-refresh.C:
		case <-deadline.C:
			refresh.Stop()
			w.WriteHeader(http.StatusNoContent)
			return
		case <-c.stopping:
			refresh.Stop()
			endPoll(w)
			return
		case <-slot.replaced:
			refresh.Stop()
			w.Header().Set("Retry-After", "1")
			apiErr(w, http.StatusTooManyRequests, errors.New("replaced by a newer poll from this node"))
			return
		case <-r.Context().Done():
			refresh.Stop()
			return
		}
		refresh.Stop()
	}
}

// gateConfig is the configuration of one gate node: ok is false unless the
// node is an active node in a gate tranche.
func (c *Coordinator) gateConfig(mv *meshView, nodeID string, now time.Time) (api.GateConfig, bool) {
	snap := mv.snap
	self, ok := snap.Nodes[nodeID]
	if !ok || !snap.Tranches[self.TrancheID].Gate || !snap.Active(&self) {
		return api.GateConfig{}, false
	}
	root, _ := c.CA.Root()
	cfg := api.GateConfig{Issued: now, LeaseExpires: now.Add(GateLease), GateDomain: c.Deploy.GateDomain,
		SignInURL: c.Origin + "/midway/authorize", AssertionKey: c.CA.RouteKey().Public().(ed25519.PublicKey), MeshRoot: root.Raw, Routes: []api.GateRoute{},
		RevokedSerials: mv.revoked, CallbackOrigin: c.Origin}
	for _, rt := range snap.Routes {
		if rt.Status != model.RouteActive || !now.Before(rt.ReviewAt) {
			continue
		}
		if rt.GateNodeID != self.ID && rt.GateTrancheID != self.TrancheID {
			continue
		}
		if rt.CheckRules() != nil {
			// A rate, jail or method midway can't read (stored before
			// they were checked): midway would fall back to a default
			// or drop the rule, so the route isn't served until it is
			// corrected (finding #74; `master status` says which).
			continue
		}
		tn, ok := snap.Nodes[rt.TargetNodeID]
		if !ok || !snap.Active(&tn) {
			continue // target gone or inactive: route fails closed (spec §3 Lifecycle)
		}
		cfg.Routes = append(cfg.Routes, api.GateRoute{ID: rt.ID, Host: c.RouteHost(rt), TargetFQDN: c.FQDN(tn, snap.Tranches[tn.TrancheID]),
			TargetIP: tn.MeshIP4, TargetPort: rt.TargetPort, UpstreamScheme: rt.UpstreamScheme, Access: rt.Access,
			Paths: rt.Paths, Methods: rt.Methods, BodyLimit: rt.BodyLimit, Rate: rt.Rate, Jail: rt.Jail, Geo: rt.Geo,
			DenyAnonymizer: rt.DenyAnonymizer, ReviewAt: rt.ReviewAt,
			// Compress never leaves the coordinator for a route that isn't
			// public, whatever the stored row says.
			CrossOrigin: rt.CrossOrigin, Compress: rt.Compress && rt.Access == model.AccessPublic})
	}
	// The version is a digest of everything but the times: the same
	// configuration has the same version whenever it is built, on any
	// coordinator process, and another configuration another one.
	undated := cfg
	undated.Issued, undated.LeaseExpires = time.Time{}, time.Time{}
	b, _ := json.Marshal(&undated)
	sum := sha256.Sum256(b)
	cfg.Version = max(binary.BigEndian.Uint64(sum[:8]), 1)
	return cfg, true
}

// RouteAuthorization checks that user may use the route at host and signs
// an assertion for it. It returns the route's callback URL.
func (c *Coordinator) RouteAuthorization(sess model.Session, user model.User, host, nonce string) (string, string, error) {
	key := c.CA.RouteKey()
	if key == nil {
		return "", "", errors.New("routes are not set up")
	}
	if nonce == "" || len(nonce) > 128 {
		return "", "", errors.New("missing state")
	}
	var rt model.Route
	var found bool
	var groups []model.Group
	c.Store.View(func(v *store.View) error {
		for _, r := range store.List(v, db.Routes) {
			if c.RouteHost(r) == host && r.Status == model.RouteActive && c.Now().Before(r.ReviewAt) {
				rt, found = r, true
			}
		}
		groups = store.List(v, db.Groups)
		return nil
	})
	// Only a route visitors sign in to: the gate takes an assertion for no
	// other, and one for a mesh route told a signed-in user that the route
	// exists and whether it lists them.
	if !found || rt.Access != model.AccessUser {
		return "", "", errors.New("no such protected route")
	}
	allowed := slices.Contains(rt.AllowedUsers, user.ID)
	for _, g := range groups {
		if slices.Contains(rt.AllowedGroups, g.ID) && slices.Contains(g.Members, user.ID) {
			allowed = true
		}
	}
	if !allowed {
		return "", "", errors.New("you are not allowed to use this route")
	}
	b := make([]byte, 18) // jti: midway keeps a replay cache of these
	rand.Read(b)
	now := c.Now().UTC()
	maxSess := now.Add(RouteSessionTTL)
	if sess.AuthClass == model.AuthClassical && maxSess.After(c.Auth.Env.Cutoff) {
		maxSess = c.Auth.Env.Cutoff
	}
	tok := api.SignAssertion(key, api.Assertion{Aud: host, Sub: user.ID, Name: user.Username, Nonce: nonce,
		JTI: base64.RawURLEncoding.EncodeToString(b), IAT: now, EXP: now.Add(api.MaxAssertionLifetime), Auth: sess.AuthClass,
		SessionMax: maxSess})
	return "https://" + host + "/_midway/callback", tok, nil
}
