// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/ca"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// GateLease is how long zeropoint may serve from a fetched config.
const GateLease = 10 * time.Minute

// RouteSessionTTL is the default zeropoint session length (spec §3e).
const RouteSessionTTL = 15 * time.Minute

// EnsureRouteKey creates the zeropoint assertion key if this store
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
func (c *Coordinator) handleGateConfig(w http.ResponseWriter, r *http.Request) {
	an := callerNode(r)
	if !an.strict {
		apiErr(w, http.StatusConflict, errors.New("node identity changed; renew first"))
		return
	}
	key := c.CA.RouteKey()
	if key == nil {
		apiErr(w, http.StatusServiceUnavailable, errors.New("route assertion key not ready"))
		return
	}
	root, _ := c.CA.Root()
	now := c.Now().UTC()
	// Read before the view, never inside it: version() takes the store's
	// read lock, and taking it twice deadlocks with a commit that arrives
	// in between (finding #92).
	ver, _, _ := c.version()
	var cfg api.GateConfig
	var forbidden bool
	c.Store.View(func(v *store.View) error {
		self, t, ok := nodeAndTranche(v, an.id.NodeID)
		if !ok || !t.Gate { // before the snapshot: any node can call this (#27)
			forbidden = true
			return nil
		}
		snap := Snapshot(v, now)
		if !snap.Active(&self) {
			forbidden = true
			return nil
		}
		cfg = api.GateConfig{Version: ver, Issued: now, LeaseExpires: now.Add(GateLease), GateDomain: c.Deploy.GateDomain,
			SignInURL: c.Origin + "/zp/authorize", AssertionKey: key.Public().(ed25519.PublicKey), MeshRoot: root.Raw, Routes: []api.GateRoute{},
			RevokedSerials: revokedSerials(snap, now)}
		for _, rt := range store.List(v, db.Routes) {
			if rt.Status != model.RouteActive || !now.Before(rt.ReviewAt) {
				continue
			}
			if rt.GateNodeID != self.ID && rt.GateTrancheID != self.TrancheID {
				continue
			}
			if rt.CheckRules() != nil {
				// A rate, jail or method zeropoint can't read (stored before
				// they were checked): zeropoint would fall back to a default
				// or drop the rule, so the route isn't served until it is
				// corrected (finding #74; `hyperspace status` says which).
				continue
			}
			tn, tt, ok := nodeAndTranche(v, rt.TargetNodeID)
			if !ok || !snap.Active(&tn) {
				continue // target gone or inactive: route fails closed (spec §3 Lifecycle)
			}
			cfg.Routes = append(cfg.Routes, api.GateRoute{ID: rt.ID, Host: c.RouteHost(rt), TargetFQDN: c.FQDN(tn, tt),
				TargetIP: tn.MeshIP4, TargetPort: rt.TargetPort, UpstreamScheme: rt.UpstreamScheme, Access: rt.Access,
				Paths: rt.Paths, Methods: rt.Methods, BodyLimit: rt.BodyLimit, Rate: rt.Rate, Jail: rt.Jail, Geo: rt.Geo,
				DenyAnonymizer: rt.DenyAnonymizer, ReviewAt: rt.ReviewAt,
				// Compress never leaves the coordinator for a route that isn't
				// public, whatever the stored row says.
				CrossOrigin: rt.CrossOrigin, Compress: rt.Compress && rt.Access == model.AccessPublic})
		}
		return nil
	})
	if forbidden {
		apiErr(w, http.StatusForbidden, errors.New("only active nodes in a gate tranche get route configuration"))
		return
	}
	writeJSON(w, http.StatusOK, cfg)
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
	if !found || rt.Access == model.AccessPublic {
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
	b := make([]byte, 18) // jti: zeropoint keeps a replay cache of these
	rand.Read(b)
	now := c.Now().UTC()
	maxSess := now.Add(RouteSessionTTL)
	if sess.AuthClass == model.AuthClassical && maxSess.After(c.Auth.Env.Cutoff) {
		maxSess = c.Auth.Env.Cutoff
	}
	tok := api.SignAssertion(key, api.Assertion{Aud: host, Sub: user.ID, Name: user.Username, Nonce: nonce,
		JTI: base64.RawURLEncoding.EncodeToString(b), IAT: now, EXP: now.Add(api.MaxAssertionLifetime), Auth: sess.AuthClass,
		SessionMax: maxSess})
	return "https://" + host + "/_zp/callback", tok, nil
}
