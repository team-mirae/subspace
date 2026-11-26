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
	"sync"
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

// gateSends remembers the configuration each gate node was last sent and
// the lease it came with, so a long-poll knows when the node needs a fresh
// one.
type gateSends struct {
	mu sync.Mutex
	m  map[string]gateSent
}

type gateSent struct {
	version uint64
	lease   time.Time
}

func (g *gateSends) get(nodeID string) (gateSent, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.m[nodeID]
	return s, ok
}

func (g *gateSends) put(nodeID string, s gateSent) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m == nil {
		g.m = map[string]gateSent{}
	}
	g.m[nodeID] = s
}

// handleGateConfig returns the routes a gate node serves (spec §3e). Only
// nodes in gate tranches may call it.
//
// With the version it holds (api.GateConfigRequest.KnownVersion) the caller
// long-polls: it is answered at once when the configuration is another, or
// when the lease of the one it was sent is half over, and with 204 at the
// poll's deadline otherwise. zeropoint used to fetch the whole
// configuration every 30 seconds, changed or not (finding G4); now a route
// change reaches it at once and an idle gate costs a request a minute.
// Without a version, as from clients before v0.5.8, the answer comes at
// once every time.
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
	slot := &syncSlot{}
	if req.KnownVersion != 0 {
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
		// The node holds what it was last sent, and its lease has more
		// than half its time left: nothing to send. Without a record of
		// that (a restart here) it gets a new lease now.
		last, have := c.gateSent.get(id)
		half := last.lease.Add(-GateLease / 2)
		if req.KnownVersion == 0 || cfg.Version != req.KnownVersion || !have || last.version != cfg.Version || !now.Before(half) {
			c.gateSent.put(id, gateSent{version: cfg.Version, lease: cfg.LeaseExpires})
			writeJSON(w, http.StatusOK, cfg)
			return
		}
		refresh := time.NewTimer(half.Sub(now))
		select {
		case <-changed:
		case <-expired: // a route's review date or a node's keys ran out
		case <-refresh.C:
		case <-deadline.C:
			refresh.Stop()
			w.WriteHeader(http.StatusNoContent)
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
		SignInURL: c.Origin + "/zp/authorize", AssertionKey: c.CA.RouteKey().Public().(ed25519.PublicKey), MeshRoot: root.Raw, Routes: []api.GateRoute{},
		RevokedSerials: mv.revoked}
	for _, rt := range snap.Routes {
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
