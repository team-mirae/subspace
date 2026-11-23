// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"net/http"
	"slices"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/ca"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// RelayTrancheLevel is the relay tranche's level: the least trusted.
const RelayTrancheLevel = 1000

// relayUsagePersistEvery bounds how often a relay's usage report is written
// to the store (each write is an audited commit and re-sends every map);
// a new cap day or a newly reached cap is written at once.
const relayUsagePersistEvery = time.Hour

// relayUsagePersistMin spaces those at-once writes: a relay that keeps
// reporting a different day or cap count gets one commit a minute, not one
// per request.
const relayUsagePersistMin = time.Minute

// relayState is what a relay last reported (in memory).
type relayState struct {
	Report    api.RelaySyncRequest
	LastSeen  time.Time
	Persisted time.Time // when Report was last written to the store
}

// RelayUsage is a relay's last usage report and when it arrived.
type RelayUsage struct {
	Report   api.RelaySyncRequest
	LastSeen time.Time
}

// EnsureRelay creates what relays need if this store predates them (or was
// just initialized): the relay ticket key, and the built-in relay tranche
// with its intermediate (constrained to relay.<mesh_domain>), no subnet and
// no SSH CAs. It is idempotent: run by init and at every start.
func (c *Coordinator) EnsureRelay(actor store.Actor) error {
	now := c.Now().UTC()
	if c.CA.TicketKey() == nil {
		k, err := ca.NewEd25519(c.KEK, db.NewID(), ca.PurposeRelayTicket, "", now)
		if err != nil {
			return err
		}
		if err := c.Store.Update(actor, "ca.relay-ticket-key", func(tx *store.Tx) error { return store.Insert(tx, db.Keys, *k) }); err != nil {
			return err
		}
		if err := c.CA.AddKey(k); err != nil {
			return err
		}
	}
	var exists bool
	c.Store.View(func(v *store.View) error {
		_, exists = db.RelayTranche(v)
		return nil
	})
	if exists {
		return nil // a missing or expiring intermediate is rotated like any other
	}
	tid := db.NewID()
	inter, err := ca.NewIntermediate(c.KEK, c.rootKey(), db.NewID(), tid, model.RelayTrancheName+"."+c.Deploy.MeshDomain, now)
	if err != nil {
		return err
	}
	t := model.Tranche{ID: tid, Name: model.RelayTrancheName, Level: RelayTrancheLevel, Exposed: true, Relay: true,
		Description: "built-in: relays (docs/relay.md)", CreatedAt: now}
	var created bool
	err = c.Store.Update(actor, "tranche.relay", func(tx *store.Tx) error {
		if _, ok := db.RelayTranche(tx); ok {
			return nil
		}
		created = true
		if err := store.Insert(tx, db.Tranches, t); err != nil {
			return err
		}
		return store.Insert(tx, db.Keys, *inter)
	})
	if err != nil || !created {
		return err
	}
	return c.CA.AddKey(inter)
}

// ensureRelayServiceUser returns svc-relay, creating it (or letting it own
// relays in the relay tranche) inside tx.
func ensureRelayServiceUser(tx *store.Tx, relayTranche string) (model.User, error) {
	for _, u := range store.List(tx, db.Users) {
		if u.Username != db.RelayServiceUser {
			continue
		}
		if !slices.Contains(u.EnrollTranches, relayTranche) {
			u.EnrollTranches = append(u.EnrollTranches, relayTranche)
			if err := store.Put(tx, db.Users, u); err != nil {
				return u, err
			}
		}
		return u, nil
	}
	u := model.User{ID: db.NewID(), Username: db.RelayServiceUser, DisplayName: "relay service user (no sign-in)",
		Status: model.UserActive, Roles: []string{model.RoleMember}, EnrollTranches: []string{relayTranche}, CreatedAt: tx.Now()}
	return u, store.Insert(tx, db.Users, u)
}

// RelayUsages returns every relay's last usage report: live if it synced
// since this process started, else the last persisted one.
func (c *Coordinator) RelayUsages(r store.Reader) map[string]RelayUsage {
	m := map[string]RelayUsage{}
	for _, row := range store.List(r, db.RelayUsage) {
		m[row.NodeID] = RelayUsage{Report: row.Report, LastSeen: row.At}
	}
	c.relayMu.Lock()
	defer c.relayMu.Unlock()
	for id, s := range c.relays {
		m[id] = RelayUsage{Report: s.Report, LastSeen: s.LastSeen}
	}
	return m
}

// recordRelayUsage keeps a relay's report in memory and persists it now
// and then.
func (c *Coordinator) recordRelayUsage(an *authedNode, req api.RelaySyncRequest) {
	now := c.Now().UTC()
	c.relayMu.Lock()
	old := c.relays[an.id.NodeID]
	st := &relayState{Report: req, LastSeen: now}
	persist := old == nil || now.Sub(old.Persisted) >= relayUsagePersistEvery ||
		(old.Report.Day != req.Day || old.Report.CapReached != req.CapReached) && now.Sub(old.Persisted) >= relayUsagePersistMin
	if !persist {
		st.Persisted = old.Persisted
	} else {
		st.Persisted = now
	}
	c.relays[an.id.NodeID] = st
	c.relayMu.Unlock()
	if persist {
		err := c.Store.Update(nodeActor(an), "relay.usage", func(tx *store.Tx) error {
			return store.Put(tx, db.RelayUsage, db.RelayUsageRow{NodeID: an.id.NodeID, Report: req, At: now})
		})
		if err != nil {
			c.Log.Warn("relay usage not persisted", "relay", an.id.NodeID, "err", err)
		}
	}
}

// relayConfig computes a relay's configuration from a consistent view; ok
// is false if the caller is not an active relay-tranche node.
func (c *Coordinator) relayConfig(r store.Reader, nodeID string) (api.RelaySyncResponse, uint64, bool) {
	snap := Snapshot(r, c.Now().UTC())
	self, ok := snap.Nodes[nodeID]
	if !ok || !snap.IsRelay(&self) || !snap.Active(&self) {
		return api.RelaySyncResponse{}, 0, false
	}
	resp := api.RelaySyncResponse{TicketKey: c.CA.TicketKey().Public().(ed25519.PublicKey), Denylist: [][]byte{}}
	if rl, ok := store.Get(r, db.Relays, nodeID); ok {
		resp.Enabled = rl.Status == model.RelayActive
	}
	for _, n := range snap.Nodes {
		if !snap.Active(&n) && !snap.IsRelay(&n) {
			resp.Denylist = append(resp.Denylist, n.WGPublicKey)
		}
	}
	slices.SortFunc(resp.Denylist, bytes.Compare)
	resp.RevokedSerials = revokedSerials(snap, c.Now().UTC())
	h := fnv.New64a()
	h.Write(resp.TicketKey)
	h.Write([]byte{map[bool]byte{false: 0, true: 1}[resp.Enabled]})
	for _, k := range resp.Denylist {
		binary.Write(h, binary.BigEndian, uint32(len(k)))
		h.Write(k)
	}
	for _, s := range resp.RevokedSerials {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return resp, h.Sum64(), true // the caller sets Version (outside the view: relayConfigVersion reads the store)
}

// relayConfigVersion turns a configuration digest into a version that grows
// whenever the digest changes. Versions start from the store sequence, which
// only grows and survives restarts, so a restarted coordinator never hands
// out a version a relay already holds for a different configuration.
func (c *Coordinator) relayConfigVersion(nodeID string, digest uint64) uint64 {
	c.relayMu.Lock()
	defer c.relayMu.Unlock()
	cur, ok := c.relayCfg[nodeID]
	if ok && cur.digest == digest {
		return cur.version
	}
	v := max(c.Store.Seq(), 1)
	if ok && v <= cur.version {
		v = cur.version + 1
	}
	c.relayCfg[nodeID] = relayCfgVersion{digest: digest, version: v}
	return v
}

type relayCfgVersion struct{ digest, version uint64 }

// handleRelaySync records a relay's usage and long-polls for its
// configuration (docs/relay.md): only active relay-tranche nodes may call
// it. It answers at once when the relay's KnownVersion is not the current
// version (0 never is), otherwise when the configuration changes (a node
// quarantined, disabled or its owner suspended; the relay record changed),
// or with 204 when the poll times out.
func (c *Coordinator) handleRelaySync(w http.ResponseWriter, r *http.Request) {
	an := callerNode(r)
	if !an.strict {
		apiErr(w, http.StatusConflict, errors.New("node identity changed; renew the node certificate"))
		return
	}
	if c.CA.TicketKey() == nil {
		apiErr(w, http.StatusServiceUnavailable, errors.New("relay ticket key not ready"))
		return
	}
	var req api.RelaySyncRequest
	if err := readJSON(r, &req); err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	var ok bool
	c.Store.View(func(v *store.View) error {
		_, _, ok = c.relayConfig(v, an.id.NodeID)
		return nil
	})
	if !ok {
		apiErr(w, http.StatusForbidden, errors.New("only active relays may sync as relays"))
		return
	}
	req.Version = cleanVersion(req.Version) // printed by hyperspace relay list
	// The report is stored and audited as sent: only a date is a day.
	if _, err := time.Parse(time.DateOnly, req.Day); req.Day != "" && err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("day must be YYYY-MM-DD"))
		return
	}
	c.recordRelayUsage(an, req)

	deadline := time.NewTimer(c.LongPoll)
	defer deadline.Stop()
	for {
		_, changed := c.Store.Watch()
		var resp api.RelaySyncResponse
		var digest uint64
		c.Store.View(func(v *store.View) error {
			resp, digest, ok = c.relayConfig(v, an.id.NodeID)
			return nil
		})
		if !ok {
			apiErr(w, http.StatusForbidden, errors.New("relay is no longer active"))
			return
		}
		resp.Version = c.relayConfigVersion(an.id.NodeID, digest)
		if resp.Version != req.KnownVersion {
			writeJSON(w, http.StatusOK, resp)
			return
		}
		select {
		case <-changed:
		case <-deadline.C:
			w.WriteHeader(http.StatusNoContent) // unchanged; the relay polls again
			return
		case <-r.Context().Done():
			return
		}
	}
}
