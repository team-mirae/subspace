// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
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
// since this process started, else the last persisted one. Callers hold a
// view, so relayMu is taken inside one: nothing may call the store while
// holding relayMu (finding #92).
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

// relayConfig computes a relay's configuration from a view; ok is false if
// the caller is not an active relay-tranche node.
func (c *Coordinator) relayConfig(mv *meshView, nodeID string) (api.RelaySyncResponse, bool) {
	snap := mv.snap
	self, ok := snap.Nodes[nodeID]
	if !ok || !snap.IsRelay(&self) || !snap.Active(&self) {
		return api.RelaySyncResponse{}, false
	}
	resp := api.RelaySyncResponse{TicketKey: c.CA.TicketKey().Public().(ed25519.PublicKey), Denylist: [][]byte{}, RevokedSerials: mv.revoked}
	for _, rl := range mv.relays {
		if rl.NodeID == nodeID {
			resp.Enabled = rl.Status == model.RelayActive
			// The tranches it may carry traffic for (ids, as in node
			// certificates): the relay refuses nodes of other tranches
			// itself. Leaving a relay out of their maps didn't stop a node
			// that guessed its address (finding #103).
			resp.Serves = slices.Sorted(slices.Values(rl.Serves))
		}
	}
	held := map[string]bool{} // keys of the nodes there are
	for _, n := range snap.Nodes {
		held[string(n.WGPublicKey)] = true
		if !snap.Active(&n) && !snap.IsRelay(&n) {
			resp.Denylist = append(resp.Denylist, n.WGPublicKey)
		}
	}
	// Deleted nodes: their last tickets are good for up to a map lease, and
	// their certificates until they expire or the relay learns they are
	// revoked (finding #50). A key that a node holds again (enrolled anew,
	// with a new approval) is that node's to answer for.
	for _, tb := range mv.tombs {
		if !held[string(tb.WGPublicKey)] {
			resp.Denylist = append(resp.Denylist, tb.WGPublicKey)
		}
	}
	slices.SortFunc(resp.Denylist, bytes.Compare)
	resp.Denylist = slices.CompactFunc(resp.Denylist, bytes.Equal)
	resp.Version = relayConfigVersion(&resp)
	return resp, true
}

// relayConfigVersion is a configuration's version: a digest of its content
// (never 0). The same configuration has the same version on every
// coordinator process, and another configuration another one. (Until v0.5.7
// versions were counters kept in memory and restarted from the store
// sequence; after a restart one could come out equal to what a relay held
// for an earlier configuration, and that relay was told "unchanged" while
// its denylist was stale: finding #108.)
func relayConfigVersion(resp *api.RelaySyncResponse) uint64 {
	h := sha256.New()
	field := func(b []byte) {
		binary.Write(h, binary.BigEndian, uint32(len(b)))
		h.Write(b)
	}
	list := func(n int) { binary.Write(h, binary.BigEndian, uint32(n)) }
	field(resp.TicketKey)
	field([]byte{map[bool]byte{false: 0, true: 1}[resp.Enabled]})
	list(len(resp.Denylist))
	for _, k := range resp.Denylist {
		field(k)
	}
	list(len(resp.RevokedSerials))
	for _, s := range resp.RevokedSerials {
		field([]byte(s))
	}
	list(len(resp.Serves))
	for _, s := range resp.Serves {
		field([]byte(s))
	}
	return max(binary.BigEndian.Uint64(h.Sum(nil)), 1)
}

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
	if err := readJSON(w, r, &req); err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	if _, ok := c.relayConfig(c.mesh(), an.id.NodeID); !ok {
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
		expired := c.expiredCh()
		resp, ok := c.relayConfig(c.mesh(), an.id.NodeID)
		if !ok {
			apiErr(w, http.StatusForbidden, errors.New("relay is no longer active"))
			return
		}
		if resp.Version != req.KnownVersion {
			writeJSON(w, http.StatusOK, resp)
			return
		}
		select {
		case <-changed:
		case <-expired: // a node's keys ran out: its key joins the denylist
		case <-deadline.C:
			w.WriteHeader(http.StatusNoContent) // unchanged; the relay polls again
			return
		case <-r.Context().Done():
			return
		}
	}
}
