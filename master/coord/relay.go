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
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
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

// RotateTicketKey makes a new relay ticket key the one that signs. Relays
// go on accepting the key before it for overlap (bundles signed with it
// still register, and registrations made with them stay), so that every
// node gets tickets under the new key first; with no overlap they drop
// those registrations at their next sync and refuse such bundles, for a
// key that must not be trusted any more. Every node is sent a new map at
// once. Rotating again during an overlap ends it: only the newest key and
// the one before it are ever accepted.
func (c *Coordinator) RotateTicketKey(actor store.Actor, overlap time.Duration) error {
	if c.CA.TicketKey() == nil {
		return errors.New("there is no relay ticket key yet")
	}
	if overlap < 0 {
		return errors.New("negative overlap")
	}
	now := c.Now().UTC()
	k, err := ca.NewEd25519(c.KEK, db.NewID(), ca.PurposeRelayTicket, "", now)
	if err != nil {
		return err
	}
	if overlap > 0 { // zero: the previous key is not accepted, whatever the clock says later
		k.NotBefore = now.Add(overlap) // when the previous key stops being accepted
	}
	if err := c.Store.Update(actor, "ca.relay-ticket-key.rotate", func(tx *store.Tx) error {
		// The newest key signs, so the new one must be: a key made while
		// the clock ran ahead would otherwise go on signing.
		for _, o := range store.List(tx, db.Keys) {
			if o.Purpose == ca.PurposeRelayTicket && !k.CreatedAt.After(o.CreatedAt) {
				k.CreatedAt = o.CreatedAt.Add(time.Nanosecond)
			}
		}
		return store.Insert(tx, db.Keys, *k)
	}); err != nil {
		return err
	}
	if err := c.CA.AddKey(k); err != nil {
		return err
	}
	// The commit may have woken syncs that built their maps with the old
	// key and found nothing new: wake them again now that the new key
	// signs, as an expiry does.
	c.dynMu.Lock()
	c.dynVersion++
	c.touchAllLocked()
	close(c.dynChanged)
	c.dynChanged = make(chan struct{})
	close(c.expired)
	c.expired = make(chan struct{})
	c.dynMu.Unlock()
	c.Log.Info("relay ticket key rotated", "overlap", overlap)
	return nil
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
		Status: model.UserActive, Roles: []string{model.RoleUser}, EnrollTranches: []string{relayTranche}, CreatedAt: tx.Now()}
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

// relayConfigs keeps the relay configurations computed from one view and
// set of ticket keys: a relay's long-poll wakes on every commit, and
// computing one walks every node and tombstone.
type relayConfigs struct {
	mu   sync.Mutex
	mv   *meshView
	keys string // the ticket keys they were made with
	m    map[string]api.RelaySyncResponse
	// builds counts configurations computed (tests).
	builds atomic.Uint64
}

// relayConfig returns a relay's configuration for a view; ok is false if
// the caller is not an active relay-tranche node. Nothing may modify what
// it returns.
func (c *Coordinator) relayConfig(mv *meshView, nodeID string) (api.RelaySyncResponse, bool) {
	cur := c.CA.TicketKey().Public().(ed25519.PublicKey)
	prev, _ := c.CA.PreviousTicketKey(c.Now())
	keys := string(cur) + string(prev)
	rc := &c.relayCfgs
	rc.mu.Lock()
	if rc.mv != mv || rc.keys != keys {
		rc.mv, rc.keys, rc.m = mv, keys, map[string]api.RelaySyncResponse{}
	}
	resp, ok := rc.m[nodeID]
	rc.mu.Unlock()
	if ok {
		return resp, true
	}
	rc.builds.Add(1)
	resp, ok = buildRelayConfig(mv, nodeID, cur, prev)
	if !ok {
		return resp, false
	}
	rc.mu.Lock()
	if rc.mv == mv && rc.keys == keys {
		rc.m[nodeID] = resp
	}
	rc.mu.Unlock()
	return resp, true
}

// buildRelayConfig computes a relay's configuration from a view.
//
// The denylist and the revoked serials name only nodes in the tranches the
// relay serves (all of them when it serves all): a relay refuses the nodes
// of other tranches anyway, and has no need to learn their keys. Revoked
// certificates of nodes that moved and of deleted nodes go to every relay,
// since the tranche they were issued in isn't recorded with them.
func buildRelayConfig(mv *meshView, nodeID string, cur, prev ed25519.PublicKey) (api.RelaySyncResponse, bool) {
	snap := mv.snap
	self, ok := snap.Nodes[nodeID]
	if !ok || !snap.IsRelay(&self) || !snap.Active(&self) {
		return api.RelaySyncResponse{}, false
	}
	resp := api.RelaySyncResponse{TicketKey: cur, Denylist: [][]byte{}, RevokedSerials: mv.revoked}
	if prev != nil {
		resp.PreviousTicketKeys = [][]byte{prev}
	}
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
	served := func(tranche string) bool { return len(resp.Serves) == 0 || slices.Contains(resp.Serves, tranche) }
	held := map[string]bool{}     // keys of the nodes there are
	unserved := map[string]bool{} // live certificates of inactive nodes the relay doesn't serve
	kept := map[string]bool{}     // revoked whatever the tranche
	for _, n := range snap.Nodes {
		held[string(n.WGPublicKey)] = true
		if !snap.Active(&n) && !snap.IsRelay(&n) && served(n.TrancheID) {
			resp.Denylist = append(resp.Denylist, n.WGPublicKey)
		}
		if len(resp.Serves) == 0 {
			continue
		}
		if !snap.Active(&n) && !served(n.TrancheID) {
			for _, c := range n.LiveCerts(snap.Now, snap.Now.Add(ca.LeafLifetime)) {
				unserved[c.Serial] = true
			}
		}
		for _, c := range n.RevokedCerts {
			kept[c.Serial] = true
		}
	}
	if len(unserved) > 0 {
		resp.RevokedSerials = make([]string, 0, len(mv.revoked))
		for _, s := range mv.revoked {
			if !unserved[s] || kept[s] {
				resp.RevokedSerials = append(resp.RevokedSerials, s)
			}
		}
	}
	// Deleted nodes: their last tickets are good for up to a map lease, and
	// their certificates until they expire or the relay learns they are
	// revoked (finding #50). A key that a node holds again (enrolled anew,
	// with a new approval) is that node's to answer for. Tombstones from
	// before they recorded the tranche go to every relay.
	for _, tb := range mv.tombs {
		if !held[string(tb.WGPublicKey)] && (tb.TrancheID == "" || served(tb.TrancheID)) {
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
	// Last, and only when there are any: a configuration without them has
	// the version it had before they existed.
	if len(resp.PreviousTicketKeys) > 0 {
		list(len(resp.PreviousTicketKeys))
		for _, k := range resp.PreviousTicketKeys {
			field(k)
		}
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
	req.Version = cleanVersion(req.Version) // printed by master relay list
	// The report is stored and audited as sent: only a date is a day.
	if _, err := time.Parse(time.DateOnly, req.Day); req.Day != "" && err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("day must be YYYY-MM-DD"))
		return
	}
	c.recordRelayUsage(an, req)

	// One waiting poll per relay, as for node sync and gate polls: a newer
	// one ends the one before, which answers 429.
	slot := c.relayPolls.enter(an.id.NodeID)
	defer c.relayPolls.leave(an.id.NodeID, slot)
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
			c.noteConfigSize("relay", an.id.NodeID, writeLargeJSON(w, r, resp), len(resp.RevokedSerials))
			return
		}
		select {
		case <-changed:
		case <-expired: // a node's keys ran out: its key joins the denylist
		case <-deadline.C:
			w.WriteHeader(http.StatusNoContent) // unchanged; the relay polls again
			return
		case <-c.stopping:
			endPoll(w)
			return
		case <-slot.replaced:
			w.Header().Set("Retry-After", "1")
			apiErr(w, http.StatusTooManyRequests, errors.New("replaced by a newer sync from this relay"))
			return
		case <-r.Context().Done():
			return
		}
	}
}
