// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/ratelimit"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/routes"
	"github.com/team-mirae/subspace/master/store"
)

// Register adds the node API to t. Node endpoints need a TLS client
// certificate (the server's tls.Config requests one; see TLSClientAuth).
func (c *Coordinator) Register(t *routes.Table) {
	t.Check(routes.Node, c.nodeAuth)
	t.Check(routes.RenewingNode, c.renewAuth)
	t.Handle("POST "+api.PathEnrollStart, routes.Anyone, c.handleEnrollStart)
	t.Handle("POST "+api.PathEnrollPoll, routes.Anyone, c.handleEnrollPoll)
	t.Handle("GET "+api.PathRoot, routes.Anyone, c.handleRoot)
	// Every node call is rate limited per node (limits.go): the ones that
	// sign or commit (#13), and the ones that read the store or the disk
	// (#27), which a node could otherwise repeat as fast as it likes.
	t.Handle("POST "+api.PathSync, routes.Node, c.limited(limitSync, c.handleSync))
	t.Handle("POST "+api.PathRenew, routes.RenewingNode, c.limited(limitRenew, c.handleRenew))
	t.Handle("POST "+api.PathServiceCert, routes.Node, c.limited(limitServiceCert, c.handleServiceCert))
	t.Handle("POST "+api.PathSSHCert, routes.Node, c.limited(limitSSHCert, c.handleSSHCert))
	t.Handle("POST "+api.PathSSHHostCert, routes.Node, c.limited(limitHostCert, c.handleSSHHostCert))
	t.Handle("POST "+api.PathGateConfig, routes.Node, c.limited(limitGateConfig, c.handleGateConfig))
	t.Handle("POST "+api.PathRelease, routes.Node, c.limited(limitRelease, c.handleRelease))
	t.Handle("POST "+api.PathRelaySync, routes.Node, c.limited(limitRelaySync, c.handleRelaySync))
	t.Handle("POST "+api.PathRename, routes.Node, c.limited(limitRename, c.handleRename))
	t.Handle("GET "+api.PathReleaseFiles+"{version}/{platform}/{name}", routes.Node, c.limited(limitReleaseFile, c.handleReleaseFile))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func apiErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, api.Error{Error: err.Error()})
}

// endPoll answers a long poll that ends because the server stops: with an
// error, on which every client asks again within seconds. (After a 204 that
// came early, a relay waits out half a minute.)
func endPoll(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	apiErr(w, http.StatusServiceUnavailable, errors.New("the master is stopping; ask again in a moment"))
}

// bodyReadTimeout bounds how long a request body may take to arrive. The
// server's own timeouts cover the headers only, and can't cover the whole
// request: a long-poll is held for a minute by design. (A variable for
// tests.)
var bodyReadTimeout = 15 * time.Second

// Request bodies of the two calls anyone can make. An enrollment start is
// under 3 KiB (its largest field is the ML-KEM key), a poll under 100
// bytes. They are read before anything is known of the caller, so each
// has a bound near its size instead of api.MaxRequestBody: what a request
// may hold in memory, on as many requests as an address has streams.
const (
	enrollStartBody = 16 << 10
	enrollPollBody  = 4 << 10
)

// readJSON reads a request body of at most api.MaxRequestBody bytes, which
// must arrive within bodyReadTimeout: a client that sends its headers and
// then nothing, or a byte now and then, no longer holds a handler (and the
// node's rate-limit token and sync slot) for as long as it likes.
func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	return readJSONMax(w, r, v, api.MaxRequestBody)
}

// readJSONMax is readJSON with its own bound on the body.
func readJSONMax(w http.ResponseWriter, r *http.Request, v any, max int64) error {
	b, err := ratelimit.ReadBody(w, r, max, bodyReadTimeout)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// readBody is readJSON without the decoding. A body longer than the bound
// is refused, not cut off at it: nothing of it is left on the connection
// to be read with no deadline.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	return ratelimit.ReadBody(w, r, api.MaxRequestBody, bodyReadTimeout)
}

func (c *Coordinator) handleRoot(w http.ResponseWriter, _ *http.Request) {
	root, _ := c.CA.Root()
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write(pemCert(root.Raw))
}

func (c *Coordinator) handleEnrollStart(w http.ResponseWriter, r *http.Request) {
	// Devices start enrollments, pages don't. A page on another site could
	// otherwise have a visitor's browser post one, from the visitor's
	// address: it would look local on that visitor's approval page and
	// count against the address's pending requests.
	if o := r.Header.Get("Origin"); o != "" && o != c.Origin {
		apiErr(w, http.StatusForbidden, errors.New("enrollment can't be started from another site's page"))
		return
	}
	if !c.allowEnrollStart(w, r.RemoteAddr) {
		return
	}
	var req api.EnrollStart
	if err := readJSONMax(w, r, &req, enrollStartBody); err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	resp, err := c.StartEnrollment(req, host)
	if errors.Is(err, ErrEnrollBusy) {
		w.Header().Set("Retry-After", strconv.Itoa(enrollPollEvery*10))
		apiErr(w, http.StatusServiceUnavailable, err)
		return
	}
	if errors.Is(err, ErrEnrollReplay) {
		apiErr(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		apiErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (c *Coordinator) handleEnrollPoll(w http.ResponseWriter, r *http.Request) {
	// As in handleEnrollStart: polls from a page would count against those of
	// the devices behind its visitor's address.
	if o := r.Header.Get("Origin"); o != "" && o != c.Origin {
		apiErr(w, http.StatusForbidden, errors.New("an enrollment can't be followed from another site's page"))
		return
	}
	// Before the body is read: the call is anyone's.
	if !c.allowEnrollPoll(w, r.RemoteAddr) {
		return
	}
	var req api.EnrollPoll
	if err := readJSONMax(w, r, &req, enrollPollBody); err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	res, err := c.PollEnrollment(req.DeviceCode)
	switch {
	case errors.Is(err, ErrEnrollPending):
		apiErr(w, http.StatusAccepted, err)
	case errors.Is(err, ErrEnrollDenied):
		apiErr(w, http.StatusForbidden, err)
	case errors.Is(err, ErrEnrollExpired), errors.Is(err, ErrUnknownCode):
		apiErr(w, http.StatusGone, err)
	case err != nil:
		apiErr(w, http.StatusInternalServerError, c.publicErr("enrollment poll", err))
	default:
		writeJSON(w, http.StatusOK, res)
	}
}

// limited rate limits h per calling node (after nodeAuth).
func (c *Coordinator) limited(class limitClass, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c.allow(w, class, callerNode(r).id.NodeID) {
			h(w, r)
		}
	}
}

// handleSync long-polls for the node's network map.
func (c *Coordinator) handleSync(w http.ResponseWriter, r *http.Request) {
	an := callerNode(r)
	if !an.strict {
		// Owner or tranche changed (transfer, demotion): the node must
		// renew into its new identity before it gets a map.
		apiErr(w, http.StatusConflict, errors.New("node identity changed; renew the node certificate"))
		return
	}
	// What this coordinator can do, for clients to rely on (a client sends
	// its report by hash only to a coordinator that says it reads one).
	w.Header().Set(api.HeaderSyncCaps, api.SyncCapKEMHash+", "+api.SyncCapReportHash+", "+api.SyncCapMapDelta)
	id := an.id.NodeID
	req, done, err := c.reading.read(w, r, id)
	defer done()
	if err == errReportBusy {
		w.Header().Set("Retry-After", "1")
		apiErr(w, http.StatusTooManyRequests, err)
		return
	}
	if err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	kemByHash := api.HasCap(req.Caps, api.SyncCapKEMHash)
	deltas := api.HasCap(req.Caps, api.SyncCapMapDelta)
	// Whether the caller is a relay, and active: two rows, where this used
	// to decode every table (finding P7).
	var isRelay, active bool
	var owner string
	c.Store.View(func(v *store.View) error {
		n, t, ok := nodeAndTranche(v, id)
		isRelay = ok && t.Relay
		active = ok && nodeActive(v, &n, c.Now())
		owner = n.OwnerUserID
		return nil
	})
	if isRelay {
		apiErr(w, http.StatusForbidden, errors.New("relays are not mesh peers; use "+api.PathRelaySync))
		return
	}
	// The node's report: in full, or by the hash of the one it last sent
	// when nothing in it changed (finding G5: an idle node sent the same
	// report, with one observation per peer, every 55 seconds).
	var st nodeState
	if len(req.ReportHash) != 0 {
		var ok bool
		if st, ok = c.reportByHash(id, req.ReportHash); !ok {
			// None on record under this hash (this coordinator restarted, or
			// reads the report otherwise): the node sends it in full.
			apiErr(w, api.SyncReportNeeded, errors.New("no report on record under this hash; send the report in full"))
			return
		}
	} else {
		st = c.reportedState(&req, id)
		c.saveReport(id, api.ReportDigest(req), st)
		c.keyChanges.report(id, c.peersAmong(id, req.KeyChanges))
	}
	c.logKeyChanges(id)
	// That was all its lists are for. The request goes on, for a minute when
	// nothing changes, and would keep them as long.
	req.Endpoints, req.Observed, req.Mapped, req.Caps, req.KeyChanges = nil, nil, nil, nil, nil
	done()
	st.LastSeen = c.Now()
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		st.Public = ap.Addr().Unmap()
	}
	c.updateState(id, owner, st, !active)

	// One sync per node at a time: this one ends the node's previous one,
	// which answers 429 without building anything.
	slot := c.syncs.enter(id)
	defer c.syncs.leave(id, slot)
	replaced := func() {
		w.Header().Set("Retry-After", "1")
		apiErr(w, http.StatusTooManyRequests, errors.New("replaced by a newer sync from this node"))
	}
	// The map the node holds, for the next one to be sent as what changed
	// in it (mapdelta.go); nil if it names none, or none that is known here.
	base := c.held.named(id, req.MapHash)
	deadline := time.NewTimer(c.LongPoll)
	defer deadline.Stop()
	// pause waits for d and reports whether the request goes on: it ends
	// (answered, where there is something to answer) at the poll's deadline,
	// when the server stops, when a newer sync replaces it, and when the
	// client leaves.
	pause := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			return true
		case <-deadline.C:
			w.WriteHeader(http.StatusNoContent)
		case <-c.stopping:
			endPoll(w)
		case <-slot.replaced:
			replaced()
		case <-r.Context().Done():
		}
		return false
	}

	// Just started: a node that holds a map waits until the others have
	// had time to report in, and then gets one map instead of one for each
	// of them (StartHold). A node without a map is not kept waiting.
	if left := c.StartHold - time.Since(c.started); left > 0 && req.KnownVersion != 0 {
		if !pause(left) {
			return
		}
	}

	// known is the version the node is up to date with: the one it holds,
	// or a later one that changed nothing for it.
	known := req.KnownVersion
	// granted: this request waited out the map pacing and may build once.
	granted := false
	// whole: this request waited out the limit on whole maps and may be sent
	// one.
	whole := false
	// limited: the node says it doesn't hold the map it was last sent, and
	// has been sent that map again already; resend fires when it may be
	// once more.
	limited := false
	var resend <-chan time.Time
	for {
		seq, dynv, mark, storeCh, dynCh := c.versions()
		ver := seq + dynv
		// holds: the node has the map this coordinator last sent it. Then
		// a version that leaves its map as it is isn't sent (sentMaps),
		// until the lease of the one it holds is half over. Without a
		// record of what it holds (a restart here, or there) it gets one.
		last, have := c.sent.get(id)
		holds := have && last.version == req.KnownVersion
		stale := holds && !c.Now().Before(last.lease.Add(-api.NetMapLeaseValid/2))
		// lost: the node says it doesn't hold the map it was last sent, or
		// not all of the keys that map named by hash; or it doesn't read
		// hashes, and the map came with some. (A daemon put back to a build
		// from before v0.5.8 starts from the map it has stored and asks with
		// that map's version: told that nothing had changed, it went without
		// its peers' keys until its map next changed.)
		lost := !holds || req.NeedKEM || (last.hashed && !kemByHash)
		// Any difference, not just newer: a node holding a version from
		// before a restart must still get the current map.
		stands := false
		if ver != known && holds && !lost && !stale {
			mv := c.storeView()
			if stands = c.mapStands(id, &last, mv); stands {
				c.sent.confirm(id, last.version, mv.gen, mark)
			}
		}
		if stands {
			// What changed (another node's live state, or a commit) is in
			// no part of this node's map: the one it holds is the current
			// one.
			known = ver
		} else if ver != known || ((lost || stale) && !limited) {
			// Pace what one node makes the coordinator build, not only what
			// it is sent (finding #104): every commit and every change of
			// any node's live state wakes every waiting sync, and each wake
			// used to build at once. Without a token the request waits for
			// one, then builds the map that is current by then.
			if !granted {
				if ok, d := c.take(limitSyncMap, id); !ok {
					if !pause(d) {
						return
					}
					// The token this waited for. (None if the clock stands
					// still; the wait was real either way.)
					c.take(limitSyncMap, id)
					granted = true
					continue
				}
			}
			granted = false
			select {
			case <-slot.replaced:
				replaced()
				return
			default:
			}
			now := c.Now().UTC()
			mv := c.mesh()
			m, plan, err := c.buildNetMap(mv, id, ver, now)
			if err != nil {
				apiErr(w, http.StatusInternalServerError, c.publicErr("network map", err))
				return
			}
			digest := mapDigest(m, plan)
			same := have && digest == last.digest
			switch {
			case same && !lost && !stale:
				known = ver // nothing new for this node: keep waiting
				c.sent.confirm(id, last.version, mv.gen, mark)
			case same && lost && last.resent && now.Sub(last.sentAt) < c.ResendEvery && !(req.NeedKEM && last.hashed):
				// The node says it doesn't hold the map it was sent last,
				// and was sent it again already: once more only when
				// ResendEvery has passed (finding #105). A node could
				// otherwise have a full signed map every few seconds for as
				// long as it asked. (Asking for the keys that map named by
				// hash is not asking for the same again: it gets them now,
				// in a map that names none.)
				known, limited = ver, true
				// (At least a moment: a clock that stands still, as in a
				// test, must not make this a busy loop.)
				t := time.NewTimer(max(c.ResendEvery-now.Sub(last.sentAt), 100*time.Millisecond))
				defer t.Stop()
				resend = t.C
			default:
				// Only now: most builds end above, and tickets and the map
				// each cost a signature. The ML-KEM keys go in here too: by
				// hash for the peers whose keys the node has, if it can take
				// that and hasn't said it lacks one.
				hashed := 0
				if kemByHash && !req.NeedKEM {
					hashed = fillKEM(m, mv, func(peer string) bool { return hasKey(&req, &last, holds, base, mv.snap.Nodes[peer], now) })
				} else {
					fillKEM(m, mv, nil)
				}
				if err := c.signTickets(m, plan); err != nil {
					apiErr(w, http.StatusInternalServerError, c.publicErr("relay tickets", err))
					return
				}
				sm, err := c.CA.SignNetMap(m)
				if err != nil {
					apiErr(w, http.StatusInternalServerError, c.publicErr("network map", err))
					return
				}
				if !deltas {
					base = nil // this request reads no changes, whatever the ones before it did
				}
				delta := changesIn(base, sm)
				if delta == nil && !whole {
					// One after the other with its owner's other nodes, once
					// they have had many (wholeTurns). After a wait it gets
					// the map that is current by then.
					for d := c.whole.wait(id, owner, c.Now()); d > 0; d = c.whole.wait(id, owner, c.Now()) {
						if !pause(d) {
							return
						}
						whole = true
					}
					if whole {
						granted = true
						continue
					}
				}
				peers := make(map[string]struct{}, len(m.Peers))
				for _, p := range m.Peers {
					peers[p.NodeID] = struct{}{}
				}
				c.sent.put(id, sentMap{version: ver, digest: digest, lease: m.LeaseExpires, sentAt: now, resent: same && lost, peers: peers, hashed: hashed != 0,
					gen: mv.gen, mark: mark})
				if deltas {
					c.held.keep(id, heldMap{hash: sha256.Sum256(sm.Payload), payload: sm.Payload, peers: peers, sent: now})
				}
				writeMap(w, r, sm, delta)
				return
			}
		}
		select {
		case <-storeCh:
		case <-dynCh:
		case <-resend:
			limited, resend = false, nil
		case <-deadline.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-c.stopping:
			endPoll(w)
			return
		case <-slot.replaced:
			replaced()
			return
		case <-r.Context().Done():
			return
		}
	}
}

// reportedState is the live state a sync request reports for its node,
// with what nobody could use left out.
func (c *Coordinator) reportedState(req *api.SyncRequest, nodeID string) nodeState {
	// (SSHHostLegacy is not kept: nothing acts on it.)
	st := nodeState{WGPort: req.WGPort, PQPort: cleanPQPort(req.PQPort, req.WGPort), SSHPort: cleanSSHPort(req.SSHPort),
		Version: cleanVersion(req.ClientVersion), Datapath: cleanDatapath(req.Datapath), NAT: cleanNAT(req.NAT), Instance: cleanInstance(req.Instance),
		PQRespTag: api.HasCap(req.Caps, api.SyncCapPQRespTag), PQSealed: api.HasCap(req.Caps, api.SyncCapPQSealed),
		PQWGPort: api.HasCap(req.Caps, api.SyncCapPQWGPort)}
	// Candidates are kept in the node's order (default-route address
	// first); map building appends its mappings and the public address we
	// see (with its WireGuard port; correct behind 1:1 NAT such as EC2
	// public IPs). No sorting: the order is the node's preference.
	for _, e := range req.Endpoints {
		e = netip.AddrPortFrom(e.Addr().Unmap(), e.Port())
		if c.usableAddr(e) && !slices.Contains(st.Endpoints, e) && len(st.Endpoints) < maxReportedEndpoints {
			st.Endpoints = append(st.Endpoints, e)
		}
	}
	for _, o := range req.Observed {
		o.Addr = netip.AddrPortFrom(o.Addr.Addr().Unmap(), o.Addr.Port())
		if o.Peer == "" || o.Peer == nodeID || !c.usableAddr(o.Addr) || slices.Contains(st.Observed, o) || len(st.Observed) >= maxObservedReport {
			continue
		}
		st.Observed = append(st.Observed, o)
	}
	// Canonical order: nodes up to v0.5.1 list observations in map order,
	// which differs from one sync to the next. Unsorted, every such sync
	// counted as a change and woke every node's long-poll (a map storm).
	slices.SortFunc(st.Observed, func(a, b api.ObservedEndpoint) int {
		return cmp.Or(strings.Compare(a.Peer, b.Peer), a.Addr.Compare(b.Addr))
	})
	for _, e := range req.Mapped {
		e = netip.AddrPortFrom(e.Addr().Unmap(), e.Port())
		if c.usableAddr(e) && !slices.Contains(st.Mapped, e) && len(st.Mapped) < 8 {
			st.Mapped = append(st.Mapped, e)
		}
	}
	return st
}

// usableAddr reports whether an address can be a WireGuard endpoint
// someone else dials: a plain unicast address outside the mesh, the relay
// paths and the ranges no host is reached at (nonEndpoints), with a port.
// One with a zone made kernel nodes refuse their whole peer update
// (finding #30), and a mesh address is no underlay.
//
// Private addresses (10/8, 172.16/12, 192.168/16, fc00::/7 but the relay
// paths) are kept: two peers on one LAN reach each other only there.
func (c *Coordinator) usableAddr(a netip.AddrPort) bool {
	ip := a.Addr().Unmap()
	return a.IsValid() && a.Port() != 0 && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLoopback() &&
		!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsInterfaceLocalMulticast() &&
		!slices.ContainsFunc(nonEndpoints, func(p netip.Prefix) bool { return p.Contains(ip) }) &&
		!slices.ContainsFunc(c.Deploy.MeshCIDR, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// nonEndpoints are ranges no node is reached at, which a node's report
// can't name as its endpoints: peers would send their handshakes, key
// exchanges and probes there.
var nonEndpoints = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),     // "this network"
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT, and other overlays' addresses
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved, and the limited broadcast address
	netip.MustParsePrefix("100::/64"),      // discard-only
	netip.MustParsePrefix("2001:2::/48"),   // benchmarking
	// The relay paths: as an endpoint, one would have peers send this
	// node's traffic through a relay to another peer.
	api.RelayPathPrefix,
}

// cleanPQPort keeps a reported PQ port if it is the one after the
// WireGuard port (where clients put it) or an unprivileged port other than
// the WireGuard port; else 0: the node's PQ messages then go through the
// relay path until its own show where it is.
func cleanPQPort(pq, wg uint16) uint16 {
	if pq != 0 && (wg != 0 && pq == wg+1 || pq >= 1024 && pq != wg) {
		return pq
	}
	return 0
}

// cleanSSHPort keeps a reported managed-sshd port if it is 22, the managed
// sshd's privileged fallback (822, used when its unprivileged ports are all
// taken), or an unprivileged port; else 0 (no managed sshd).
func cleanSSHPort(p uint16) uint16 {
	if p == 22 || p == 822 || p >= 1024 {
		return p
	}
	return 0
}

// cleanDatapath keeps only the datapath kinds a node can report.
func cleanDatapath(s string) string {
	switch s {
	case model.DatapathKernel, model.DatapathUserspace:
		return s
	}
	return ""
}

// cleanNAT keeps only the NAT classifications api.SyncRequest defines.
func cleanNAT(s string) string {
	switch s {
	case "none", "endpoint-independent", "symmetric", "unknown":
		return s
	}
	return ""
}

// maxServiceCerts bounds the unexpired service certificates per node, not
// counting revoked ones (maxCertsPerNode does).
const maxServiceCerts = 64

// budgetWait is how long a node is told to wait when its owner's nodes have
// used up their journal budget (db.JournalBudget): time enough for the
// budget to hold a few such commits again.
const budgetWait = 15 * time.Minute

// errNodesBudget is what a node is told then.
var errNodesBudget = errors.New("the nodes of this node's owner have made too many changes today; try again later")

// handleServiceCert issues <name>.<node fqdn> for the calling node only.
func (c *Coordinator) handleServiceCert(w http.ResponseWriter, r *http.Request) {
	an := callerNode(r)
	if !an.strict {
		apiErr(w, http.StatusConflict, errors.New("node identity changed; renew first"))
		return
	}
	var req api.ServiceCertRequest
	if err := readJSON(w, r, &req); err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	if err := validate.Label(req.Name); err != nil {
		apiErr(w, http.StatusBadRequest, err)
		return
	}
	pub, err := x509.ParsePKIXPublicKey(req.PublicKey)
	if err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("bad public key"))
		return
	}
	// Committed, so the serial is on record and revoked with the node
	// (BuildNetMap's RevokedSerials).
	var resp api.CertResponse
	err = c.Store.Update(nodeActor(an), "node.service-cert", func(tx *store.Tx) error {
		n, t, ok := nodeAndTranche(tx, an.id.NodeID)
		if !ok || !nodeActive(tx, &n, tx.Now()) {
			return refusal("node is not active")
		}
		if t.Relay {
			return refusal("relays get no service certificates")
		}
		n.PruneCerts(tx.Now())
		if len(n.ServiceCerts) >= maxServiceCerts {
			return refusal(fmt.Sprintf("the node already holds %d unexpired service certificates", len(n.ServiceCerts)))
		}
		if err := roomForCert(tx, &n, tx.Now()); err != nil {
			return err
		}
		chain, leaf, err := c.CA.IssueService(n.TrancheID, req.Name+"."+c.FQDN(n, t), pub, tx.Now())
		if err != nil {
			return err
		}
		n.ServiceCerts = append(n.ServiceCerts, model.IssuedCert{Serial: leaf.SerialNumber.Text(16), NotAfter: leaf.NotAfter})
		resp = api.CertResponse{CertChain: chain, NotAfter: leaf.NotAfter}
		return store.Put(tx, db.Nodes, n)
	})
	var full *certsFull
	switch {
	case errors.As(err, &full):
		if ok, _ := c.take(limitWarn, "certs "+an.id.NodeID); ok {
			c.Log.Warn("service certificates refused", "node", an.id.NodeID, "owner", an.id.OwnerID, "err", err)
		}
		tooManyFor(w, full.ends.Sub(c.Now()), err)
		return
	case errors.Is(err, store.ErrBudget): // (the store logs it)
		tooManyFor(w, budgetWait, errNodesBudget)
		return
	case err != nil:
		apiErr(w, http.StatusForbidden, c.publicErr("service certificate", err))
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// refusal is an error the coordinator words for the caller on purpose:
// publicErr passes it on as it is.
type refusal string

func (r refusal) Error() string { return string(r) }

// errInternal is what a caller is told of a failure that isn't its own:
// the store's and the CA's error texts name rows, ids and keys, which are
// not for nodes or approvers to read.
var errInternal = errors.New("the coordinator could not complete this request; try again later")

// publicErr returns err if it is the coordinator's own answer to the
// caller, and otherwise logs it and returns errInternal: a store
// constraint, a failed commit, a CA failure. A deliberate answer is a
// refusal, or an error not from the store or the CA (their errors start
// with "store:" and "ca:").
func (c *Coordinator) publicErr(what string, err error) error {
	if err == nil {
		return nil
	}
	var r refusal
	if errors.As(err, &r) {
		return err
	}
	msg := err.Error()
	if errors.Is(err, store.ErrConstraint) || errors.Is(err, store.ErrClosed) || errors.Is(err, store.ErrTooLarge) ||
		strings.HasPrefix(msg, "store:") || strings.HasPrefix(msg, "ca:") || strings.Contains(msg, ": store:") {
		c.Log.Error(what+" failed", "err", err)
		return errInternal
	}
	return err
}
