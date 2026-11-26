// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/server/ca"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/ratelimit"
	"github.com/team-mirae/subspace/server/store"
)

// Register adds the node API to mux. Node endpoints need a TLS client
// certificate (the server's tls.Config requests one; see TLSClientAuth).
func (c *Coordinator) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST "+api.PathEnrollStart, c.handleEnrollStart)
	mux.HandleFunc("POST "+api.PathEnrollPoll, c.handleEnrollPoll)
	mux.HandleFunc("GET "+api.PathRoot, c.handleRoot)
	// Every node call is rate limited per node (limits.go): the ones that
	// sign or commit (#13), and the ones that read the store or the disk
	// (#27), which a node could otherwise repeat as fast as it likes.
	mux.HandleFunc("POST "+api.PathSync, c.nodeAuth(c.limited(limitSync, c.handleSync)))
	mux.HandleFunc("POST "+api.PathRenew, c.nodeAuth(c.limited(limitRenew, c.handleRenew)))
	mux.HandleFunc("POST "+api.PathServiceCert, c.nodeAuth(c.limited(limitServiceCert, c.handleServiceCert)))
	mux.HandleFunc("POST "+api.PathSSHCert, c.nodeAuth(c.limited(limitSSHCert, c.handleSSHCert)))
	mux.HandleFunc("POST "+api.PathSSHHostCert, c.nodeAuth(c.limited(limitHostCert, c.handleSSHHostCert)))
	mux.HandleFunc("POST "+api.PathGateConfig, c.nodeAuth(c.limited(limitGateConfig, c.handleGateConfig)))
	mux.HandleFunc("POST "+api.PathRelease, c.nodeAuth(c.limited(limitRelease, c.handleRelease)))
	mux.HandleFunc("POST "+api.PathRelaySync, c.nodeAuth(c.limited(limitRelaySync, c.handleRelaySync)))
	mux.HandleFunc("GET "+api.PathReleaseFiles+"{version}/{platform}/{name}", c.nodeAuth(c.limited(limitReleaseFile, c.handleReleaseFile)))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func apiErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, api.Error{Error: err.Error()})
}

// bodyReadTimeout bounds how long a request body may take to arrive. The
// server's own timeouts cover the headers only, and can't cover the whole
// request: a long-poll is held for a minute by design. (A variable for
// tests.)
var bodyReadTimeout = 15 * time.Second

// readJSON reads a request body of at most api.MaxRequestBody bytes, which
// must arrive within bodyReadTimeout: a client that sends its headers and
// then nothing, or a byte now and then, no longer holds a handler (and the
// node's rate-limit token and sync slot) for as long as it likes.
func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(bodyReadTimeout))
	b, err := io.ReadAll(io.LimitReader(r.Body, api.MaxRequestBody))
	if err != nil {
		// The deadline stays: the server reads what is left of the body
		// before it answers, and would wait for it without one.
		return err
	}
	// Cleared again: the deadline would otherwise end a long-poll, whose
	// connection the server keeps reading to notice the client leaving.
	rc.SetReadDeadline(time.Time{})
	return json.Unmarshal(b, v)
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
	if !c.allow(w, limitEnrollStart, ratelimit.ClientKey(r.RemoteAddr)) {
		return
	}
	var req api.EnrollStart
	if err := readJSON(w, r, &req); err != nil {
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
	if err != nil {
		apiErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (c *Coordinator) handleEnrollPoll(w http.ResponseWriter, r *http.Request) {
	var req api.EnrollPoll
	if err := readJSON(w, r, &req); err != nil {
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
		apiErr(w, http.StatusInternalServerError, err)
	default:
		writeJSON(w, http.StatusOK, res)
	}
}

type nodeCtxKey struct{}

// authedNode is the verified caller of a node endpoint.
type authedNode struct {
	id     api.NodeIdentity
	leaf   *x509.Certificate
	strict bool // identity matches the store exactly
}

// nodeAuth verifies the client certificate chain against the root and the
// identity against the store: the node must exist, and the certificate
// serial must be the one issued last (re-enrollment or renewal retires
// older ones).
func (c *Coordinator) nodeAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			apiErr(w, http.StatusUnauthorized, errors.New("node certificate required"))
			return
		}
		id, leaf, err := c.CA.VerifyNode(r.TLS.PeerCertificates, c.Now())
		if err != nil {
			apiErr(w, http.StatusUnauthorized, errors.New("node certificate not valid"))
			return
		}
		an := &authedNode{id: id, leaf: leaf}
		var ok bool
		c.Store.View(func(v *store.View) error {
			n, found := store.Get(v, db.Nodes, id.NodeID)
			ok = found && n.CertSerial == leaf.SerialNumber.Text(16)
			an.strict = ok && n.OwnerUserID == id.OwnerID && n.TrancheID == id.TrancheID
			return nil
		})
		if !ok {
			apiErr(w, http.StatusUnauthorized, errors.New("node certificate revoked or node deleted"))
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), nodeCtxKey{}, an)))
	}
}

func callerNode(r *http.Request) *authedNode { return r.Context().Value(nodeCtxKey{}).(*authedNode) }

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
	var req api.SyncRequest
	if err := readJSON(w, r, &req); err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	var isRelay, active bool
	c.Store.View(func(v *store.View) error {
		n, t, ok := nodeAndTranche(v, an.id.NodeID)
		isRelay = ok && t.Relay
		active = ok && Snapshot(v, c.Now()).Active(&n)
		return nil
	})
	if isRelay {
		apiErr(w, http.StatusForbidden, errors.New("relays are not mesh peers; use "+api.PathRelaySync))
		return
	}
	st := nodeState{WGPort: req.WGPort, PQPort: req.PQPort, SSHPort: req.SSHPort, LastSeen: c.Now(), Version: cleanVersion(req.ClientVersion),
		SSHHostLegacy: req.SSHHostLegacy, Datapath: cleanDatapath(req.Datapath), NAT: cleanNAT(req.NAT)}
	// Candidates are kept in the node's order (default-route address
	// first); BuildNetMap appends peer observations and the public address
	// we see (with its WireGuard port; correct behind 1:1 NAT such as EC2
	// public IPs). No sorting: the order is the node's preference.
	for _, e := range req.Endpoints {
		e = netip.AddrPortFrom(e.Addr().Unmap(), e.Port())
		if c.usableAddr(e) && !slices.Contains(st.Endpoints, e) && len(st.Endpoints) < maxReportedEndpoints {
			st.Endpoints = append(st.Endpoints, e)
		}
	}
	for _, o := range req.Observed {
		o.Addr = netip.AddrPortFrom(o.Addr.Addr().Unmap(), o.Addr.Port())
		if o.Peer == "" || o.Peer == an.id.NodeID || !c.usableAddr(o.Addr) || slices.Contains(st.Observed, o) || len(st.Observed) >= maxObservedReport {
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
		if c.usableAddr(e) && !slices.Contains(st.Mapped, e) && len(st.Mapped) < 8 {
			st.Mapped = append(st.Mapped, e)
		}
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		st.Public = ap.Addr().Unmap()
	}
	c.updateState(an.id.NodeID, st, !active)

	// One sync per node at a time: this one ends the node's previous one,
	// which answers 429 without building anything.
	slot := c.syncs.enter(an.id.NodeID)
	defer c.syncs.leave(an.id.NodeID, slot)
	replaced := func() {
		w.Header().Set("Retry-After", "1")
		apiErr(w, http.StatusTooManyRequests, errors.New("replaced by a newer sync from this node"))
	}

	deadline := time.NewTimer(c.LongPoll)
	defer deadline.Stop()
	paced := false
	// known is the version the node is up to date with: the one it holds,
	// or a later one that changed nothing for it.
	known := req.KnownVersion
	for {
		ver, storeCh, dynCh := c.version()
		// holds: the node has the map this coordinator last sent it. Then
		// a version that leaves its map as it is isn't sent (sentMaps),
		// until the lease of the one it holds is half over. Without a
		// record of what it holds (a restart here, or there) it gets one.
		last, holds := c.sent.get(an.id.NodeID)
		holds = holds && last.version == req.KnownVersion
		refresh := !holds || !c.Now().Before(last.lease.Add(-api.NetMapLeaseValid/2))
		// Any difference, not just newer: a node holding a version from
		// before a restart must still get the current map.
		if ver != known || refresh {
			// Pace the maps one node is sent: whatever makes live state
			// churn, each node gets a bounded number of signed maps. After
			// the wait the node gets the then-current map. With one sync
			// per node, waiting once per request is also one map per wait.
			if ok, wait := c.take(limitSyncMap, an.id.NodeID); !ok && !paced {
				paced = true // wait once: the delay is bounded whatever the clock does
				pace := time.NewTimer(wait)
				select {
				case <-pace.C:
					continue
				case <-slot.replaced:
					pace.Stop()
					replaced()
					return
				case <-r.Context().Done():
					pace.Stop()
					return
				}
			}
			select {
			case <-slot.replaced:
				replaced()
				return
			default:
			}
			var sm api.SignedNetMap
			var m *api.NetMap
			var digest [sha256.Size]byte
			var err error
			unchanged := false
			c.Store.View(func(v *store.View) error {
				if m, err = c.BuildNetMap(v, an.id.NodeID, ver); err != nil {
					return nil
				}
				if digest = mapDigest(m); !refresh && digest == last.digest {
					unchanged = true
					return nil
				}
				sm, err = c.CA.SignNetMap(m)
				return nil
			})
			if err != nil {
				apiErr(w, http.StatusInternalServerError, err)
				return
			}
			if !unchanged {
				c.sent.put(an.id.NodeID, sentMap{version: ver, digest: digest, lease: m.LeaseExpires})
				writeJSON(w, http.StatusOK, sm)
				return
			}
			known = ver // nothing new for this node: keep waiting
		}
		select {
		case <-storeCh:
		case <-dynCh:
		case <-deadline.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-slot.replaced:
			replaced()
			return
		case <-r.Context().Done():
			return
		}
	}
}

// usableAddr reports whether an address can be a WireGuard endpoint
// someone else dials: a plain unicast address outside the mesh. One with a
// zone made kernel nodes refuse their whole peer update (finding #30), and
// a mesh address is no underlay.
func (c *Coordinator) usableAddr(a netip.AddrPort) bool {
	ip := a.Addr()
	return a.IsValid() && a.Port() != 0 && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() &&
		!slices.ContainsFunc(c.Deploy.MeshCIDR, func(p netip.Prefix) bool { return p.Contains(ip) })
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

// handleRenew issues a fresh node certificate for the same identity key,
// with the node's current owner, tranche and name. A certificate with more
// than half its lifetime left is not renewed (429) unless the node's
// identity or name changed: every renewal is a commit and a new map for
// every peer.
func (c *Coordinator) handleRenew(w http.ResponseWriter, r *http.Request) {
	an := callerNode(r)
	var fqdn string
	c.Store.View(func(v *store.View) error {
		if n, t, ok := nodeAndTranche(v, an.id.NodeID); ok {
			fqdn = c.FQDN(n, t)
		}
		return nil
	})
	sameName := len(an.leaf.DNSNames) == 1 && an.leaf.DNSNames[0] == fqdn
	if due := an.leaf.NotAfter.Add(-ca.LeafLifetime / 2); an.strict && sameName && c.Now().Before(due) {
		secs := int(due.Sub(c.Now()).Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		apiErr(w, http.StatusTooManyRequests, fmt.Errorf("the node certificate is not due for renewal until %s", due.UTC().Format(time.RFC3339)))
		return
	}
	var resp api.CertResponse
	err := c.Store.Update(nodeActor(an), "node.renew", func(tx *store.Tx) error {
		n, t, ok := nodeAndTranche(tx, an.id.NodeID)
		if !ok {
			return errors.New("node not found")
		}
		if !Snapshot(tx, tx.Now()).Active(&n) {
			return errors.New("node is not active")
		}
		if !an.strict || !sameName {
			// Renewing into a new owner or tranche: what was issued for
			// the old identity is revoked (hostctl already does this for
			// demote and transfer; this covers any other path). After a
			// rename, the node certificate and service certificates name
			// the old FQDN, which another node may take: revoke them too.
			// A plain renewal (same key, identity and name) revokes
			// nothing: whoever could use the old certificate can use the
			// new one.
			n.RetireCerts(tx.Now(), an.leaf.NotAfter)
		}
		n.PruneCerts(tx.Now())
		chain, leaf, err := c.CA.IssueNode(api.NodeIdentity{NodeID: n.ID, OwnerID: n.OwnerUserID, TrancheID: n.TrancheID}, c.FQDN(n, t), an.leaf.PublicKey, tx.Now())
		if err != nil {
			return err
		}
		// A renewal certifies the key the node authenticated with, as
		// enrollment certifies the key its request proved.
		if !sameKey(leaf.PublicKey, an.leaf.PublicKey) {
			return errors.New("the renewed certificate is not for the node's key")
		}
		n.CertSerial, n.CertNotAfter = leaf.SerialNumber.Text(16), leaf.NotAfter
		resp = api.CertResponse{CertChain: chain, NotAfter: leaf.NotAfter}
		return store.Put(tx, db.Nodes, n)
	})
	if err != nil {
		apiErr(w, http.StatusForbidden, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func nodeActor(an *authedNode) store.Actor {
	return store.Actor{UserID: an.id.OwnerID, Host: "node:" + an.id.NodeID}
}

// maxServiceCerts bounds the unexpired service certificates per node.
const maxServiceCerts = 64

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
		if !ok || !Snapshot(tx, tx.Now()).Active(&n) {
			return errors.New("node is not active")
		}
		if t.Relay {
			return errors.New("relays get no service certificates")
		}
		n.PruneCerts(tx.Now())
		if len(n.ServiceCerts) >= maxServiceCerts {
			return fmt.Errorf("the node already holds %d unexpired service certificates", len(n.ServiceCerts))
		}
		chain, leaf, err := c.CA.IssueService(n.TrancheID, req.Name+"."+c.FQDN(n, t), pub, tx.Now())
		if err != nil {
			return err
		}
		n.ServiceCerts = append(n.ServiceCerts, model.IssuedCert{Serial: leaf.SerialNumber.Text(16), NotAfter: leaf.NotAfter})
		resp = api.CertResponse{CertChain: chain, NotAfter: leaf.NotAfter}
		return store.Put(tx, db.Nodes, n)
	})
	if err != nil {
		apiErr(w, http.StatusForbidden, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
