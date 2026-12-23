// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Node authentication and certificate renewal.
//
// A node authenticates with its node certificate. Until v0.5.7 exactly one
// was accepted per node: unexpired, with the serial issued last, on every
// call including renewal. Every node renews about every four days, and
// four ordinary events broke that pairing for good, each ending in "delete
// the node and enroll it again, at its console" (finding #93): a renewal
// whose answer was lost on the way, a week switched off, a coordinator
// restored from a backup, and a request sent with the old certificate just
// as the new one was issued. Now:
//
//   - The certificate a renewal was asked with stays good for every call
//     until the new one is first used (and renewOverlap longer, for
//     requests already on their way) or it expires. Asking again with it
//     returns the certificate already issued, for as long as that one is
//     the node's current one: never another, which would leave the node
//     holding one that is neither current nor previous.
//   - A node's current or previous certificate renews for model.RenewGrace
//     after it expired, if the node is still there and active.
//   - Any other certificate issued to the node that is on record and has
//     not expired renews too. Nothing above should leave a node with one,
//     but if something does, the node gets back in by itself.
//   - For restoreAdoptFor after a restore from backup, a valid certificate
//     newer than the one on record is adopted when its node renews with it.
//   - A certificate that was retired (the node's owner, tranche or name
//     changed, even if it has changed back since) is in every map as one to
//     refuse: here it is good for getting the next one, and nothing else.
//
// Whoever presents any of these holds the node's identity key (TLS proves
// it) and a certificate this CA issued to this node for that key: the
// rules decide which of the node's own certificates are current, never
// whether someone else gets in. A certificate that is good for renewing
// only gets 409 on every other call, which clients since v0.2 answer by
// renewing; 401 is left for certificates that will never be accepted.
const (
	renewOverlap    = time.Minute
	restoreAdoptFor = 7 * 24 * time.Hour
	// maxNodeCerts bounds the unexpired node certificates on record for
	// one node, those a rename or a transfer revoked counted until they
	// expire. A node renewing when due holds two, and one more for each
	// rename in the last week (limitRenamed, roomToRename: an owner's
	// renames stay below this).
	maxNodeCerts = 12
)

// TLSClientAuth configures a server tls.Config to accept node certificates
// without making browsers prompt: client certificates are requested only
// from the subspace root's issuers, and one that is presented must chain to
// the root. Expiry is judged with the renewal grace here, and exactly by
// nodeAuth for every call: crypto/tls would refuse an expired certificate
// in the handshake, before the renewal that could replace it is heard.
func (c *Coordinator) TLSClientAuth(cfg *tls.Config) {
	cfg.ClientAuth = tls.RequestClientCert
	cfg.ClientCAs = c.CA.RootPool()
	cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return nil // a browser: no client certificate
		}
		if err := api.CheckPeerChainLen(len(raw)); err != nil {
			return err
		}
		chain := make([]*x509.Certificate, 0, len(raw))
		for _, der := range raw {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return err
			}
			chain = append(chain, cert)
		}
		_, _, _, err := c.verifyNodeChain(chain, c.Now())
		return err
	}
}

// ConnNode is ratelimit.Limits.Node: it reports which node a connection's
// client certificate authenticates as now, for the listener's node pool.
// The handshake takes any certificate of a node's (TLSClientAuth), so that
// one can still renew; the node pool takes only a node's current one,
// unexpired, of a node that is still there. A revoked, deleted or retired
// node's certificate, or one good for renewing only, held a slot nobody
// could take back (round-6 #183); it is served as an anonymous connection.
// owner is the node's owner, under whom the listener bounds the addresses
// it keeps pending slots for (round-8 #209).
func (c *Coordinator) ConnNode(cs tls.ConnectionState) (id, owner string, ok bool) {
	if len(cs.PeerCertificates) == 0 {
		return "", "", false
	}
	now := c.Now()
	nid, leaf, err := c.CA.VerifyNode(cs.PeerCertificates, now)
	if err != nil {
		return "", "", false
	}
	an := &authedNode{id: nid, leaf: leaf}
	st := certRefused
	c.Store.View(func(v *store.View) error {
		if n, found := store.Get(v, db.Nodes, nid.NodeID); found {
			st, _ = c.standing(v, &n, an, now)
			owner = n.OwnerUserID
		}
		return nil
	})
	return nid.NodeID, owner, st == certCurrent
}

// verifyNodeChain verifies a presented node certificate chain. expired
// means it verifies only as of the end of its own validity, no longer than
// model.RenewGrace ago: such a certificate is good for renewing only.
func (c *Coordinator) verifyNodeChain(chain []*x509.Certificate, now time.Time) (id api.NodeIdentity, leaf *x509.Certificate, expired bool, err error) {
	if id, leaf, err = c.CA.VerifyNode(chain, now); err == nil || len(chain) == 0 {
		return id, leaf, false, err
	}
	if end := chain[0].NotAfter; now.After(end) && now.Sub(end) <= model.RenewGrace {
		// Its intermediate may be past its end too by now; a moment before
		// the certificate's own end the whole chain still stood, if it
		// ever did.
		if id, leaf, gerr := c.CA.VerifyNode(chain, end.Add(-time.Second)); gerr == nil {
			return id, leaf, true, nil
		}
	}
	return api.NodeIdentity{}, nil, false, err
}

type nodeCtxKey struct{}

// authedNode is the verified caller of a node endpoint.
type authedNode struct {
	id     api.NodeIdentity
	leaf   *x509.Certificate
	strict bool // identity matches the store exactly
	// expired: the certificate is past its end, within the renewal grace.
	expired bool
}

// certStanding is what a node's verified certificate is good for.
type certStanding int

const (
	certRefused   certStanding = iota // not on record for this node: 401
	certRenewOnly                     // good for /node/renew; 409 on every other call
	certCurrent                       // authenticates every call
)

// standing judges a verified certificate against its node's record. adopt
// means the record doesn't know the certificate, and that it may be taken
// on at renewal (after a restore).
func (c *Coordinator) standing(r store.Reader, n *model.Node, an *authedNode, now time.Time) (s certStanding, adopt bool) {
	serial := an.leaf.SerialNumber.Text(16)
	// Peers, relays and gates are told to refuse a retired certificate, so
	// a node must not go on as if it had a good one: it renews (finding
	// #93: after a rename that was undone the certificate named the node as
	// recorded again, so nothing made the node renew for days).
	retired := onRecord(n.RevokedCerts, serial)
	switch {
	case serial == n.CertSerial:
		if an.expired || retired {
			return certRenewOnly, false
		}
		return certCurrent, false
	case n.PrevCertSerial != "" && serial == n.PrevCertSerial:
		if !an.expired && !retired && now.Before(n.PrevCertUntil) {
			return certCurrent, false
		}
		return certRenewOnly, false
	case !an.expired && onRecord(n.NodeCerts, serial):
		return certRenewOnly, false
	case c.adoptable(r, n, an, now):
		return certRenewOnly, true
	}
	return certRefused, false
}

// onRecord reports whether a list of a node's certificates has serial.
func onRecord(list []model.IssuedCert, serial string) bool {
	return slices.ContainsFunc(list, func(c model.IssuedCert) bool { return c.Serial == serial })
}

// adoptable reports whether a certificate the record doesn't know may be
// taken on: the store was restored from a backup less than restoreAdoptFor
// ago, the certificate is newer than the one on record, and it names the
// node as the record does. A backup is up to a day old and every node
// renews about every four days, so after a restore a good part of the mesh
// holds certificates issued after it. One that names another owner, tranche
// or name is not adopted: the node was transferred, demoted or renamed
// since the backup, and putting it back where the backup has it is an
// admin's decision.
func (c *Coordinator) adoptable(r store.Reader, n *model.Node, an *authedNode, now time.Time) bool {
	at, ok := db.RestoredAt(r)
	if !ok || now.Before(at) || now.Sub(at) > restoreAdoptFor {
		return false
	}
	t, ok := store.Get(r, db.Tranches, n.TrancheID)
	if !ok || n.CertNotAfter.IsZero() || !an.leaf.NotAfter.After(n.CertNotAfter) {
		return false
	}
	return an.id.OwnerID == n.OwnerUserID && an.id.TrancheID == n.TrancheID && len(an.leaf.DNSNames) == 1 && an.leaf.DNSNames[0] == c.FQDN(*n, t)
}

// nodeAuth verifies the client certificate chain against the root and the
// identity against the store: the node must exist, and the certificate must
// be its current one (the one issued last, or the one before it while the
// renewal that replaced it may not have arrived). A certificate of the node
// that is good for renewing only gets 409.
func (c *Coordinator) nodeAuth(h http.HandlerFunc) http.HandlerFunc { return c.authNode(false, h) }

// renewAuth is nodeAuth for /node/renew, which also takes the node's
// certificates that are good for renewing only.
func (c *Coordinator) renewAuth(h http.HandlerFunc) http.HandlerFunc { return c.authNode(true, h) }

func (c *Coordinator) authNode(renewing bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			apiErr(w, http.StatusUnauthorized, errors.New("node certificate required"))
			return
		}
		now := c.Now()
		id, leaf, expired, err := c.verifyNodeChain(r.TLS.PeerCertificates, now)
		if err != nil {
			apiErr(w, http.StatusUnauthorized, errors.New("node certificate not valid"))
			return
		}
		an := &authedNode{id: id, leaf: leaf, expired: expired}
		st, firstUse := certRefused, false
		c.Store.View(func(v *store.View) error {
			n, found := store.Get(v, db.Nodes, id.NodeID)
			if !found {
				return nil
			}
			st, _ = c.standing(v, &n, an, now)
			an.strict = n.OwnerUserID == id.OwnerID && n.TrancheID == id.TrancheID
			// The first call with a renewed certificate: the node has it,
			// so the one before it has done its work.
			if st == certCurrent && leaf.SerialNumber.Text(16) == n.CertSerial && n.PrevCertSerial != "" {
				firstUse = n.PrevCertUntil.After(now.Add(renewOverlap))
			}
			return nil
		})
		switch {
		case st == certRefused:
			apiErr(w, http.StatusUnauthorized, errors.New("node certificate revoked or node deleted"))
			return
		case st == certRenewOnly && !renewing:
			apiErr(w, http.StatusConflict, errors.New("this node certificate is expired or superseded; renew the node certificate"))
			return
		}
		if firstUse {
			c.renewalUsed(an)
		}
		h(w, r.WithContext(context.WithValue(r.Context(), nodeCtxKey{}, an)))
	}
}

func callerNode(r *http.Request) *authedNode { return r.Context().Value(nodeCtxKey{}).(*authedNode) }

func nodeActor(an *authedNode) store.Actor {
	return store.Actor{UserID: an.id.OwnerID, Host: "node:" + an.id.NodeID}
}

// renewalUsed records that a node was seen with the certificate its last
// renewal issued: the certificate before it stops authenticating after
// renewOverlap. (The renewal's answer is kept: a request with the old
// certificate can still be on its way, or come from a state file of before,
// and it gets the certificate the node has, not one that replaces it.)
func (c *Coordinator) renewalUsed(an *authedNode) {
	serial := an.leaf.SerialNumber.Text(16)
	err := c.Store.Update(nodeActor(an), "node.renew.used", func(tx *store.Tx) error {
		n, ok := store.Get(tx, db.Nodes, an.id.NodeID)
		if !ok || n.CertSerial != serial {
			return nil
		}
		if end := c.Now().Add(renewOverlap); n.PrevCertUntil.After(end) {
			n.PrevCertUntil = end
			return store.Put(tx, db.Nodes, n)
		}
		return nil
	})
	var snapErr *store.SnapshotError
	if err != nil && !errors.As(err, &snapErr) {
		// The previous certificate then stays good until it expires: more
		// lenient than meant, for the node's own key only.
		c.Log.Warn("first use of a renewed node certificate not recorded", "node", an.id.NodeID, "err", err)
	}
}

// renewalStands reports whether a kept renewal is still what the node would
// be issued: its certificate names the node as the record does now.
func (c *Coordinator) renewalStands(row *db.RenewalRow, n *model.Node, fqdn string) bool {
	if len(row.Chain) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(row.Chain[0])
	if err != nil {
		return false
	}
	id, err := api.ParseIdentity(leaf)
	return err == nil && id.NodeID == n.ID && id.OwnerID == n.OwnerUserID && id.TrancheID == n.TrancheID && len(leaf.DNSNames) == 1 && leaf.DNSNames[0] == fqdn
}

// renewedAlready returns the answer to a renewal that was answered before:
// the node asks with the certificate it asked with then, and the
// certificate issued then is still the current one, unexpired, not retired,
// and names the node as the record does now.
func (c *Coordinator) renewedAlready(r store.Reader, n *model.Node, serial, fqdn string, now time.Time) *api.CertResponse {
	row, ok := store.Get(r, db.Renewals, n.ID)
	if !ok || row.From != serial || row.Serial != n.CertSerial || !now.Before(row.NotAfter) || onRecord(n.RevokedCerts, row.Serial) || !c.renewalStands(&row, n, fqdn) {
		return nil
	}
	return &api.CertResponse{CertChain: row.Chain, NotAfter: row.NotAfter}
}

// handleRenew issues a fresh node certificate for the same identity key,
// with the node's current owner, tranche and name. A certificate with more
// than half its lifetime left is not renewed (429) unless the node's
// identity or name changed, or the certificate was retired: every renewal
// is a commit and a new map for every peer. A renewal asked again with the
// same certificate, because its answer never arrived, gets the certificate
// issued the first time.
func (c *Coordinator) handleRenew(w http.ResponseWriter, r *http.Request) {
	an := callerNode(r)
	serial := an.leaf.SerialNumber.Text(16)
	now := c.Now()
	var fqdn string
	var current, retired, adopting bool
	var again *api.CertResponse
	c.Store.View(func(v *store.View) error {
		n, t, ok := nodeAndTranche(v, an.id.NodeID)
		if !ok {
			return nil
		}
		fqdn = c.FQDN(n, t)
		current, retired = serial == n.CertSerial, onRecord(n.RevokedCerts, serial)
		_, adopting = c.standing(v, &n, an, now)
		if nodeActive(v, &n, now) {
			again = c.renewedAlready(v, &n, serial, fqdn, now)
		}
		return nil
	})
	if again != nil {
		writeJSON(w, http.StatusOK, again)
		return
	}
	sameName := len(an.leaf.DNSNames) == 1 && an.leaf.DNSNames[0] == fqdn
	if due := an.leaf.NotAfter.Add(-ca.LeafLifetime / 2); an.strict && sameName && current && !retired && now.Before(due) {
		secs := int(due.Sub(now).Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		apiErr(w, http.StatusTooManyRequests, fmt.Errorf("the node certificate is not due for renewal until %s", due.UTC().Format(time.RFC3339)))
		return
	}
	var resp api.CertResponse
	var adopted bool
	action := "node.renew"
	if adopting {
		action = "node.renew.adopt" // the audit log tells an adoption apart
	}
	err := c.Store.Update(nodeActor(an), action, func(tx *store.Tx) error {
		n, t, ok := nodeAndTranche(tx, an.id.NodeID)
		if !ok {
			return errors.New("node not found")
		}
		if !nodeActive(tx, &n, tx.Now()) {
			return errors.New("node is not active")
		}
		// Judged again, on what the record says now.
		st, adopt := c.standing(tx, &n, an, now)
		if st == certRefused {
			return errors.New("node certificate revoked or superseded")
		}
		fqdn := c.FQDN(n, t)
		// Renewals that cross each other get one certificate: the daemon
		// renews from two places, and a second request that passed the
		// check above before the first one committed must not be issued a
		// certificate of its own (the node could save the one that is then
		// neither current nor previous here, and be refused from then on).
		if again := c.renewedAlready(tx, &n, serial, fqdn, now); again != nil {
			resp = *again
			return nil
		}
		strict := n.OwnerUserID == an.id.OwnerID && n.TrancheID == an.id.TrancheID
		sameName := len(an.leaf.DNSNames) == 1 && an.leaf.DNSNames[0] == fqdn
		retired := onRecord(n.RevokedCerts, serial)
		n.PruneCerts(tx.Now())
		if adopt {
			// On record from here on, so it is revoked with the node's
			// other certificates when the time comes.
			n.NodeCerts = append(n.NodeCerts, model.IssuedCert{Serial: serial, NotAfter: an.leaf.NotAfter})
			adopted = true
		}
		if !strict || !sameName {
			// Renewing into a new owner, tranche or name: everything
			// issued for the old identity is revoked (hostctl does this
			// when it makes the change; this covers any other path). The
			// old name may be another node's by now. A plain renewal
			// (same key, identity and name) revokes nothing: whoever
			// could use the old certificate can use the new one.
			n.RetireCerts(tx.Now(), an.leaf.NotAfter)
		}
		if len(n.NodeCerts) >= maxNodeCerts {
			return fmt.Errorf("the node already holds %d unexpired node certificates", len(n.NodeCerts))
		}
		chain, leaf, err := c.CA.IssueNode(api.NodeIdentity{NodeID: n.ID, OwnerID: n.OwnerUserID, TrancheID: n.TrancheID}, fqdn, an.leaf.PublicKey, tx.Now())
		if err != nil {
			return err
		}
		// A renewal certifies the key the node authenticated with, as
		// enrollment certifies the key its request proved.
		if !sameKey(leaf.PublicKey, an.leaf.PublicKey) {
			return errors.New("the renewed certificate is not for the node's key")
		}
		// The certificate this was asked with is all the node holds until
		// the answer has arrived and been saved: it stays good for every
		// call until the new one is first used, or it expires. Not when it
		// names an identity or a name the node no longer has, was retired,
		// or is past its own end: then it is good for asking again, and
		// nothing else.
		n.PrevCertSerial, n.PrevCertNotAfter, n.PrevCertUntil = serial, an.leaf.NotAfter, time.Time{}
		if strict && sameName && !retired && !an.expired {
			n.PrevCertUntil = an.leaf.NotAfter
		}
		n.CertSerial, n.CertNotAfter = leaf.SerialNumber.Text(16), leaf.NotAfter
		n.NodeCerts = append(n.NodeCerts, model.IssuedCert{Serial: n.CertSerial, NotAfter: leaf.NotAfter})
		resp = api.CertResponse{CertChain: chain, NotAfter: leaf.NotAfter}
		// Kept while this is the node's current certificate: asked again
		// with the one this was asked with, the node gets this chain. The
		// node's next renewal replaces the row; those of nodes that never
		// renewed again go once they have expired.
		for _, row := range store.List(tx, db.Renewals) {
			if row.NodeID != n.ID && !tx.Now().Before(row.NotAfter) {
				if err := store.Delete(tx, db.Renewals, row.NodeID); err != nil {
					return err
				}
			}
		}
		if err := store.Put(tx, db.Renewals, db.RenewalRow{NodeID: n.ID, From: serial, Serial: n.CertSerial, Chain: chain, NotAfter: leaf.NotAfter, At: tx.Now()}); err != nil {
			return err
		}
		return store.Put(tx, db.Nodes, n)
	})
	var snapErr *store.SnapshotError
	if err != nil && !errors.As(err, &snapErr) {
		apiErr(w, http.StatusForbidden, err)
		return
	}
	if adopted {
		c.Log.Warn("adopted a node certificate issued after the restored backup", "node", an.id.NodeID, "serial", serial, "not_after", an.leaf.NotAfter)
	}
	writeJSON(w, http.StatusOK, resp)
}
