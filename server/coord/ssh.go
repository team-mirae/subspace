// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/release"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/server/auth"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// SSH certificate lifetimes (spec §7).
const (
	SSHUserCertLifetime = 5 * time.Minute
	SSHHostCertLifetime = 30 * 24 * time.Hour
	sshTouchTTL         = 3 * time.Minute
	// maxSSHTouchesPerNode bounds a node's pending touch approvals.
	maxSSHTouchesPerNode = 16
)

// Wire types live in core/api.
type (
	SSHCertRequest  = api.SSHCertRequest
	SSHCertResponse = api.SSHCertResponse
	SSHHostRequest  = api.SSHHostRequest
	SSHHostResponse = api.SSHHostResponse
)

type sshTouch struct {
	srcNode, dstNode, principal, owner string
	expires                            time.Time
	approved                           bool
	approvedBy                         store.Actor
}

type sshTouches struct {
	mu sync.Mutex
	m  map[string]*sshTouch
}

func randID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func randSerial() uint64 {
	var b [8]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}

func (c *Coordinator) findTarget(r store.Reader, target string) (model.Node, bool) {
	target = strings.TrimSuffix(strings.ToLower(target), ".")
	ip, ipErr := netip.ParseAddr(target)
	for _, n := range store.List(r, db.Nodes) {
		t, _ := store.Get(r, db.Tranches, n.TrancheID)
		if n.Name == target || c.FQDN(n, t) == target || (ipErr == nil && n.MeshIP4 == ip) {
			return n, true
		}
	}
	return model.Node{}, false
}

// handleSSHCert issues a short-lived user certificate (spec §7), signed by
// the target tranche's user CA, if the tranche ceiling and policy let the
// caller's owner log in as the principal. require_touch rules (default for
// exposed tranches) first need the owner to approve with their key.
func (c *Coordinator) handleSSHCert(w http.ResponseWriter, r *http.Request) {
	an := callerNode(r)
	if !an.strict {
		apiErr(w, http.StatusConflict, errors.New("node identity changed; renew first"))
		return
	}
	var req SSHCertRequest
	if err := readJSON(r, &req); err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	pub, _, err := sshcert.ParseAuthorizedKey([]byte(req.PublicKey))
	if err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("bad SSH public key"))
		return
	}
	var src, dst model.Node
	var dstT model.Tranche
	var grant policy.SSHGrant
	var owner model.User
	err = c.Store.View(func(v *store.View) error {
		var ok bool
		if src, ok = store.Get(v, db.Nodes, an.id.NodeID); !ok {
			return errors.New("node not found")
		}
		// One answer for "no such node" and for a node this caller isn't
		// shown in its map (no grant in either direction): the reason a
		// connection is refused names the target's tranche, level and
		// status, and a node must not learn those about nodes it can't see
		// (spec §3c), by name or by sweeping mesh addresses.
		snap := Snapshot(v, c.Now())
		dst, ok = c.findTarget(v, req.Target)
		if !ok || snap.Grants(&src, &dst).Empty() && snap.Grants(&dst, &src).Empty() {
			return fmt.Errorf("no node %q that this node can reach", req.Target)
		}
		dstT, _ = store.Get(v, db.Tranches, dst.TrancheID)
		owner, _ = store.Get(v, db.Users, src.OwnerUserID)
		var perr error
		grant, perr = snap.SSHAccess(&src, &dst)
		return perr
	})
	principals, touch := grant.Principals, grant.Touch
	if err != nil {
		apiErr(w, http.StatusForbidden, err)
		return
	}
	if !slices.Contains(principals, req.Principal) {
		apiErr(w, http.StatusForbidden, fmt.Errorf("you may log in to %s as %s only", dst.Name, strings.Join(principals, ", ")))
		return
	}
	var approver store.Actor
	if touch {
		c.ssh.mu.Lock()
		if c.ssh.m == nil {
			c.ssh.m = map[string]*sshTouch{}
		}
		t, ok := c.ssh.m[req.Approval]
		valid := ok && t.srcNode == src.ID && t.dstNode == dst.ID && t.principal == req.Principal && c.Now().Before(t.expires)
		if valid && t.approved {
			delete(c.ssh.m, req.Approval)
			approver = t.approvedBy
			c.ssh.mu.Unlock()
		} else {
			id := req.Approval
			if !valid {
				// Bounded per node: its oldest pending request goes first.
				var mine int
				var oldest string
				for k, x := range c.ssh.m {
					if c.Now().After(x.expires) {
						delete(c.ssh.m, k)
					} else if x.srcNode == src.ID {
						mine++
						if oldest == "" || x.expires.Before(c.ssh.m[oldest].expires) {
							oldest = k
						}
					}
				}
				if mine >= maxSSHTouchesPerNode {
					delete(c.ssh.m, oldest)
				}
				id = randID()
				c.ssh.m[id] = &sshTouch{srcNode: src.ID, dstNode: dst.ID, principal: req.Principal, owner: src.OwnerUserID, expires: c.Now().Add(sshTouchTTL)}
			}
			c.ssh.mu.Unlock()
			writeJSON(w, http.StatusPreconditionRequired, SSHCertResponse{ApproveURL: c.Origin + "/ssh-approve?id=" + id, Approval: id})
			return
		}
	}
	ca, ok := c.CA.SSHCA("user", dst.TrancheID)
	if !ok {
		apiErr(w, http.StatusInternalServerError, errors.New("no SSH user CA for the target tranche"))
		return
	}
	now := c.Now()
	reqID := randID()
	fqdn := c.FQDN(dst, dstT)
	ds, haveState := c.state(dst.ID)
	certPrincipals := sshPrincipalsFor(req.Principal, fqdn, ds, haveState)
	ext := sshcert.DefaultUserExtensions()
	if slices.Contains(grant.Forwarding, req.Principal) {
		ext = sshcert.ForwardingExtensions()
	}
	cert := &sshcert.Certificate{
		Key: pub, Serial: randSerial(), Type: sshcert.UserCert,
		KeyID:           fmt.Sprintf("user=%s node=%s tranche=%s target=%s req=%s", owner.Username, src.Name, dstT.Name, dst.Name, reqID),
		ValidPrincipals: certPrincipals,
		ValidAfter:      uint64(now.Add(-time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(SSHUserCertLifetime).Unix()),
		CriticalOptions: map[string]string{sshcert.OptionSourceAddress: sourceAddress(src)},
		Extensions:      ext,
	}
	if cert.CriticalOptions[sshcert.OptionSourceAddress] == "" {
		apiErr(w, http.StatusConflict, errors.New("calling node has no mesh address"))
		return
	}
	if err := sshcert.Sign(cert, ca); err != nil {
		apiErr(w, http.StatusInternalServerError, err)
		return
	}
	line, _ := cert.Marshal()
	hostCA, _ := c.CA.SSHCA("host", dst.TrancheID)
	zone := dstT.Name + "." + c.Deploy.MeshDomain
	kh, _ := sshcert.KnownHostsCALine("*."+zone+","+dst.MeshIP4.String(), hostCA.Public().(ed25519.PublicKey))
	actor := nodeActor(an)
	if touch {
		actor = approver
	}
	c.Store.Update(actor, "ssh.cert", func(tx *store.Tx) error {
		if touch && approver.CredentialID != "" {
			if n, ok := store.Get(tx, db.Nodes, src.ID); ok {
				n.LastCredentialID, n.LastCredentialAt = approver.CredentialID, tx.Now()
				if err := store.Put(tx, db.Nodes, n); err != nil {
					return err
				}
			}
		}
		return store.Insert(tx, db.SSHLogs, db.SSHLogRow{ID: reqID, Kind: "user", NodeID: src.ID, TargetID: dst.ID,
			Principals: certPrincipals, KeyID: cert.KeyID, Touch: touch, Issued: now, Expires: now.Add(SSHUserCertLifetime)})
	})
	resp := SSHCertResponse{Certificate: strings.TrimSpace(string(line)), KnownHosts: kh,
		FQDN: fqdn, Address: dst.MeshIP4.String(), ValidBefore: now.Add(SSHUserCertLifetime)}
	if haveState {
		resp.Port = ds.SSHPort
	}
	writeJSON(w, http.StatusOK, resp)
}

// SSHBoundSince is the first client release whose sshds accept only
// target-bound principals (login@fqdn, see sshcert.TargetPrincipal).
const SSHBoundSince = "v0.3.0"

// sshPrincipalsFor returns the principals of a user certificate for login
// on the node named fqdn: login@fqdn, which only that node's sshd accepts.
// Targets that may still expect the plain login also get it (compatibility,
// to be removed once no such clients remain): a client release before
// SSHBoundSince (its managed sshd matches the login name), a node whose
// version the coordinator doesn't know yet (no sync since a restart), and a
// node whose system sshd, used when no managed sshd runs, was set up by an
// older `subspace ssh setup-host`. A plain-login certificate is accepted by
// every such legacy host in the tranche; target-bound hosts refuse it.
func sshPrincipalsFor(login, fqdn string, ds nodeState, known bool) []string {
	p := []string{sshcert.TargetPrincipal(login, fqdn)}
	newClient := ds.Version == "dev" || release.Compare(ds.Version, SSHBoundSince) >= 0
	if !known || !newClient || ds.SSHPort == 0 && ds.SSHHostLegacy {
		p = append(p, login)
	}
	return p
}

// sourceAddress is the source-address critical option for certificates
// requested by n: its mesh addresses, the only ones its SSH connections to
// other nodes come from.
func sourceAddress(n model.Node) string {
	var a []string
	for _, ip := range []netip.Addr{n.MeshIP4, n.MeshIP6} {
		if ip.IsValid() {
			a = append(a, netip.PrefixFrom(ip, ip.BitLen()).String())
		}
	}
	return strings.Join(a, ",")
}

// handleSSHHostCert issues a host certificate for the caller's own sshd key
// (principals: its FQDN and mesh address) and returns its tranche's user CA.
func (c *Coordinator) handleSSHHostCert(w http.ResponseWriter, r *http.Request) {
	an := callerNode(r)
	if !an.strict {
		apiErr(w, http.StatusConflict, errors.New("node identity changed; renew first"))
		return
	}
	var req SSHHostRequest
	if err := readJSON(r, &req); err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	pub, _, err := sshcert.ParseAuthorizedKey([]byte(req.PublicKey))
	if err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("bad SSH host key"))
		return
	}
	var n model.Node
	var t model.Tranche
	var active bool
	c.Store.View(func(v *store.View) error {
		var ok bool
		n, t, ok = nodeAndTranche(v, an.id.NodeID)
		active = ok && Snapshot(v, c.Now()).Active(&n)
		return nil
	})
	if !active {
		apiErr(w, http.StatusForbidden, errors.New("node is not active"))
		return
	}
	hostCA, ok1 := c.CA.SSHCA("host", n.TrancheID)
	userCA, ok2 := c.CA.SSHCA("user", n.TrancheID)
	if !ok1 || !ok2 {
		apiErr(w, http.StatusInternalServerError, errors.New("tranche SSH CAs missing"))
		return
	}
	now := c.Now()
	fqdn := c.FQDN(n, t)
	cert := &sshcert.Certificate{Key: pub, Serial: randSerial(), Type: sshcert.HostCert,
		KeyID:           "host=" + fqdn,
		ValidPrincipals: []string{fqdn, n.MeshIP4.String()},
		ValidAfter:      uint64(now.Add(-time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(SSHHostCertLifetime).Unix())}
	if err := sshcert.Sign(cert, hostCA); err != nil {
		apiErr(w, http.StatusInternalServerError, err)
		return
	}
	line, _ := cert.Marshal()
	ua, _ := sshcert.TrustedUserCAKeysLine(userCA.Public().(ed25519.PublicKey), "subspace "+t.Name+" user CA")
	c.Store.Update(nodeActor(an), "ssh.host-cert", func(tx *store.Tx) error {
		return store.Insert(tx, db.SSHLogs, db.SSHLogRow{ID: randID(), Kind: "host", NodeID: n.ID, Principals: cert.ValidPrincipals,
			KeyID: cert.KeyID, Issued: now, Expires: now.Add(SSHHostCertLifetime)})
	})
	writeJSON(w, http.StatusOK, SSHHostResponse{Certificate: strings.TrimSpace(string(line)), UserCA: ua, ValidBefore: now.Add(SSHHostCertLifetime), FQDN: fqdn})
}

// SSHApprovalInfo is shown on the touch-approval page.
type SSHApprovalInfo struct {
	ID, Source, Target, Principal string
	Expires                       time.Time
}

// LookupSSHApproval returns a pending touch request owned by user.
func (c *Coordinator) LookupSSHApproval(id string, user model.User) (SSHApprovalInfo, bool) {
	c.ssh.mu.Lock()
	t, ok := c.ssh.m[id]
	c.ssh.mu.Unlock()
	if !ok || t.owner != user.ID || c.Now().After(t.expires) || t.approved {
		return SSHApprovalInfo{}, false
	}
	var src, dst model.Node
	c.Store.View(func(v *store.View) error {
		src, _ = store.Get(v, db.Nodes, t.srcNode)
		dst, _ = store.Get(v, db.Nodes, t.dstNode)
		return nil
	})
	return SSHApprovalInfo{ID: id, Source: src.Name, Target: dst.Name, Principal: t.principal, Expires: t.expires}, true
}

// ApproveSSH approves a touch request with a fresh key ceremony by the
// source node's owner.
func (c *Coordinator) ApproveSSH(sess model.Session, user model.User, id string) error {
	if !c.Auth.Fresh(sess) {
		return auth.ErrNotFresh
	}
	c.ssh.mu.Lock()
	defer c.ssh.mu.Unlock()
	t, ok := c.ssh.m[id]
	if !ok || t.owner != user.ID || c.Now().After(t.expires) {
		return errors.New("unknown or expired SSH approval")
	}
	t.approved = true
	t.approvedBy = store.Actor{UserID: user.ID, CredentialID: sess.CredentialID, AuthClass: sess.AuthClass}
	return nil
}
